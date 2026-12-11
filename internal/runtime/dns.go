package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"sidegate/internal/domain"
)

const (
	dnsPort      = 15353
	dnsRelayPort = 15354
	dnsRelayHost = "127.0.0.1"
	dnsTagPrefix = "lan-dns."
	dnsFakeMiss  = "fakeip-unmapped"
	dnsTimeout   = 5 * time.Second
)

func dnsTag(s domain.DNSSettings) string {
	if !s.Enabled {
		return ""
	}
	s.Upstream = "" // The relay can switch upstream without restarting Xray.
	return fmt.Sprintf("%s%x", dnsTagPrefix, sha256.Sum256(marshal(s)))
}

func dnsInbound(s domain.DNSSettings) obj {
	return obj{"tag": dnsTag(s), "protocol": "tunnel", "listen": "0.0.0.0", "port": dnsPort,
		"settings": obj{"network": "tcp,udp", "address": dnsRelayHost, "port": dnsRelayPort}}
}

func dnsOutbound(s domain.DNSSettings) obj {
	domains := []string{}
	for suffix := range strings.SplitSeq(s.Domains, "\n") {
		domains = append(domains, "domain:"+suffix)
	}
	return obj{"tag": dnsTag(s), "protocol": "dns", "settings": obj{
		"rewriteNetwork": "tcp", "rewriteAddress": dnsRelayHost, "rewritePort": dnsRelayPort,
		"rules": []obj{
			{"action": "hijack", "domain": domains, "qType": 1},
			// Suppress alternate addresses and service binding hints for proxied names.
			{"action": "return", "domain": domains, "qType": "28,64,65,255", "rCode": 0},
			{"action": "direct"},
		},
	}}
}

func dnsRouting(w corePlan) []obj {
	tag := dnsTag(w.DNS)
	if tag == "" {
		return nil
	}
	rules := []obj{{"ruleTag": tag, "inboundTag": []string{tag}, "sourceIP": []string{w.DNS.Clients}, "outboundTag": tag}}
	var inboundTags []string
	for _, s := range w.sorted() {
		if s.FakeIP {
			inboundTags = append(inboundTags, matchedInbounds(s.ID)...)
		}
	}
	if len(inboundTags) > 0 {
		rules = append(rules, obj{"ruleTag": dnsFakeMiss, "inboundTag": inboundTags,
			"ip": []string{domain.FakeIPPool}, "outboundTag": blockTag})
	}
	return rules
}

func isDNSInbound(tag string) bool { return strings.HasPrefix(tag, dnsTagPrefix) }

// Check the port before replacing a running core that doesn't yet own it.
func checkDNSPort() error {
	addr := fmt.Sprintf("0.0.0.0:%d", dnsPort)
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("reserve Xray DNS TCP listener: %w", err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return fmt.Errorf("reserve Xray DNS UDP listener: %w", err)
	}
	return udp.Close()
}

func dnsRouteRules(p corePlan) []routeRule {
	var rules []routeRule
	for _, rule := range dnsRouting(p) {
		rules = append(rules, routeRule{RuleTag: rule["ruleTag"].(string), Outbound: rule["outboundTag"].(string)})
	}
	return rules
}

func (o coreObservation) hasDNSRules(p corePlan) bool {
	rules := dnsRouteRules(p)
	return len(o.rules) >= len(rules) && slices.Equal(o.rules[:len(rules)], rules)
}

func (o coreObservation) holdsDNS(want corePlan) bool {
	tag := dnsTag(want.DNS)
	return tag != "" && o.readErr == nil && slices.Contains(o.inbounds, tag) && slices.Contains(o.outbounds, tag) && o.hasDNSRules(want)
}

func (o coreObservation) dnsChanged(want domain.DNSSettings) bool {
	have := slices.IndexFunc(o.inbounds, isDNSInbound)
	if have < 0 {
		return want.Enabled
	}
	tag := dnsTag(want)
	return o.inbounds[have] != tag || !slices.Contains(o.outbounds, tag)
}

func dnsInterface(s domain.DNSSettings, interfaces map[string][]netip.Prefix) string {
	if !s.Enabled {
		return ""
	}
	listen, listenErr := netip.ParseAddr(s.Listen)
	clients, clientsErr := netip.ParsePrefix(s.Clients)
	if listenErr != nil || clientsErr != nil {
		return ""
	}
	var match string
	for name, prefixes := range interfaces {
		if name == "lo" || strings.HasPrefix(name, linkPrefix) || strings.HasPrefix(name, "wgclt") ||
			strings.ContainsAny(name, " +\t\r\n\"\\") {
			continue
		}
		for _, prefix := range prefixes {
			if prefix.Addr() == listen && prefix.Bits() <= clients.Bits() && prefix.Contains(clients.Addr()) {
				if match != "" && match != name {
					return ""
				}
				match = name
			}
		}
	}
	return match
}

func dnsChains(spec *kernelSpec, want kernelWant) {
	if !want.dnsFence {
		return
	}
	for _, protocol := range []string{"tcp", "udp"} {
		match := fmt.Sprintf("-p %s -m %s --dport", protocol, protocol)
		if want.dnsInterface != "" {
			address := want.dns.Listen + "/32"
			srcDest := fmt.Sprintf("-s %s -d %s -i %s", want.dns.Clients, address, want.dnsInterface)
			spec.chains[natDNS] = append(spec.chains[natDNS], fmt.Sprintf(
				"-A sidegate-dns %s %s 53 -j DNAT --to-destination %s:%d", srcDest, match, want.dns.Listen, dnsPort))
			spec.chains[filterInput] = append(spec.chains[filterInput], fmt.Sprintf(
				"-A sidegate-input %s %s %d -m conntrack --ctstate DNAT --ctorigdst %s --ctorigdstport 53 -j RETURN",
				srcDest, match, dnsPort, want.dns.Listen))
		}
		spec.chains[filterInput] = append(spec.chains[filterInput], fmt.Sprintf("-A sidegate-input %s %d -j DROP", match, dnsPort))
	}
	spec.chains[filterOutput] = append(spec.chains[filterOutput], fmt.Sprintf(
		"-A sidegate-output -d 127.0.0.1/32 -o lo -p tcp -m tcp --dport %d -m owner --uid-owner 1-4294967294 -j REJECT --reject-with tcp-reset", dnsRelayPort))
}

// dnsRelay receives the unchanged DNS message from Xray for records sent upstream.
// The Xray core owns the LAN listener, the FakeIP mapping and data-plane routing.
type dnsRelay struct {
	listener net.Listener
	client   *http.Client
	endpoint string
	current  atomic.Pointer[url.URL]
}

func (r *dnsRelay) configure(ctx context.Context, s domain.DNSSettings) error {
	if !s.Enabled {
		r.close()
		return nil
	}
	if r.listener != nil && r.endpoint == s.Upstream {
		return nil
	}
	upstream, err := s.Resolver()
	if err != nil {
		return err
	}
	if r.listener == nil {
		if err := r.start(ctx); err != nil {
			return err
		}
	}
	r.endpoint = s.Upstream
	r.current.Store(upstream)
	return nil
}

func (r *dnsRelay) start(ctx context.Context) error {
	listener, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", dnsRelayHost, dnsRelayPort))
	if err != nil {
		return fmt.Errorf("start DNS upstream relay: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	r.listener, r.client = listener, client
	go r.serve(ctx, listener, client)
	return nil
}

func (r *dnsRelay) close() {
	r.current.Store(nil)
	if r.listener != nil {
		r.listener.Close()
		r.client.CloseIdleConnections()
		r.listener, r.client = nil, nil
	}
}

func (r *dnsRelay) serve(ctx context.Context, listener net.Listener, client *http.Client) {
	active := make(chan struct{}, 128)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case active <- struct{}{}:
			go func() {
				defer func() { <-active }()
				defer conn.Close()
				r.serveConn(ctx, client, conn)
			}()
		default:
			conn.Close()
		}
	}
}

func (r *dnsRelay) serveConn(ctx context.Context, client *http.Client, conn net.Conn) {
	for ctx.Err() == nil {
		if err := conn.SetDeadline(time.Now().Add(dnsTimeout)); err != nil {
			return
		}
		query, err := readDNS(conn)
		if err != nil {
			return
		}
		target := r.current.Load()
		if target == nil {
			return
		}
		call, cancel := context.WithTimeout(ctx, dnsTimeout)
		reply, err := exchangeDNS(call, client, target, query)
		cancel()
		if err != nil || len(reply) < 12 || !bytes.Equal(query[:2], reply[:2]) || reply[2]&0x80 == 0 {
			// Close the exchange so a client can retry according to its DNS policy.
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			return
		}
		if err := writeDNS(conn, reply); err != nil {
			return
		}
	}
}

func exchangeDNS(ctx context.Context, client *http.Client, target *url.URL, query []byte) ([]byte, error) {
	if target.Scheme == "https" {
		return exchangeDoH(ctx, client, target, query)
	}
	port := target.Port()
	if port == "" {
		port = "53"
		if target.Scheme == "tls" {
			port = "853"
		}
	}
	addr := net.JoinHostPort(target.Hostname(), port)
	if target.Scheme == "udp" {
		reply, err := exchangeDNSConn(ctx, "udp", addr, nil, query)
		if err != nil || len(reply) < 12 || reply[2]&0x02 == 0 {
			return reply, err
		}
	}
	var secure *tls.Config
	if target.Scheme == "tls" {
		secure = &tls.Config{ServerName: target.Hostname(), MinVersion: tls.VersionTLS12}
	}
	return exchangeDNSConn(ctx, "tcp", addr, secure, query)
}

func exchangeDoH(ctx context.Context, client *http.Client, target *url.URL, query []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/dns-message")
	request.Header.Set("Content-Type", "application/dns-message")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || mediaType != "application/dns-message" {
		return nil, errors.New("invalid DoH response")
	}
	return io.ReadAll(io.LimitReader(response.Body, 65536))
}

func exchangeDNSConn(ctx context.Context, network, addr string, tlsConfig *tls.Config, query []byte) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	dialer := &net.Dialer{Deadline: deadline}
	var conn net.Conn
	var err error
	if tlsConfig == nil {
		conn, err = dialer.DialContext(ctx, network, addr)
	} else {
		secure := tls.Dialer{NetDialer: dialer, Config: tlsConfig}
		conn, err = secure.DialContext(ctx, network, addr)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if network == "udp" {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		reply := make([]byte, 65535)
		n, err := conn.Read(reply)
		return reply[:n], err
	}
	if err := writeDNS(conn, query); err != nil {
		return nil, err
	}
	return readDNS(conn)
}

func readDNS(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(size[:])
	if n < 12 {
		return nil, errors.New("short DNS message")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

func writeDNS(w io.Writer, body []byte) error {
	if len(body) > 65535 {
		return errors.New("DNS message exceeds TCP framing limit")
	}
	frame := make([]byte, 2, 2+len(body))
	binary.BigEndian.PutUint16(frame, uint16(len(body)))
	_, err := w.Write(append(frame, body...))
	return err
}
