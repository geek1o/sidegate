package runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"sidegate/internal/domain"
)

func TestDNSRedirectIsScopedToTheAddressInterfaceAndClients(t *testing.T) {
	s, err := (domain.DNSSettings{Enabled: true, Listen: "192.168.10.1", Clients: "192.168.10.23/32", Upstream: "tls://one.one.one.one", Domains: "Example.com."}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if s.Domains != "example.com" {
		t.Fatalf("normalized domains: %q", s.Domains)
	}
	iface := dnsInterface(s, map[string][]netip.Prefix{
		"br10": {netip.MustParsePrefix("192.168.10.1/24")},
		"eth0": {netip.MustParsePrefix("192.168.20.1/24")},
	})
	if iface != "br10" {
		t.Fatalf("DNS ingress: %q", iface)
	}
	k := kernel{}
	spec := k.render(kernelWant{core: true, dnsFence: true, dns: s, dnsInterface: iface})
	redirects := spec.chains[natDNS]
	if len(redirects) != 2 || !strings.Contains(redirects[0], "-s 192.168.10.23/32 -d 192.168.10.1/32 -i br10 -p tcp") ||
		!strings.Contains(redirects[1], "-p udp -m udp --dport 53 -j DNAT --to-destination 192.168.10.1:15353") {
		t.Fatalf("unexpected DNS redirects: %v", redirects)
	}
	if other := k.render(kernelWant{core: true}); len(other.chains[natDNS]) != 0 {
		t.Fatal("an existing installation redirects DNS with the mode disabled")
	}
}

func TestLiveFakeIPDNS(t *testing.T) {
	xrayBin(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, err := io.ReadAll(r.Body)
		if err != nil || len(query) < 12 || r.Method != "POST" || r.URL.Path != "/dns-query" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		query[2], query[3], query[7] = 0x81, 0x80, 1
		w.Header().Set("Content-Type", "application/dns-message")
		// Copy the question and append an A answer pointing to 203.0.113.42.
		w.Write(append(query, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 42))
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL + "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	bridge := dnsRelay{}
	bridge.current.Store(target)
	go bridge.serve(ctx, relay, upstream.Client())

	port := freeTCPPort(t)
	dataPort := freeTCPPort(t)
	s := domain.DNSSettings{Enabled: true, Clients: "127.0.0.1/32", Domains: "proxy.test"}
	plan := corePlan{DNS: s, Slots: []coreSlot{{ID: "one", FakeIP: true}}}
	in, out := dnsInbound(s), dnsOutbound(s)
	in["listen"], in["port"] = "127.0.0.1", port
	out["settings"].(obj)["rewritePort"] = relay.Addr().(*net.TCPAddr).Port
	data := slotInbound(plan.Slots[0], "tcp")
	data["protocol"], data["port"], data["settings"] = "socks", dataPort, obj{}
	delete(data, "streamSettings")
	rules := dnsRouting(plan)
	rules = append(rules, obj{"inboundTag": []string{data["tag"].(string)}, "domain": []string{"domain:proxy.test"}, "outboundTag": "echo"})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "fake address recovered")
	}))
	defer server.Close()
	startXray(t, obj{
		"dns":      obj{"servers": []string{"fakedns", "localhost"}},
		"fakedns":  obj{"ipPool": domain.FakeIPPool, "poolSize": 65535},
		"inbounds": []obj{in, data},
		"outbounds": []obj{{"tag": blockTag, "protocol": "blackhole"}, out,
			{"tag": "echo", "protocol": "freedom", "settings": obj{"redirect": strings.TrimPrefix(server.URL, "http://")}}},
		"routing": obj{"rules": rules},
	})

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ask := func(network, name string, rr uint16) []byte {
		t.Helper()
		call, done := context.WithTimeout(ctx, dnsTimeout)
		defer done()
		response, err := exchangeDNSConn(call, network, addr, nil, dnsQuery(name, rr))
		if err != nil || len(response) < 12 || response[3]&15 != 0 {
			t.Fatalf("%s %s type %d: %x %v", network, name, rr, response, err)
		}
		return response
	}
	fakeResponse := ask("udp", "test.proxy.test", 1)
	if len(fakeResponse) < 16 || fakeResponse[7] != 1 {
		t.Fatalf("missing FakeIP: %x", fakeResponse)
	}
	var fakeBytes [4]byte
	copy(fakeBytes[:], fakeResponse[len(fakeResponse)-4:])
	fake := netip.AddrFrom4(fakeBytes)
	if !netip.MustParsePrefix(domain.FakeIPPool).Contains(fake) {
		t.Fatalf("FakeIP outside %s: %s", domain.FakeIPPool, fake)
	}
	if reply := ask("tcp", "test.proxy.test", 1); !strings.HasSuffix(string(reply), string(fakeBytes[:])) {
		t.Fatalf("TCP and UDP answers disagree: %x", reply)
	}
	for _, rr := range []uint16{28, 64, 65} {
		if reply := ask("udp", "test.proxy.test", rr); reply[7] != 0 {
			t.Fatalf("type %d should be empty: %x", rr, reply)
		}
	}
	for _, network := range []string{"udp", "tcp"} {
		if reply := ask(network, "direct.test", 1); !strings.HasSuffix(string(reply), string([]byte{203, 0, 113, 42})) {
			t.Fatalf("real upstream answer: %x", reply)
		}
	}
	proxyURL, err := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(dataPort))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: dnsTimeout}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://" + fake.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "fake address recovered" {
		t.Fatalf("proxied connection: %q %v", body, err)
	}
}

func TestDNSOverTLSUsesDNSFramingAndVerifiesThePeer(t *testing.T) {
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer fixture.Close()
	config := &tls.Config{Certificates: fixture.TLS.Certificates, MinVersion: tls.VersionTLS12}
	resolver, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := resolver.Accept()
			if err != nil {
				return
			}
			query, err := readDNS(conn)
			if err == nil {
				query[2] |= 0x80
				writeDNS(conn, query)
			}
			conn.Close()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	query := dnsQuery("direct.test", 1)
	reply, err := exchangeDNSConn(ctx, "tcp", resolver.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}, query)
	if err != nil || len(reply) != len(query) || reply[2]&0x80 == 0 {
		t.Fatalf("DoT exchange: %x %v", reply, err)
	}
	if _, err := exchangeDNSConn(ctx, "tcp", resolver.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "wrong.example"}, query); err == nil {
		t.Fatal("DoT accepted a certificate for another name")
	}
}

func dnsQuery(name string, rr uint16) []byte {
	query := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for label := range strings.SplitSeq(name, ".") {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = binary.BigEndian.AppendUint16(append(query, 0), rr)
	return append(query, 0, 1)
}
