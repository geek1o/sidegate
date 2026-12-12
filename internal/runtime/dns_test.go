package runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"sidegate/internal/domain"
)

func TestDNSRedirectIsScopedToTheAddressInterfaceAndClients(t *testing.T) {
	s, err := (domain.DNSSettings{Enabled: true, Listen: "192.168.10.1", Clients: "192.168.10.23/32", Upstream: "tls://one.one.one.one", VPNClient: "one"}).Normalize()
	if err != nil {
		t.Fatal(err)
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

func dnsTestRelay(t *testing.T, ctx context.Context) int {
	t.Helper()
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
	t.Cleanup(upstream.Close)
	target, err := url.Parse(upstream.URL + "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	bridge := dnsRelay{}
	bridge.current.Store(target)
	go bridge.serve(ctx, relay, upstream.Client())
	return relay.Addr().(*net.TCPAddr).Port
}

func TestLiveFakeIPDNS(t *testing.T) {
	xrayBin(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relayPort := dnsTestRelay(t, ctx)
	port := freeTCPPort(t)
	dataPort := freeTCPPort(t)
	s := domain.DNSSettings{Enabled: true, Clients: "127.0.0.1/32", VPNClient: "one"}
	digest := digestOf("aa")
	plan := corePlan{DNS: s, Slots: []coreSlot{{ID: "one", FakeIP: true}}, DNSRoute: DNSRoute{
		Default: domain.DirectExit(),
		Rules:   []DNSRule{{Digest: digest, Domains: []string{"domain:proxy.test"}, Exit: domain.ServerExit("example")}},
	}}
	geo := &xray{geoDir: t.TempDir()}
	if err := geo.syncGeo(plan); err != nil {
		t.Fatal(err)
	}
	in, out := dnsInbound(s), dnsOutbound(plan)
	in["listen"], in["port"] = "127.0.0.1", port
	out["settings"].(obj)["rewritePort"] = relayPort
	data := slotInbound(plan.Slots[0], "tcp")
	data["protocol"], data["port"], data["settings"] = "socks", dataPort, obj{}
	delete(data, "streamSettings")
	rules := dnsRouting(plan)
	rules = append(rules, obj{"inboundTag": []string{data["tag"].(string)}, "domain": []string{"domain:proxy.test"}, "outboundTag": "echo"})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "fake address recovered")
	}))
	defer server.Close()
	startXrayEnv(t, obj{
		"dns":      obj{"servers": []string{"fakedns", "localhost"}},
		"fakedns":  obj{"ipPool": domain.FakeIPPool, "poolSize": 65535},
		"inbounds": []obj{in, data},
		"outbounds": []obj{{"tag": blockTag, "protocol": "blackhole"}, out,
			{"tag": "echo", "protocol": "freedom", "settings": obj{"redirect": strings.TrimPrefix(server.URL, "http://")}}},
		"routing": obj{"rules": rules},
	}, []string{assetEnv(geo.geoDir)})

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

func TestLiveRouteDNSUsesRuleOrderAndRefreshesInPlace(t *testing.T) {
	bin := xrayBin(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relayPort := dnsTestRelay(t, ctx)
	port, apiPort := freeTCPPort(t), freeTCPPort(t)
	apiAddress := fmt.Sprintf("127.0.0.1:%d", apiPort)
	geo := &xray{geoDir: t.TempDir()}
	dns := domain.DNSSettings{Enabled: true, Clients: "127.0.0.1/32", VPNClient: "one"}
	old := corePlan{DNS: dns, DNSRoute: DNSRoute{
		Default: domain.DirectExit(),
		Rules: []DNSRule{
			{Digest: digestOf("aa"), Domains: []string{"full:direct.proxy.test"}, Exit: domain.DirectExit()},
			{Digest: digestOf("bb"), Domains: []string{"domain:proxy.test", "domain:old.test"}, Exit: domain.ServerExit("example")},
			{Digest: digestOf("cc"), Domains: []string{"domain:block.test"}, Exit: domain.BlockExit()},
		},
	}}
	next := old
	next.DNSRoute.Rules = slices.Clone(old.DNSRoute.Rules)
	next.DNSRoute.Rules[1].Digest = digestOf("dd")
	next.DNSRoute.Rules[1].Domains = []string{"domain:proxy.test", "domain:new.test"}
	held := coreObservation{Running: true, inbounds: []string{dnsTag(dns)}, outbounds: []string{dnsOutboundTag(old)}, rules: dnsRouteRules(old)}
	if held.hasDNSRules(next) || !held.holdsDNS(next) || held.dnsChanged(next.DNS) {
		t.Fatal("a policy refresh should replace the route without tearing down the DNS redirect or listener")
	}
	for _, plan := range []corePlan{old, next} {
		if err := geo.syncGeo(plan); err != nil {
			t.Fatal(err)
		}
	}
	in := dnsInbound(dns)
	in["listen"], in["port"] = "127.0.0.1", port
	out := func(p corePlan) obj {
		value := dnsOutbound(p)
		value["settings"].(obj)["rewritePort"] = relayPort
		return value
	}
	env := []string{assetEnv(geo.geoDir)}
	startXrayEnv(t, obj{
		"api":       obj{"tag": apiTag, "listen": apiAddress, "services": []string{"HandlerService", "RoutingService"}},
		"dns":       obj{"servers": []string{"fakedns", "localhost"}},
		"fakedns":   obj{"ipPool": domain.FakeIPPool, "poolSize": 65535},
		"inbounds":  []obj{in},
		"outbounds": []obj{{"tag": blockTag, "protocol": "blackhole"}, out(old)},
		"routing":   renderRouting(old),
	}, env)
	ask := func(name string, rr uint16, rcode byte) []byte {
		t.Helper()
		call, done := context.WithTimeout(ctx, 3*time.Second)
		defer done()
		reply, err := exchangeDNSConn(call, "udp", fmt.Sprintf("127.0.0.1:%d", port), nil, dnsQuery(name, rr))
		if err != nil || len(reply) < 12 || reply[3]&15 != rcode {
			t.Fatalf("%s: %x %v, want rcode %d", name, reply, err, rcode)
		}
		return reply
	}
	assertIP := func(name string, fake bool) [4]byte {
		t.Helper()
		reply := ask(name, 1, 0)
		if len(reply) < 16 || reply[7] != 1 {
			t.Fatalf("no A answer for %s: %x", name, reply)
		}
		address := [4]byte(reply[len(reply)-4:])
		if fake {
			if !netip.MustParsePrefix(domain.FakeIPPool).Contains(netip.AddrFrom4(address)) {
				t.Fatalf("%s has a real address %v", name, address)
			}
		} else if address != [4]byte{203, 0, 113, 42} {
			t.Fatalf("%s did not get the upstream answer: %v", name, address)
		}
		return address
	}
	assertIP("direct.proxy.test", false)
	assertIP("other.test", false)
	unchanged := assertIP("keep.proxy.test", true)
	assertIP("old.test", true)
	ask("block.test", 1, 5)
	if reply := ask("keep.proxy.test", 28, 0); reply[7] != 0 {
		t.Fatalf("proxied name received an AAAA answer: %x", reply)
	}
	api := func(operation string, body obj) {
		t.Helper()
		cmd := exec.Command(bin, "api", operation, "--server="+apiAddress, "stdin:")
		cmd.Env = append(os.Environ(), env...)
		cmd.Stdin = strings.NewReader(string(marshal(body)))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Xray %s: %v\n%s", operation, err, output)
		}
	}
	api("ado", obj{"outbounds": []obj{out(next)}})
	api("adrules", obj{"routing": renderRouting(next)})
	assertIP("new.test", true)
	assertIP("old.test", false)
	assertIP("direct.proxy.test", false)
	if address := assertIP("keep.proxy.test", true); address != unchanged {
		t.Fatal("refreshing domain lists changed an existing FakeIP mapping")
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
