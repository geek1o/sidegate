package runtime

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"sidegate/internal/domain"
)

func TestMixedProxyRequiresAttachedSubnetAndAdmittedServer(t *testing.T) {
	server := domain.ServerRef{Lineage: "one"}
	target := mixedTarget{settings: domain.MixedProxySettings{Enabled: true, Listen: "192.168.10.1", Port: 10808}, server: server}
	prefixes := map[string][]netip.Prefix{"br10": {netip.MustParsePrefix("192.168.10.1/24")}}
	cp := corePlan{Servers: map[domain.ServerRef]domain.Server{server: {}}}
	mixed, err := target.plan(prefixes, cp)
	if err != nil || mixed.clients.String() != "192.168.10.0/24" || mixed.server != server {
		t.Fatalf("mixed plan: %+v, %v", mixed, err)
	}
	if _, err := target.plan(map[string][]netip.Prefix{"wgclt1": prefixes["br10"]}, cp); err == nil {
		t.Fatal("proxy accepted the address of a VPN Client")
	}
	if mixed, err := target.plan(prefixes, corePlan{}); err != nil || mixed.listen.IsValid() {
		t.Fatalf("an unadmitted server got a listener: %+v, %v", mixed, err)
	}
}

func TestLiveMixedProxySharesOnePortAndSwitchesServer(t *testing.T) {
	bin := xrayBin(t)
	makeTarget := func(answer string) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, answer)
		}))
	}
	first, second := makeTarget("first"), makeTarget("second")
	defer first.Close()
	defer second.Close()
	firstRef, secondRef := domain.ServerRef{Lineage: "first"}, domain.ServerRef{Lineage: "second"}
	outbound := func(ref domain.ServerRef, target *httptest.Server) obj {
		return obj{"tag": outboundTag(ref), "protocol": "freedom", "settings": obj{"redirect": strings.TrimPrefix(target.URL, "https://")}}
	}
	apiAddress := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	mixed := mixedPlan{
		listen:  netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freeTCPPort(t))),
		clients: netip.MustParsePrefix("127.0.0.1/32"),
		server:  firstRef,
	}
	startXray(t, obj{
		"api":     obj{"tag": apiTag, "listen": apiAddress, "services": []string{"HandlerService", "RoutingService"}},
		"routing": obj{"rules": []obj{{"ruleTag": "block-udp", "network": "udp", "outboundTag": blockTag}}},
		"outbounds": []obj{{"tag": blockTag, "protocol": "blackhole"},
			outbound(firstRef, first), outbound(secondRef, second)},
	})
	api := func(operation string, body []byte, args ...string) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"api", operation, "--server=" + apiAddress}, args...)...)
		cmd.Stdin = strings.NewReader(string(body))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Xray %s: %v\n%s", operation, err, output)
		}
	}
	route := func() {
		api("adrules", marshal(obj{"routing": obj{"rules": []obj{mixed.routing()}}}), "-append", "stdin:")
	}
	api("adi", marshal(obj{"inbounds": []obj{mixed.inbound()}}), "stdin:")
	route()

	request := func(scheme string) (string, error) {
		t.Helper()
		proxy := &url.URL{Scheme: scheme, Host: mixed.listen.String()}
		transport := first.Client().Transport.(*http.Transport).Clone()
		transport.Proxy, transport.DisableKeepAlives = http.ProxyURL(proxy), true
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		resp, err := client.Get(first.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	assertTarget := func(answer string) {
		t.Helper()
		for _, protocol := range []string{"http", "socks5h"} {
			if body, err := request(protocol); err != nil || body != answer {
				t.Fatalf("%s via one port: got %q %v, want %q", protocol, body, err, answer)
			}
		}
	}
	assertTarget("first")
	api("rmrules", nil, "--", mixed.route().RuleTag)
	mixed.server = secondRef
	route()
	assertTarget("second")
	api("rmrules", nil, "--", mixed.route().RuleTag)
	mixed.clients = netip.MustParsePrefix("192.168.10.0/24")
	route()
	if body, err := request("http"); err == nil {
		t.Fatalf("client outside the allowed subnet reached %q", body)
	}
}
