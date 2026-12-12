package runtime

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"sidegate/internal/domain"
)

// DNSRule projects a route rule onto DNS names. The digest also names its shared GeoSite file.
type DNSRule struct {
	Digest  string
	Domains []string
	Exit    domain.Exit
}

type DNSRoute struct {
	Rules   []DNSRule
	Default domain.Exit
}

// Key changes whenever the effective DNS policy changes, in rule order.
func (r DNSRoute) Key() string {
	var key strings.Builder
	fmt.Fprintln(&key, dnsAction(r.Default))
	for _, rule := range r.Rules {
		fmt.Fprintln(&key, rule.Digest, dnsAction(rule.Exit))
	}
	return key.String()
}

func dnsAction(exit domain.Exit) string {
	switch {
	case exit.Direct():
		return "direct"
	case exit.Block():
		return "return"
	default:
		return "hijack"
	}
}

func dnsOutboundTag(want corePlan) string {
	return fmt.Sprintf("%s%x", dnsOutPrefix, sha256.Sum256(marshal(dnsPolicyRules(want))))
}

func dnsOutbound(want corePlan) obj {
	return obj{"tag": dnsOutboundTag(want), "protocol": "dns", "settings": obj{
		"rewriteNetwork": "tcp", "rewriteAddress": dnsRelayHost, "rewritePort": dnsRelayPort,
		"rules": dnsPolicyRules(want),
	}}
}

func dnsPolicyRules(want corePlan) []obj {
	var rules []obj
	add := func(action string, names []string) {
		rule := obj{"action": action}
		if len(names) != 0 {
			rule["domain"] = names
		}
		switch action {
		case "return":
			rule["rCode"] = 5 // REFUSED for a Block exit.
		case "hijack":
			rule["qType"] = 1
			rules = append(rules, rule)
			suppress := obj{"action": "return", "qType": "28,64,65,255", "rCode": 0}
			if len(names) != 0 {
				suppress["domain"] = names
			}
			rules = append(rules, suppress)
			// This domain already matched. Preserve other RR types without applying later rules.
			rule = obj{"action": "direct"}
			if len(names) != 0 {
				rule["domain"] = names
			}
		}
		rules = append(rules, rule)
	}
	if want.DNS.Route == "" {
		names := []string{}
		for suffix := range strings.SplitSeq(want.DNS.Domains, "\n") {
			names = append(names, "domain:"+suffix)
		}
		add("hijack", names)
		add("direct", nil)
		return rules
	}
	for _, rule := range want.DNSRoute.Rules {
		add(dnsAction(rule.Exit), []string{siteRef(rule.Digest)})
	}
	add(dnsAction(want.DNSRoute.Default), nil)
	return rules
}
