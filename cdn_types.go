package main

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type CDNResult struct {
	IP              string     `json:"ip"`
	Delay           float64    `json:"delay"`
	Loss            float64    `json:"loss"`
	Speed           float64    `json:"speed"`
	Colo            string     `json:"colo"`
	TLSOK           bool       `json:"tlsOK"`
	Link            string     `json:"link"`
	Name            string     `json:"name"`
	Recommendation  bool       `json:"recommendation,omitempty"`
	Pinned          bool       `json:"pinned,omitempty"`
	Sources         []string   `json:"sources,omitempty"`
	SourceUpdatedAt *time.Time `json:"sourceUpdatedAt,omitempty"`
	HistorySamples  int        `json:"historySamples,omitempty"`
	Basis           string     `json:"basis,omitempty"`
	Cached          bool       `json:"cached,omitempty"`
}

func PublicCDNIP(raw string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("不是有效 IP：%s", raw)
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a) || netip.MustParsePrefix("198.18.0.0/15").Contains(a) ||
		netip.MustParsePrefix("192.0.2.0/24").Contains(a) || netip.MustParsePrefix("198.51.100.0/24").Contains(a) ||
		netip.MustParsePrefix("203.0.113.0/24").Contains(a) || netip.MustParsePrefix("240.0.0.0/4").Contains(a) ||
		netip.MustParsePrefix("2001:db8::/32").Contains(a) || netip.MustParsePrefix("0.0.0.0/8").Contains(a) {
		return "", fmt.Errorf("请提供有效的公网 IP：%s", raw)
	}
	return a.String(), nil
}
