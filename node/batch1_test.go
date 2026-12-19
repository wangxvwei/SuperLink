package node

import (
	"strings"
	"testing"
)

func TestBatch1MalformedNodeURLs(t *testing.T) {
	const secret = "fixture-credential"
	for _, link := range []string{"hy2://" + secret + "@:443", "hysteria2://" + secret + "@example.org"} {
		if _, err := DecodeHY2URL(link); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("HY2 accepted a missing host or port or exposed a credential")
		}
	}
	for _, link := range []string{
		"vless://" + secret + "@example.org:bad",
		"vless://" + secret + "@exa%mple.org:443",
		"hy2://" + secret + "@example.org:443",
		"vless://" + secret + "@example.org:443?support-x25519mlkem768=" + secret,
	} {
		if _, err := DecodeVLESSURL(link); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatal("VLESS accepted malformed input or exposed a credential")
		}
	}
}
