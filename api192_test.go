package main

import (
	"slices"
	"testing"
)

func init() { fallbackCDN = "cdn.example.org"; legacyHost = "192.0.2.10" }
func Test192Ownership(t *testing.T) {
	p := Panel{Host: "192.0.2.10", Name: "192", Codes: []string{"tw", "us"}, Owner: key()}
	uid := identifier("test")
	legacy := "sx443-" + uid + "-" + identifier("phone") + "-usr"
	if p.regions()[1].owns(legacy) {
		t.Fatal("unapproved legacy client")
	}
	p.Migrated = []string{legacy}
	tw, us := p.regions()[0], p.regions()[1]
	if !us.owns(legacy) || tw.owns(legacy) || us.email(uid, "phone") != legacy {
		t.Fatal("legacy")
	}
	for _, r := range []Panel{tw, us} {
		n := r.email(uid, "new")
		if !r.owns(n) || r.owns(n+"x") || !sxName.MatchString(n) || slices.Contains(p.Migrated, n) {
			t.Fatal("new client")
		}
	}
}
