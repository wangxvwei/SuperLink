package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAutomaticSubscription(t *testing.T) {
	testDir(t)
	u := &User{Name: "test", Plan: Plan{GB: 10, Max: 2, TW: true, R: true}, Until: time.Now().Unix() + 3600, Devices: map[string]string{}}
	d := DB{Users: map[string]*User{"test": u}}
	if err := save(d); err != nil {
		t.Fatal(err)
	}
	sessions["testing"] = "test"
	defer delete(sessions, "testing")
	portal := func() string {
		r := httptest.NewRequest("POST", "/api", strings.NewReader(`{"Action":"state"}`))
		r.Header.Set("Cookie", "superlink=testing")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		serve(w, r)
		var got struct{ DB DB }
		json.Unmarshal(w.Body.Bytes(), &got)
		return got.DB.Users["test"].Sub
	}
	sub := portal()
	if len(sub) != 48 || portal() != sub {
		t.Fatal("unstable URL")
	}
	fetch := func(method, path, hw string) int {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("X-HWID", hw)
		w := httptest.NewRecorder()
		serve(w, r)
		return w.Code
	}
	if fetch("HEAD", "/s/"+sub, "x") != 200 {
		t.Fatal("head")
	}
	d, _ = readDB()
	u = d.Users["test"]
	if len(u.Devices) != 0 {
		t.Fatal("premature device")
	}
	legacy := key()
	u.Devices[legacy] = "old"
	u.Links = map[string][]string{legacy: {"vless://test"}}
	if err := save(d); err != nil {
		t.Fatal(err)
	}
	if fetch("GET", "/s/"+sub, "a") != 200 || fetch("GET", "/sub/"+legacy, "a") != 200 {
		t.Fatal("old link")
	}
	d, _ = readDB()
	u = d.Users["test"]
	if len(u.Devices) != 1 {
		t.Fatal("duplicate")
	}
	token, _ := u.allocate(identifier("b"), "phone")
	u.Links[token] = []string{"vless://test"}
	save(d)
	if fetch("GET", "/s/"+sub, "b") != 200 || fetch("GET", "/s/"+sub, "c") != 403 || fetch("GET", "/sub/"+token, "") != 404 {
		t.Fatal("device limit")
	}
	u.Total, u.Used = 1000000000, 1
	if err := save(d); err != nil {
		t.Fatal(err)
	}
	reset := func(cookie string) int {
		r := httptest.NewRequest("POST", "/api", strings.NewReader(`{"Action":"resetSub","Token":"`+sub+`"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Cookie", "superlink="+cookie)
		w := httptest.NewRecorder()
		serve(w, r)
		return w.Code
	}
	if reset("invalid") != 400 || reset("testing") != 200 || reset("testing") != 400 {
		t.Fatal("reset authorization or stale request")
	}
	next := portal()
	for _, suffix := range []string{"", "?format=v2rayn", "?format=clash"} {
		if fetch("GET", "/s/"+sub+suffix, "a") != 404 || fetch("HEAD", "/s/"+next+suffix, "a") != 200 {
			t.Fatal("reset URL", suffix)
		}
	}
	if fetch("GET", "/sub/"+legacy, "a") != 404 {
		t.Fatal("legacy URL survived")
	}
	d, _ = readDB()
	u = d.Users["test"]
	if len(u.Devices) != 0 || len(u.Links) != 0 || u.Total != 1000000000 || u.Used != 1 {
		t.Fatal("reset did not clear devices or altered usage")
	}
	if _, ok := u.allocate(identifier("c"), "phone"); !ok {
		t.Fatal("new device rejected after reset")
	}
}

func TestLegacyDeviceUpgrade(t *testing.T) {
	testDir(t)
	code, slot := key(), key()
	u := &User{Name: "alice", Sub: code, Plan: Plan{GB: 1, Max: 1}, Until: time.Now().Unix() + 3600,
		Devices: map[string]string{slot: "legacy"}, Links: map[string][]string{slot: {"vless://test"}}}
	if err := save(DB{Users: map[string]*User{"alice": u}}); err != nil {
		t.Fatal(err)
	}
	fetch := func(path, ua, hw string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", path+"?format=v2rayn", nil)
		r.Header.Set("User-Agent", ua)
		r.Header.Set("X-HWID", hw)
		w := httptest.NewRecorder()
		serve(w, r)
		if w.Code != want {
			t.Fatalf("ua %q, HWID %q: got %d want %d", ua, hw, w.Code, want)
		}
	}
	legacy, personal := "/sub/"+slot, "/s/"+code
	fetch("/s//sub/"+code, "Chrome", "", 404)
	fetch(legacy, "FlClash Mihomo/1 Windows", "", 200)
	fetch(legacy, "curl", "", 200)
	fetch(personal, "v2rayN", "other", 403)
	fetch(personal, "Mihomo/2 Windows", "hw", 200)
	fetch(personal, "Mihomo/2 Windows", "other", 403)
	fetch(personal, "v2rayN", "hw", 200)
	fetch(legacy, "Mihomo/2 Windows", "other", 403)
	d, err := readDB()
	if err != nil || len(d.Users["alice"].Devices) != 1 || d.Users["alice"].Bound[slot] != identifier("hw") {
		t.Fatal("device upgrade did not retain the original slot")
	}
}

func testDir(t *testing.T) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := os.Chdir(old); e != nil {
			t.Error(e)
		}
	})
}

func TestCopiedSubscriptionDevices(t *testing.T) {
	testDir(t)
	sub := key()
	u := &User{Name: "alice", Sub: sub, Plan: Plan{Max: 2, GB: 10}, Until: time.Now().Unix() + 600}
	d := DB{Users: map[string]*User{"alice": u}}
	batchSave(t, d)
	get := func(path, hw string, want int) string {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("User-Agent", "v2rayN/7.25.6")
		r.Header.Set("X-HWID", hw)
		// Allow allocation but skip waiting for an external panel in this test.
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		w := httptest.NewRecorder()
		serve(w, r.WithContext(ctx))
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
		return w.Body.String()
	}
	read := func() *User {
		d, err := readDB()
		if err != nil {
			t.Fatal(err)
		}
		return d.Users["alice"]
	}
	base := "/s/" + sub
	a, b := key()[:32], key()[:32]
	win, mac := base+"?device="+a, base+"?format=v2rayn&device="+b
	get(base+"?device=bad", "", 400)
	get(win+"&device="+b, "", 400)
	get(win, "", 200)
	get(mac, "", 200)
	u = read()
	first, second := u.boundSlot("ua:link:"+a), u.boundSlot("ua:link:"+b)
	if len(u.Devices) != 2 || first == "" || second == "" || first == second {
		t.Fatal("identical user agents must have independent slots")
	}
	u.Links = map[string][]string{first: {"vless://windows"}, second: {"vless://mac"}}
	d.Users["alice"] = u
	batchSave(t, d)
	one, two := get(win, "", 200), get(mac, "", 200)
	if get(base+"/"+a+"/v2rayn", "", 200) != one || get(base+"/"+b+"/auto", "", 200) != two {
		t.Fatal("path-based links did not reuse bindings")
	}
	get(base+"/"+a+"/auto?device="+b, "", 404)
	if one == "" || two == "" || one == two || one != get(win+"&format=v2rayn", "", 200) {
		t.Fatal("subscription data crossed devices")
	}
	get(base+"?device="+key()[:32], "", 403)
	if get(mac, "hw", 200) != two || get(base+"?device="+key()[:32], "hw", 200) != two {
		t.Fatal("HWID must reuse its slot")
	}
	if get(win, "", 200) != one {
		t.Fatal("other device was changed")
	}
	// An existing client using the old shared address must keep its original slot.
	delete(u.Devices, second)
	delete(u.Bound, second)
	delete(u.Links, second)
	delete(u.Auto, second)
	u.Bound[first], _ = clientFingerprint("v2rayN/7.25.6")
	batchSave(t, d)
	get(mac, "", 200)
	if get(base, "", 200) != one || len(read().Devices) != 2 {
		t.Fatal("old and new address should coexist")
	}
}
