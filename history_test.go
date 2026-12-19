package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMemberPrivacyNoticeAndDeviceReset(t *testing.T) {
	batch2Setup(t)
	now := time.Now().Unix()
	a, b := key(), key()
	u := &User{Name: "alice", Sub: key(), Until: now + 3600, Plan: Plan{GB: 10, Max: 2}, Used: 1.25, Total: 1250000000, Base: 100,
		Devices: map[string]string{a: "PC", b: "Mac"}, Auto: map[string]bool{a: true}, Bound: map[string]string{a: "ua:link:secret"}, Paused: map[string]bool{b: true},
		Links: map[string][]string{a: {"vless://example"}}, PanelLinks: map[string]map[string][]string{"test": {a: {"credential"}}}, PanelBytes: map[string]int64{"old": 71}, PanelBase: map[string]int64{"old": 6},
		Usage: map[string]int64{a: 100}, Fetch: map[string]FetchInfo{a: {At: now, Client: "private-client", IP: "8.8.8.8"}},
		History: []Visit{{At: now, Client: "history-only", Hardware: "private-hwid", Link: "abcdefghabcdefgh"}}}
	batchSave(t, DB{Users: map[string]*User{"alice": u, "demo": {}, "other": {Sub: key(), Devices: map[string]string{key(): "other"}}}})
	q := Request{Action: "clearDevices", Name: "alice", Token: u.deviceRevision()}
	for _, action := range []string{"history", "setNotice", "drop", "clearDevices"} {
		for _, session := range []string{"member", ""} {
			batchRequest(t, Request{Action: action, Name: "alice", Token: a}, session, 400)
		}
	}
	text := "新公告 <script>alert(1)</script>"
	notice := Request{Action: "setNotice", NoticeText: &text}
	batchRequest(t, notice, "administrator", 200)
	batchRequest(t, notice, "administrator", 400)
	if strings.Contains(batchRequest(t, Request{Action: "state"}, "", 200).Body.String(), "新公告") {
		t.Fatal("anonymous notice leak")
	}
	member := batchRequest(t, Request{Action: "state"}, "member", 200).Body.String()
	for _, key := range []string{a, b, "Devices", "Bound", "Auto", "Max", "Paused", "Usage", "Links", "Presence", "Fetch", "History", "private-client", "8.8.8.8", "Sharing", "history-only", "other"} {
		if strings.Contains(member, key) {
			t.Fatalf("member exposed %s", key)
		}
	}
	if !strings.Contains(member, "新公告") || !strings.Contains(member, u.Sub) {
		t.Fatal("missing member fields")
	}
	history := batchRequest(t, Request{Action: "history", Name: "alice"}, "administrator", 200).Body.String()
	if strings.Contains(history, "private-hwid") || !strings.Contains(history, "history-only") || strings.Contains(history, "abcdefghabcdefgh") {
		t.Fatal("history redaction")
	}
	notice.Token = batch2Read(t).Notice.ID
	text = strings.Repeat("字", 501)
	batchRequest(t, notice, "administrator", 400)
	text = ""
	batchRequest(t, notice, "administrator", 200)
	if batch2Read(t).Notice.Text != "" {
		t.Fatal("withdraw")
	}
	batchRequest(t, Request{Action: "clearDevices", Name: "alice", Token: "stale"}, "administrator", 400)
	batchRequest(t, q, "administrator", 200)
	batchRequest(t, q, "administrator", 400)
	d := batch2Read(t)
	v := d.Users["alice"]
	if len(v.Devices)+len(v.Paused)+len(v.Fetch)+len(v.Auto)+len(v.Links)+len(v.PanelLinks)+len(v.Bound)+len(v.Usage) != 0 {
		t.Fatal("residual registration")
	}
	if v.Sub != u.Sub || v.Until != u.Until || v.Total != u.Total || v.Base != u.Base || v.Used != u.Used || v.PanelBase["old"] != 6 || v.PanelBytes["old"] != 71 || len(d.Users["other"].Devices) != 1 {
		t.Fatal("unrelated state changed")
	}
	if _, ok := v.allocate("ua:link:new", "client"); !ok {
		t.Fatal("registration after clear failed")
	}
}

func TestVisitAnalysis(t *testing.T) {
	now := time.Now().Unix()
	u := &User{Name: "alice"}
	makeVisit := func(agent, hw string) Visit {
		r := httptest.NewRequest("GET", "/s/"+strings.Repeat("1", 48)+"?format=v2rayn&device=sample", nil)
		r.Header.Set("User-Agent", agent)
		r.Header.Set("X-HWID", hw)
		return visitFor(r, u, now)
	}
	a := makeVisit("v2rayN/7.25.6 Windows", "unique-device")
	b := makeVisit("Shadowrocket/2.2 iPhone", "")
	if a.Version != "7.25.6" || a.OS != "Windows" || b.Client != "Shadowrocket" || b.Version != "2.2" {
		t.Fatal("client parsing")
	}
	u.addVisit(a)
	u.addVisit(a)
	if len(u.History) != 1 || u.History[0].Count != 2 {
		t.Fatal("deduplication")
	}
	for i := 0; i < 4; i++ {
		v := a
		v.Version = key()
		v.IP = key()
		u.addVisit(v)
	}
	if u.sharing(now) != "" {
		t.Fatal("IP or version false positive")
	}
	u.addVisit(b)
	u.addVisit(a)
	u.addVisit(b)
	if u.sharing(now) == "" || u.sharing(now+86401) != "" {
		t.Fatal("alternation window")
	}
	u.History = []Visit{a, makeVisit("v2rayN/7.25.6 Windows", "another-device")}
	if u.sharing(now) == "" {
		t.Fatal("HWID change")
	}
	u.History[1].Link = "different"
	if u.sharing(now) != "" {
		t.Fatal("different links conflated")
	}
	raw, _ := json.Marshal(u.History)
	if strings.Contains(string(raw), "unique-device") || strings.Contains(string(raw), "sample") {
		t.Fatal("raw identifier stored")
	}
	for i := 0; i < 600; i++ {
		v := a
		v.Link = key()
		u.addVisit(v)
	}
	if len(u.History) != historyLimit {
		t.Fatal("unbounded history")
	}
	d := DB{Users: map[string]*User{"alice": u}}
	if !d.pruneVisits(now+historyAge) || len(u.History) > 0 {
		t.Fatal("retention")
	}
}

func TestDeviceRevisionAfterResume(t *testing.T) {
	u := User{Name: "alice", Devices: map[string]string{"a": "PC"}, Paused: map[string]bool{"a": true}}
	paused := u.deviceRevision()
	delete(u.Paused, "a")
	resumed := u.deviceRevision()
	u.Paused = nil // Empty Paused is omitted on disk.
	if resumed == paused || resumed != u.deviceRevision() {
		t.Fatal("device revision must change on resume and survive reload")
	}
}
