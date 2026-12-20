package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProtectionPolicyAndReset(t *testing.T) {
	batch2Setup(t)
	u := batchPanelUser(batchPanel().regions()[0])
	u.Sub = key()
	u.Total = 750
	u.Base = 50
	u.PanelBase = map[string]int64{"old": 80}
	u.PanelBytes = map[string]int64{"old": 90}
	u.Devices = map[string]string{key(): "Mac"}
	batchSave(t, DB{Users: map[string]*User{"alice": u, "demo": {}}})
	p := Policy{}.effective()
	if p.Mode != "observe" {
		t.Fatal("unsafe default")
	}
	for _, action := range []string{"setPolicy", "monitor", "exempt", "secureReset"} {
		batchRequest(t, Request{Action: action, Name: "alice", Token: u.deviceRevision(), Policy: &p}, "member", 400)
	}
	q := Request{Action: "setPolicy", Policy: &p}
	p.Mode = "auto"
	p.Limit = 1
	batchRequest(t, q, "administrator", 400)
	p.Limit = 3
	batchRequest(t, q, "administrator", 200)
	batchRequest(t, q, "administrator", 400)
	if batch2Read(t).Policy.Mode != "auto" {
		t.Fatal("policy not persisted")
	}
	for _, a := range []string{"exempt", "monitor", "secureReset"} {
		v := batch2Read(t).Users["alice"]
		q = Request{Action: a, Name: "alice", Token: v.deviceRevision()}
		batchRequest(t, q, "administrator", 200)
		batchRequest(t, q, "administrator", 400)
		if batch2Read(t).Users["alice"].Protection.Exempt != (a == "exempt") {
			t.Fatal("exemption")
		}
	}
	v := batch2Read(t).Users["alice"]
	if v.Sub == u.Sub || len(v.Devices) != 0 || !v.Protection.Review || v.Total != 750 || v.Base != 50 || v.PanelBase["old"] != 80 || v.PanelBytes["old"] != 90 || v.Until != u.Until {
		t.Fatal("reset damaged account or retained access")
	}
	body := batchRequest(t, Request{Action: "state"}, "member", 200).Body.String()
	if !strings.Contains(body, v.Sub) || !strings.Contains(body, "ResetAt") || strings.Contains(body, "Protection") || strings.Contains(body, "Policy") || strings.Contains(body, "管理员重置") {
		t.Fatal("member response")
	}
}

func TestProtectionIndependentEvents(t *testing.T) {
	p := Policy{}.effective()
	now := time.Now().Unix()
	u := &User{Name: "alice", Sub: key()}
	a := Visit{At: now - 100, Link: "X", Hardware: "A", Client: "Mihomo", OS: "Windows"}
	b := Visit{At: now, Link: "X", Hardware: "B", Client: "Clash Verge", OS: "Windows"}
	u.History = []Visit{a}
	if u.evidence(b, false) != "" || u.evidence(a, true) != "" {
		t.Fatal("single signal counted")
	}
	b.Link = "Y"
	if u.evidence(b, true) != "" {
		t.Fatal("combined separate links")
	}
	b.Link = "X"
	u.Protection.Exempt = true
	u.assess(p, b, true)
	u.Protection.Exempt = false
	off := p
	off.Mode = "off"
	u.assess(off, b, true)
	if len(u.Protection.Hits) != 0 {
		t.Fatal("disabled protection counted")
	}
	for i, h := range []int64{0, 1, 6, 12, 18} {
		b.At = now + h*3600
		if u.assess(p, b, true) {
			t.Fatal("observe reset")
		}
		if len(u.Protection.Hits) != []int{1, 1, 1, 2, 3}[i] {
			t.Fatal("bad gap", i)
		}
	}
	if u.Protection.Events[2].Action != "观察达标，未重置" {
		t.Fatal("missing simulation")
	}
	u.Protection.expire(p, now+9*86400)
	if len(u.Protection.Hits) != 0 {
		t.Fatal("expired strikes")
	}
}

func TestProtectionSuccessfulFetch(t *testing.T) {
	batch2Setup(t)
	p := Policy{}.effective()
	p.Mode = "auto"
	now := time.Now().Unix()
	u := batchPanelUser(batchPanel().regions()[0])
	u.Sub = key()
	slot := key()
	u.Devices = map[string]string{slot: "Mac"}
	u.Links = map[string][]string{slot: {"vless://example"}}
	u.Bound = map[string]string{slot: identifier("B")}
	req := httptest.NewRequest("GET", "/s/"+u.Sub, nil)
	req.Header.Set("X-HWID", "B")
	req.Header.Set("User-Agent", "v2rayN/7 Windows")
	v := visitFor(req, u, now)
	for i, os := range []string{"macOS", "Windows", "macOS"} {
		u.History = append(u.History, Visit{At: now - 100 + int64(i), Link: v.Link, Hardware: "other", OS: os})
	}
	u.Protection.Hits = []int64{now - 86400, now - 43200}
	u.Protection.Last = now - 43200
	for _, guard := range []string{"review", "cooldown", "auto"} {
		u.Protection.Review = guard == "review"
		u.Protection.ResetAt = 0
		if guard == "cooldown" {
			u.Protection.ResetAt = now - 2*86400
		}
		batchSave(t, DB{Policy: p, Users: map[string]*User{"alice": u}})
		w := httptest.NewRecorder()
		serve(w, req)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		after := batch2Read(t).Users["alice"]
		if (after.Sub != u.Sub) != (guard == "auto") {
			t.Fatal("unexpected action", guard)
		}
		if guard == "auto" && (!after.Protection.Review || len(after.Devices) > 0 || len(after.Links) > 0 || len(after.Protection.Hits) > 0 || len(after.Protection.Events) != 1) {
			t.Fatal("reset incomplete")
		}
	}
	w := httptest.NewRecorder()
	serve(w, req)
	if w.Code != 404 {
		t.Fatal("old URL remains valid", w.Code)
	}
}

func TestSourceContinuity(t *testing.T) {
	batch2Setup(t)
	old, spans := activity, multiSource
	defer func() { activity, multiSource = old, spans }()
	p := batchPanel()
	panels = []Panel{p}
	r := p.regions()[0]
	u := batchPanelUser(r)
	d := DB{Users: map[string]*User{"alice": u}}
	email := r.email(u.syncID(), "device")
	now := time.Now().Unix()
	for i := int64(0); i <= 600; i += 30 {
		at := now + i
		activity = map[string]panelActivity{p.Name: {at: at, online: map[string]bool{email: true}, ips: map[string][]ipSample{email: {{"8.8.8.8", at}, {"9.9.9.9", at}, {"8.8.4.4", at}}}}}
		sampleSources(d, at)
	}
	if span := multiSource["device"]; span.last-span.start != 600 {
		t.Fatalf("span %+v", span)
	}
	if len(u.Protection.Events) != 1 || len(u.Protection.Hits) != 0 || u.Protection.ResetAt != 0 {
		t.Fatal("sustained sources should only alert, without subscription updates")
	}
	sampleSources(d, now+700)
	if len(multiSource) > 0 {
		t.Fatal("stale sample")
	}
}
