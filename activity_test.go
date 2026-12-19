package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestActivityPrivacyAndEnforcement(t *testing.T) {
	batch2Setup(t)
	old, proxy := activity, trustedProxy
	defer func() { activity, trustedProxy = old, proxy }()
	p := batchPanel()
	panels = []Panel{p}
	r := p.regions()[0]
	u := batchPanelUser(r)
	u.Sub = key()
	slot := key()
	u.Devices = map[string]string{slot: "computer"}
	u.Links = map[string][]string{slot: {"vless://test"}}
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	req := httptest.NewRequest("GET", "/s/"+u.Sub, nil)
	req.Header.Set("User-Agent", "v2rayN/7 Windows")
	req.RemoteAddr = "192.168.0.1:5000"
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 8.8.8.8")
	if fetchIP(req) != "192.168.0.1" {
		t.Fatal("untrusted forwarded address")
	}
	trustedProxy = netip.MustParseAddr("192.168.0.1")
	w := httptest.NewRecorder()
	serve(w, req)
	if w.Code != 200 || batch2Read(t).Users["alice"].Fetch[slot].IP != "8.8.8.8" {
		t.Fatal("fetch not recorded")
	}
	c := batchClient(r, u, slot)
	now := time.Now().Unix()
	disabled := false
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		switch path {
		case "clients/onlines":
			return []string{c.Email, "unrelated"}
		case "server/clientIps":
			return []clientSources{
				{c.Email, []ipSample{{"1.1.1.1", now}, {"::ffff:1.1.1.1", now}, {"8.8.4.4", now * 1000}, {"9.9.9.9", now}, {"192.168.1.1", now}, {"104.16.0.1", now}, {"7.7.7.7", now - 200}, {"invalid", now}}},
				{"unrelated", []ipSample{{"4.4.4.4", now}}}}
		case "clients/bulkDisable":
			var data struct{ Emails []string }
			batchBody(t, req, &data)
			if len(data.Emails) != 1 || data.Emails[0] != c.Email {
				t.Fatal("wrong disable target")
			}
			disabled = true
			return nil
		case "clients/list":
			return []any{map[string]any{"email": c.Email, "enable": false, "traffic": map[string]any{"enable": false}}}
		default:
			t.Fatalf("unexpected request %s", path)
		}
		return nil
	})
	a := p.pollActivity()
	activity = map[string]panelActivity{p.Name: a}
	if a.online["unrelated"] {
		t.Fatal("foreign credentials")
	}
	if v := u.presence(slot, now); len(v.IPs) != 3 || v.Status != "在线" {
		t.Fatalf("invalid activity %+v", v)
	}
	if v := u.presence(slot, now+100); v.Status != "未知" {
		t.Fatal("stale sample")
	}
	member := batchRequest(t, Request{Action: "state"}, "member", 200).Body.String()
	admin := batchRequest(t, Request{Action: "state"}, "administrator", 200).Body.String()
	for _, s := range []string{"8.8.8.8", "9.9.9.9", "IPs", "Sample", "Presence", "Devices", "Fetch", "Usage", "DeviceRevision", "Bound", "LegacyUsage"} {
		if strings.Contains(member, s) || !strings.Contains(admin, s) {
			t.Fatalf("privacy: %s", s)
		}
	}
	if strings.Contains(member, "在线") || strings.Contains(member, "v2rayN · Windows") || strings.Contains(member, slot) {
		t.Fatal("private status in member response")
	}
	q := Request{Action: "pauseDevice", Name: "alice", Token: slot}
	batchRequest(t, q, "member", 400)
	batchRequest(t, q, "administrator", 200)
	w = httptest.NewRecorder()
	serve(w, req)
	if w.Code != 403 {
		t.Fatal("paused subscription allowed")
	}
	if err := r.syncRegion([]panelClient{c}, map[int]inbound{1: batchReality()}); err != nil || !disabled {
		t.Fatal("disable not confirmed", err)
	}
	q.Action = "drop"
	batchRequest(t, q, "member", 400)
	q.Action = "resumeDevice"
	batchRequest(t, q, "member", 400)
	batchRequest(t, q, "administrator", 200)
	if batch2Read(t).Users["alice"].Paused[slot] {
		t.Fatal("not resumed")
	}
	q.Action = "drop"
	batchRequest(t, q, "administrator", 200)
	v := batch2Read(t).Users["alice"]
	if len(v.Fetch)+len(v.Devices)+len(v.Paused) != 0 {
		t.Fatal("removed device metadata retained")
	}
}

func TestPartialPanelActivity(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	panels = []Panel{p}
	u := batchPanelUser(p.regions()[0])
	now := time.Now().Unix()
	old := activity
	defer func() { activity = old }()
	activity = map[string]panelActivity{}
	if u.presence("device", now).Status != "未知" {
		t.Fatal("missing panel")
	}
	activity[p.Name] = panelActivity{at: now, online: map[string]bool{}}
	if u.presence("device", now).Status != "离线" {
		t.Fatal("offline status")
	}
	activity[p.Name].online[p.regions()[0].email(u.syncID(), "device")] = true
	if v := u.presence("device", now); v.Status != "在线" || !v.Partial {
		t.Fatal("missing IP data")
	}
}
