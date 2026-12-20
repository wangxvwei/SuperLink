package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func batch2Setup(t *testing.T) {
	t.Helper()
	testDir(t)
	oldSessions, oldFailures, oldPending := sessions, passwordFailures, pending
	oldPanels, oldViews, oldDeliver := panels, views, deliver
	sessions = map[string]string{"administrator": "admin", "member": "alice"}
	passwordFailures = map[string]passwordFailure{}
	pending = map[string]*challenge{}
	panels = nil
	views = map[string]PanelView{}
	deliver = func(mailbox, string, string) error {
		return errors.New("unexpected mail delivery")
	}
	batchPanelHTTP(t, func(string, *http.Request) any {
		t.Fatal("unexpected panel request")
		return nil
	})
	t.Cleanup(func() {
		lock.Lock()
		defer lock.Unlock()
		sessions, passwordFailures, pending = oldSessions, oldFailures, oldPending
		panels, views, deliver = oldPanels, oldViews, oldDeliver
	})
}

func batch2Read(t *testing.T) DB {
	t.Helper()
	d, err := readDB()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBatch2Quota(t *testing.T) {
	batch2Setup(t)
	p := batchPanel().regions()[0]
	old := batchPanelUser(p)
	old.Name, old.Devices = "legacy", nil
	old.Total, old.Base = 900, 700
	old.Plan.Days = 1
	d := DB{NoInvite: true, Default: old.Plan, Users: map[string]*User{"demo": {}, "legacy": old}}
	batchSave(t, d)
	batchRequest(t, Request{Action: "register", Name: "alice", Password: "local fixture password"}, "", 200)
	d = batch2Read(t)
	u := d.Users["alice"]
	if u.PanelBase == nil || len(u.PanelBase) != 0 || u.clientLimit("new") != 1e9 {
		t.Fatal("registered user needs an empty per-client baseline after saving and reading")
	}
	if old := d.Users["legacy"]; old.PanelBase != nil || old.clientLimit("new") != 1e9+700 {
		t.Fatal("legacy user must retain the global baseline")
	}
	if !u.AwaitingApproval || u.active() {
		t.Fatal("not awaiting approval")
	}
	view := PanelView{Routes: []string{p.Name}}
	view.Available.R = 1
	views[p.Name] = view
	approve := Request{Action: "approve", Name: "alice", Token: u.deviceRevision()}
	batchRequest(t, approve, "member", 400)
	batchRequest(t, Request{Action: "renew", Name: "alice"}, "administrator", 400)
	batchRequest(t, approve, "administrator", 200)
	batchRequest(t, approve, "administrator", 400)
	d = batch2Read(t)
	u = d.Users["alice"]
	if !u.active() {
		t.Fatal("approval failed")
	}
	originalExpiry := u.Until
	u.Total, u.Base = 900, 700
	u.Devices = map[string]string{"device": "phone", "new": "tablet"}
	c, newClient := batchClient(p, u, "device"), batchClient(p, u, "new")
	c.Traffic.Down = 600
	u.PanelBytes = map[string]int64{c.Email: 600}
	batchSave(t, d)
	w := batchRequest(t, Request{Action: "renew", Name: "alice"}, "administrator", 200)
	if strings.Contains(w.Body.String(), c.Email) || !strings.Contains(w.Body.String(), `"PanelBase":null`) {
		t.Fatal("API must clear internal baseline data")
	}
	d = batch2Read(t)
	u = d.Users["alice"]
	if u.Until != originalExpiry+86400 || u.Base != 900 || u.Used != 0 || !maps.Equal(u.PanelBase, map[string]int64{c.Email: 600}) ||
		!maps.Equal(u.PanelBytes, u.PanelBase) || u.clientLimit(newClient.Email) != 1e9 {
		t.Fatal("renewal must preserve high-water marks and snapshot limits by client")
	}
	batchRequest(t, Request{Action: "renew", Name: "legacy"}, "administrator", 200)
	if legacy := batch2Read(t).Users["legacy"]; legacy.PanelBase == nil || legacy.clientLimit("new") != 1e9 {
		t.Fatal("renewal without recorded counters must persist an empty baseline")
	}

	want := map[string]int64{c.Email: 1e9 + 600, newClient.Email: 1e9}
	clients := map[string]*panelClient{c.Email: &c, newClient.Email: &newClient}
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		if path == "clients/list" {
			return []panelClient{c, newClient}
		}
		email, ok := strings.CutPrefix(path, "clients/update/")
		if !ok || clients[email] == nil {
			t.Fatalf("unexpected panel operation %s", path)
		}
		var data struct{ TotalGB, ExpiryTime int64 }
		batchBody(t, req, &data)
		if data.TotalGB != want[email] {
			t.Fatal("client limit used the wrong baseline")
		}
		clients[email].TotalGB, clients[email].ExpiryTime = data.TotalGB, data.ExpiryTime
		return nil
	})
	ins := map[int]inbound{1: batchReality()}
	if err := p.syncRegion([]panelClient{c, newClient}, ins); err != nil {
		t.Fatal(err)
	}
	if u = batch2Read(t).Users["alice"]; !u.ready("device") || !u.ready("new") {
		t.Fatal("both device limits must pass readback and publish links")
	}
	c.Traffic.Down = 500
	after, err := p.record([]panelClient{c, newClient}, ins)
	if !errors.Is(err, errTrafficReset) || after.Users["alice"].Total != 900 ||
		after.Users["alice"].PanelBytes[c.Email] != 600 || after.Users["alice"].Used != 0 {
		t.Fatal("counter regression must warn and preserve the high-water mark")
	}

	slot := "download-fixture"
	u = &User{Name: "header", Sub: key(), Base: 700, Total: 100, Plan: Plan{GB: 1, Max: 1},
		Until: time.Now().Add(time.Hour).Unix(), Devices: map[string]string{slot: "Clash"},
		Bound: map[string]string{slot: "ua:" + identifier("Clash")},
		Links: map[string][]string{slot: {"hysteria2://abc@example.org:443?sni=example.org#HY2"}}}
	batchSave(t, DB{Users: map[string]*User{u.Name: u}})
	r := httptest.NewRequest("GET", "/s/"+u.Sub+"?format=v2rayn", nil)
	r.Header.Set("User-Agent", "Clash")
	w = httptest.NewRecorder()
	serve(w, r)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Subscription-Userinfo"), "download=0;") {
		t.Fatal("subscription download must be clamped to zero")
	}
}

func TestBatch2DeviceUsage(t *testing.T) {
	batch2Setup(t)
	panels = []Panel{batchPanel()}
	regions := panels[0].regions()
	u := batchPanelUser(regions[0])
	u.Sub = "fixture"
	tw := regions[0].email(u.syncID(), "device")
	us := regions[1].email(u.syncID(), "device")
	u.Usage = map[string]int64{"device": 30}
	u.PanelBytes = map[string]int64{tw: 100, us: 200}
	u.Total, u.Base = 330, 50
	batchSave(t, DB{Users: map[string]*User{"alice": u}})
	check := func(w *httptest.ResponseRecorder, want int64, legacy bool) {
		t.Helper()
		var result struct{ DB DB }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.DB.Users["alice"].LegacyUsage != legacy {
			t.Fatalf("expected historical device usage: %v", legacy)
		}
		if got := result.DB.Users["alice"].Usage; !maps.Equal(got, map[string]int64{"device": want}) {
			t.Fatalf("device usage = %v, want %d", got, want)
		}
	}
	check(batchRequest(t, Request{Action: "state"}, "administrator", 200), 330, true)
	check(batchRequest(t, Request{Action: "renew", Name: "alice"}, "administrator", 200), 0, false)
	d := batch2Read(t)
	u = d.Users["alice"]
	u.PanelBytes[tw], u.PanelBytes[us] = 90, 240
	batchSave(t, d)
	check(batchRequest(t, Request{Action: "state"}, "administrator", 200), 40, false)
}

func TestAdminRemark(t *testing.T) {
	batch2Setup(t)
	u := &User{Name: "alice", Sub: key(), Plan: Plan{GB: 1, Max: 1}, Until: time.Now().Unix() + 600, Hash: hash("password")}
	slot, _ := u.allocate("ua:"+identifier("Clash · Windows"), "Clash · Windows")
	u.Links = map[string][]string{slot: {"vless://test"}}
	batchSave(t, DB{Users: map[string]*User{"alice": u, "demo": {}}})
	q := Request{Action: "setRemark", Name: "alice"}
	batchRequest(t, q, "administrator", 400)
	remark := "private-note"
	q.AdminRemark = &remark
	batchRequest(t, q, "member", 403)
	batchRequest(t, q, "", 403)
	batchRequest(t, q, "administrator", 200)
	remark = strings.Repeat("字", 301)
	batchRequest(t, q, "administrator", 400)
	state := Request{Action: "state"}
	if !strings.Contains(batchRequest(t, state, "administrator", 200).Body.String(), "private-note") {
		t.Fatal("missing admin remark")
	}
	for _, session := range []string{"member", ""} {
		if strings.Contains(batchRequest(t, state, session, 200).Body.String(), "AdminRemark") {
			t.Fatal("private remark exposed")
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/s/"+u.Sub+"?format=v2rayn", nil)
	r.Header.Set("User-Agent", "FlClash/1.0 Windows")
	subscription(w, r)
	if w.Code != 200 || w.Body.String() != base64.StdEncoding.EncodeToString([]byte("vless://test")) || strings.Contains(w.Header().Get("Content-Disposition"), "private-note") {
		t.Fatal("subscription changed")
	}
	renamed := batchRequest(t, Request{Action: "rename", Name: "AliceNew", Password: "password"}, "member", 200)
	after := batch2Read(t).Users["AliceNew"]
	if strings.Contains(renamed.Body.String(), "AdminRemark") || after.AdminRemark != "private-note" || after.Sub != u.Sub {
		t.Fatal("incorrect remark after rename")
	}
	q.Name = "AliceNew"
	remark = ""
	batchRequest(t, q, "administrator", 200)
	if batch2Read(t).Users[q.Name].AdminRemark != "" {
		t.Fatal("failed to clear remark")
	}
}

func TestBatch2InviteAndEmail(t *testing.T) {
	batch2Setup(t)
	alice := &User{Name: "alice", Email: "old@example.org", Sub: "fixture"}
	d := DB{Invite: "old-fixture-invite", Users: map[string]*User{
		"alice": alice, "demo": {}, "bob": {Name: "bob", Email: "BOB@example.org"},
	}}
	batchSave(t, d)
	rotate := Request{Action: "rotateInvite"}
	batchRequest(t, rotate, "member", 403)
	w := batchRequest(t, rotate, "administrator", 200)
	invite := batch2Read(t).Invite
	if invite == d.Invite || len(invite) < 12 || !strings.Contains(w.Body.String(), invite) {
		t.Fatal("rotation must return the updated invitation")
	}
	if strings.Contains(batchRequest(t, Request{Action: "state"}, "member", 200).Body.String(), invite) {
		t.Fatal("invitation exposed to a member")
	}

	custom := Request{Action: "setInvite", Invite: "测试Invite2026!&"}
	batchRequest(t, custom, "member", 403)
	for _, bad := range []string{"", "short", "invalid invite code", strings.Repeat("a", 65)} {
		batchRequest(t, Request{Action: "setInvite", Invite: bad}, "administrator", 400)
	}
	batchRequest(t, custom, "administrator", 200)
	inviteDB := batch2Read(t)
	if !custom.eligible(inviteDB) || (Request{Invite: invite}).eligible(inviteDB) || inviteDB.NoInvite || inviteDB.Users["alice"].Sub != "fixture" {
		t.Fatal("custom invite did not replace old invite cleanly")
	}
	if strings.Contains(batchRequest(t, Request{Action: "state"}, "", 200).Body.String(), custom.Invite) {
		t.Fatal("public invite leak")
	}
	email := Request{Action: "setEmail", Name: "alice"}
	batchRequest(t, email, "member", 403)
	batchRequest(t, email, "administrator", 400)
	next := " Bob@EXAMPLE.ORG "
	email.TargetEmail = &next
	batchRequest(t, email, "administrator", 400)
	next = "bad address"
	batchRequest(t, email, "administrator", 400)
	next = " New@EXAMPLE.ORG "
	for _, name := range []string{"demo", "admin", "missing"} {
		rejected := email
		rejected.Name = name
		batchRequest(t, rejected, "administrator", 400)
	}

	oldKey := alice.resetKey()
	ch := &challenge{code: "123456", expires: time.Now().Add(time.Minute), attempts: 5}
	pending[oldKey] = ch
	if err := os.Mkdir("state.tmp", 0700); err != nil {
		t.Fatal(err)
	}
	batchRequest(t, email, "administrator", 400)
	if pending[oldKey] != ch || batch2Read(t).Users["alice"].Email != alice.Email {
		t.Fatal("failed save changed the binding or reset challenge")
	}
	if err := os.Remove("state.tmp"); err != nil {
		t.Fatal(err)
	}
	batchRequest(t, email, "administrator", 200)
	updated := batch2Read(t).Users["alice"]
	if updated.Email != "new@example.org" || pending[oldKey] != nil {
		t.Fatal("successful update must normalize the address and invalidate the old challenge")
	}
	pending[updated.resetKey()] = ch
	next = ""
	batchRequest(t, email, "administrator", 200)
	if batch2Read(t).Users["alice"].Email != "" || pending[updated.resetKey()] != nil {
		t.Fatal("explicit empty email must clear both binding and prior challenge")
	}
}

func batch2PanelRequest(t *testing.T, action, session string, p Panel, status int) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/panels?action="+action, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: "superlink", Value: session})
	w := httptest.NewRecorder()
	serve(w, r)
	if w.Code != status {
		t.Fatalf("panel %s: got status %d, want %d", action, w.Code, status)
	}
	return w
}

func TestPanelPlanAndCache(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	panels = []Panel{p}
	views[p.Name] = p.view()
	route := p.regions()[0].Name
	u := batchPanelUser(p.regions()[0])
	u.Plan.Days = 30
	u.Links = map[string][]string{"device": {"legacy"}}
	u.PanelLinks = map[string]map[string][]string{route: {"device": {"old"}}, "other": {"device": {"keep"}}}
	d := DB{Default: u.Plan, Users: map[string]*User{"demo": {}, "alice": u}}
	batchSave(t, d)
	x := inbound{ID: 5, Enable: true, Port: 443, Protocol: "vless"}
	x.StreamSettings.Network, x.StreamSettings.Security = "xhttp", "tls"
	x.StreamSettings.XHTTPSettings.Host = "cdn.example.org"
	available := []inbound{x}
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		if path == "inbounds/list" {
			return available
		}
		return []panelClient{}
	})
	update := Panel{Name: p.Name, X: 5}
	d.Default.X = true
	batchSave(t, d)
	batch2PanelRequest(t, "update", "administrator", update, 409) // user needs Reality
	d.Default.X, u.Plan.X = false, true
	batchSave(t, d)
	batch2PanelRequest(t, "update", "administrator", update, 409) // default needs Reality
	if _, err := os.Stat(panelFile); !os.IsNotExist(err) || panels[0].R != 1 || !batch2Read(t).Users["alice"].ready("device") {
		t.Fatal("rejected update changed panel or cache")
	}
	r := batchReality()
	r.ID = 4
	available = append(available, r)
	update.R = 4
	if err := os.Mkdir(panelFile+".new", 0700); err != nil {
		t.Fatal(err)
	}
	batch2PanelRequest(t, "update", "administrator", update, 500)
	if panels[0].R != 1 || !slices.Equal(batch2Read(t).Users["alice"].deviceLinks("device"), []string{"legacy", "old"}) {
		t.Fatal("failed panel write must restore the previous cache")
	}
	if err := os.Remove(panelFile + ".new"); err != nil {
		t.Fatal(err)
	}
	batch2PanelRequest(t, "update", "administrator", update, 200)
	got := batch2Read(t).Users["alice"]
	if got.ready("device") || len(got.deviceLinks("device")) != 0 || !slices.Equal(got.PanelLinks["other"]["device"], []string{"keep"}) {
		t.Fatal("replaced inbound must invalidate cached nodes and preserve unrelated routes")
	}
}

func TestPanelSameIDCache(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	p.X = 5
	panels = []Panel{p}
	route := p.regions()[0]
	r := batchReality()
	x := inbound{ID: p.X, Enable: true, Port: 443, Protocol: "vless"}
	x.StreamSettings.Network, x.StreamSettings.Security = "xhttp", "tls"
	x.StreamSettings.XHTTPSettings.Host = "cdn.example.org"
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		if path == "inbounds/list" {
			return []inbound{r, x}
		}
		return []panelClient{}
	})
	a, b := batchPanelUser(route), batchPanelUser(route)
	b.Name, b.Plan.R, b.Plan.X = "bob", false, true
	for _, u := range []*User{a, b} {
		u.Links = map[string][]string{"device": {"legacy"}}
		u.PanelLinks = map[string]map[string][]string{route.Name: {"device": {"old"}}}
	}
	d := DB{Users: map[string]*User{"demo": {Plan: a.Plan}, "alice": a, "bob": b}}
	check := func(action string, keepR, keepX bool) {
		t.Helper()
		batchSave(t, d)
		batch2PanelRequest(t, action, "administrator", Panel{Name: p.Name, Token: "new", R: p.R, X: p.X}, 200)
		got := batch2Read(t)
		for name, keep := range map[string]bool{"alice": keepR, "bob": keepX} {
			lines := got.Users[name].deviceLinks("device")
			if keep && !slices.Equal(lines, []string{"legacy", "old"}) || !keep && len(lines) != 0 {
				t.Fatalf("%s: %s cache retained incorrectly: %v", action, name, lines)
			}
		}
	}
	check("sync", false, false) // No fingerprints on a pre-upgrade panel.
	panels = nil
	if err := loadPanels(); err != nil || !views[p.Name].CDN {
		t.Fatal("CDN eligibility did not survive reload")
	}
	check("update", true, true) // Token only.
	r.Port++
	check("sync", false, true)
	r.StreamSettings.RealitySettings.Settings.PublicKey = "rotated"
	check("update", false, true)
	x.StreamSettings.XHTTPSettings.Path = "/new"
	check("sync", true, false)
	if err := json.Unmarshal([]byte(`[{"port":8443}]`), &x.StreamSettings.ExternalProxy); err != nil {
		t.Fatal(err)
	}
	check("update", true, false)
	if views[p.Name].CDN {
		t.Fatal("external port must override listener port")
	}
	delete(d.Users, "alice")
	batchSave(t, d)
	_, err := (Panel{Name: p.Name, Codes: p.Codes, X: p.X}).checkPlans(p, &d)
	if err != nil {
		t.Fatal("hidden demo plan blocked a valid change", err)
	}
}

func TestPanelWorkerLinks(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	p.X = 5
	panels = []Panel{p}
	views[p.Name] = p.view()
	route := p.regions()[0]
	u := batchPanelUser(route)
	c := batchClient(route, u, "device")
	x := inbound{ID: p.X, Enable: true, Port: 8443, Protocol: "vless"}
	x.StreamSettings.Network, x.StreamSettings.Security = "xhttp", "tls"
	x.StreamSettings.XHTTPSettings.Host = "cdn.example.org"
	if err := json.Unmarshal([]byte(`[{"port":443}]`), &x.StreamSettings.ExternalProxy); err != nil {
		t.Fatal(err)
	}
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		if path == "inbounds/list" {
			return []inbound{batchReality(), x}
		}
		return []panelClient{c}
	})
	d := DB{Users: map[string]*User{"demo": {}, "alice": u}}
	batchSave(t, d)
	reconcilePanels()
	if !views[p.Name].CDN || views[p.Name].Last == 0 {
		t.Fatal("worker failed to discover external 443 on a legacy panel")
	}
	u.Links = map[string][]string{"device": {"legacy"}}
	batchSave(t, d)
	x.StreamSettings.XHTTPSettings.Host = "1.1.1.1"
	reconcilePanels()
	got := batch2Read(t).Users["alice"]
	if views[p.Name].CDN || len(got.Links) != 0 || len(got.deviceLinks("device")) != 1 || !got.ready("device") {
		t.Fatal("worker must reject an IP as CDN host and replace legacy links")
	}
}

func TestBatch2PanelUpdate(t *testing.T) {
	batch2Setup(t)
	batchSave(t, DB{Users: map[string]*User{"demo": {}}})
	original := batchPanel()
	original.Migrated = []string{"fixture-legacy"}
	panels = []Panel{original}
	views[original.Name] = original.view()
	if w := batch2PanelRequest(t, "update", "member", Panel{Name: original.Name}, 403); !strings.Contains(w.Body.String(), "需要管理员权限") {
		t.Fatal("member incorrectly prompted to log in")
	}
	if w := batch2PanelRequest(t, "update", "", Panel{Name: original.Name}, 403); !strings.Contains(w.Body.String(), sessionExpired) {
		t.Fatal("missing session not reported")
	}
	batch2PanelRequest(t, "update", "administrator", Panel{Name: "unknown"}, 404)
	for _, p := range []Panel{{Name: original.Name, Host: "1.1.1.1"}, {Name: original.Name, URL: "https://wrong.example.org"}} {
		if w := batch2PanelRequest(t, "update", "administrator", p, 400); !strings.Contains(w.Body.String(), "暂不支持修改面板地址或 IP") {
			t.Fatal("changed panel destination must be explicitly rejected")
		}
	}
	wantToken := "replacement-fixture-token"
	revoke := false
	batchPanelHTTP(t, func(path string, r *http.Request) any {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			t.Fatal("wrong credential sent to fake panel")
		}
		if !lock.TryLock() {
			t.Fatal("panel check held the database lock")
		}
		if revoke {
			delete(sessions, "administrator")
		}
		lock.Unlock()
		if path == "inbounds/list" {
			r, second := batchReality(), batchReality()
			second.ID = 4
			x := inbound{ID: 5, Enable: true, Port: 443, Protocol: "vless"}
			x.StreamSettings.Network, x.StreamSettings.Security = "xhttp", "tls"
			x.StreamSettings.XHTTPSettings.Host = "cdn.example.org"
			h := inbound{ID: 6, Enable: true, Port: 443, Protocol: "hysteria"}
			h.Settings.Version = 2
			h.StreamSettings.Network, h.StreamSettings.Security = "hysteria", "tls"
			h.StreamSettings.TLSSettings.ServerName = "hy.example.org"
			return []inbound{r, second, x, h}
		}
		if path != "clients/list" {
			t.Fatalf("unexpected panel operation %s", path)
		}
		return []panelClient{}
	})
	u := Panel{Name: original.Name, Token: wantToken, R: 4, X: 5, H: 6,
		Owner: "must be ignored", Codes: []string{"ph"}, Migrated: []string{"must be ignored"}}
	w := batch2PanelRequest(t, "update", "administrator", u, 200)
	if strings.Contains(w.Body.String(), wantToken) || strings.Contains(w.Body.String(), "Token") {
		t.Fatal("update response leaked a token")
	}
	b, err := os.ReadFile(panelFile)
	var disk []Panel
	if err != nil || json.Unmarshal(b, &disk) != nil || len(disk) != 1 {
		t.Fatal("updated panel missing on disk")
	}
	got := disk[0]
	if got.Name != original.Name || got.URL != original.URL || got.Host != original.Host ||
		got.Owner != original.Owner || !slices.Equal(got.Codes, original.Codes) || !slices.Equal(got.Migrated, original.Migrated) ||
		got.Token != wantToken || got.R != 4 || got.X != 5 || got.H != 6 || got.CDNHost != "cdn.example.org" {
		t.Fatal("update changed panel ownership or failed to persist requested settings")
	}
	batch2PanelRequest(t, "update", "administrator", Panel{Name: original.Name, R: 1}, 200)
	if panels[0].Token != wantToken || panels[0].R != 1 {
		t.Fatal("empty token must preserve the existing credential")
	}
	batch2PanelRequest(t, "sync", "administrator", Panel{Name: original.Name, Token: "ignored"}, 200)
	revoke = true
	wantToken = "revoked-session-fixture-token"
	batch2PanelRequest(t, "update", "administrator", Panel{Name: original.Name, Token: wantToken, R: 4}, 403)
	if panels[0].R != 1 || panels[0].Token != "replacement-fixture-token" {
		t.Fatal("session revoked during validation must prevent the write")
	}
}

func TestBatch2PanelWorkerSnapshot(t *testing.T) {
	batch2Setup(t)
	for _, name := range []string{"one", "removed", "last"} {
		p := batchPanel()
		p.Name, p.Token, p.Codes = name, name, nil
		panels = append(panels, p)
		views[name] = p.view()
	}
	var seen []string
	batchPanelHTTP(t, func(path string, r *http.Request) any {
		if !lock.TryLock() {
			t.Fatal("worker held the database lock during a panel call")
		}
		defer lock.Unlock()
		if panelSync.TryLock() {
			panelSync.Unlock()
			t.Fatal("worker lost the panel synchronization lock")
		}
		if path == "clients/list" {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			seen = append(seen, token)
			if token == "one" {
				last := panels[2]
				last.Token = "current-last"
				panels = []Panel{last, panels[0]}
				delete(views, "removed")
			}
			return []panelClient{}
		}
		return []inbound{}
	})
	reconcilePanels()
	if !slices.Equal(seen, []string{"one", "current-last"}) || views["one"].Last == 0 || views["last"].Last == 0 {
		t.Fatal("worker must skip missing names and reload surviving panels")
	}
	if _, exists := views["removed"]; exists {
		t.Fatal("worker recreated the view for a missing name")
	}
}

func TestBatch2NamesAndPasswordLimit(t *testing.T) {
	batch2Setup(t)
	const password = "fixture password"
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	batchSave(t, DB{Admin: string(h), NoInvite: true, Users: map[string]*User{
		"alice": {Name: "alice", Hash: string(h), Sub: "fixture"},
		"bob":   {Name: "bob", Hash: string(h), Sub: "fixture"},
	}})
	batchRequest(t, Request{Action: "register", Name: "Alice", Password: password}, "", 400)
	batchRequest(t, Request{Action: "rename", Name: "BOB", Password: password}, "member", 400)
	batchRequest(t, Request{Action: "rename", Name: "Alice", Password: password}, "member", 200)
	batchRequest(t, Request{Action: "login", Name: "alice", Password: password}, "", 400)
	byName := Request{Action: "login", Name: "Alice", Password: password}
	batchRequest(t, byName, "", 200)

	failedLogin := Request{Action: "login", Name: "Alice", Password: "wrong"}
	failedRename := Request{Action: "rename", Name: "Carol", Password: "wrong"}
	failedChange := Request{Action: "changePassword", Password: "wrong", NewPassword: "new password"}
	batchRequest(t, failedLogin, "", 400)
	batchRequest(t, failedRename, "member", 400)
	batchRequest(t, failedChange, "member", 400)
	batchRequest(t, byName, "", 200)
	if _, exists := passwordFailures["alice"]; exists {
		t.Fatal("successful password verification must clear prior failures")
	}
	for range 6 {
		batchRequest(t, failedLogin, "", 400)
	}
	batchRequest(t, failedRename, "member", 400)
	batchRequest(t, failedChange, "member", 429)
	batchRequest(t, byName, "", 429)
	batchRequest(t, Request{Action: "login", Name: "bob", Password: password}, "", 200)
	batchRequest(t, Request{Action: "login", Name: "admin", Password: "wrong"}, "", 400)
	for i := range 300 {
		batchRequest(t, Request{Action: "login", Name: fmt.Sprintf("missing%d", i), Password: "wrong"}, "", 400)
	}
	if len(passwordFailures) != 2 || passwordFailures["admin"].count != 1 {
		t.Fatal("only existing accounts may allocate failure records")
	}
	passwordFailures["alice"] = passwordFailure{count: 8, until: time.Now().Add(-time.Second)}
	batchRequest(t, byName, "", 200)
}

func TestBatch2PasswordResetUnlock(t *testing.T) {
	batch2Setup(t)
	u := &User{Name: "Alice", Email: "alice@example.org", Sub: "fixture"}
	batchSave(t, DB{Users: map[string]*User{u.Name: u}})
	blocked := passwordFailure{count: 8, until: time.Now().Add(time.Minute)}
	passwordFailures["alice"], passwordFailures["admin"] = blocked, blocked
	reset := Request{Action: "resetPassword", Email: u.Email, Code: "123456", NewPassword: "new password"}
	pending[u.resetKey()] = &challenge{reset.Code, blocked.until, 5}
	if err := os.Mkdir("state.tmp", 0700); err != nil {
		t.Fatal(err)
	}
	batchRequest(t, reset, "", 400)
	if passwordFailures["alice"] != blocked {
		t.Fatal("failed password save must preserve the lockout")
	}
	if err := os.Remove("state.tmp"); err != nil {
		t.Fatal(err)
	}
	batchRequest(t, reset, "", 204)
	if len(passwordFailures) != 1 || passwordFailures["admin"] != blocked {
		t.Fatal("reset must clear only the recovered account's failures")
	}
	batchRequest(t, Request{Action: "login", Name: u.Name, Password: reset.NewPassword}, "", 200)
}

func TestBatch2CDNProbeHost(t *testing.T) {
	batch2Setup(t)
	if cdnProbeHost() != "cdn.example.org" {
		t.Fatal("missing default CDN probe host")
	}
	panels = []Panel{{Name: "empty"}, {CDNHost: "cdn.example.org"}, {CDNHost: "later.example.org"}}
	if cdnProbeHost() != "cdn.example.org" {
		t.Fatal("probe must use the first configured CDN host")
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			lock.Lock()
			panels = nil
			lock.Unlock()
			lock.Lock()
			panels = []Panel{{CDNHost: "cdn.example.org"}}
			lock.Unlock()
		}
	}()
	for range 50 {
		// Use a non-Cloudflare address so the normal worker entry point stays offline.
		rows, err := candidates(context.Background(), &CDNProfile{RecommendationMode: "manual", IPs: []string{"192.0.2.2"}}, false)
		if err != nil || len(rows) != 1 || rows[0].IP != "192.0.2.2" {
			t.Errorf("offline candidate: got %v, %v", rows, err)
			break
		}
	}
	wg.Wait()
}
