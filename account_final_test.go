package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestAccountStateIntegrity(t *testing.T) {
	batch2Setup(t)
	for _, raw := range []string{
		`null`, `{}`, `{"Users":null}`, `{"Users":{"alice":null}}`,
		`{"Users":{"alice":{"Name":"bob"}}}`, `{"Users":{"admin":{}}}`,
	} {
		if err := os.WriteFile("state.json", []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readDB(); err == nil {
			t.Fatalf("accepted %s", raw)
		}
		batchRequest(t, Request{Action: "state"}, "administrator", 400)
		batchRequest(t, Request{Action: "rotateInvite"}, "administrator", 400)
		batchRequest(t, Request{Action: "sendResetCode"}, "", 400)
		if err := save(DB{Users: map[string]*User{"bob": nil}}); err == nil {
			t.Fatal("saved a damaged account table")
		}
		if b, err := os.ReadFile("state.json"); err != nil || string(b) != raw {
			t.Fatal("overwrote damaged state")
		}
	}
	batchSave(t, DB{Users: map[string]*User{}})
	w := batchRequest(t, Request{Action: "state"}, "member", 200)
	if !strings.Contains(w.Body.String(), `"me":""`) || sessions["member"] != "" {
		t.Fatal("a removed account retained its session")
	}
	sub := key()
	token := key()
	a, b := &User{Name: "alice", Sub: sub}, &User{Name: "bob", Sub: sub}
	d := DB{Users: map[string]*User{"alice": a, "bob": b}}
	if save(d) == nil {
		t.Fatal("accepted shared subscription")
	}
	b.Sub, b.SyncID = key(), a.syncID()
	if save(d) == nil {
		t.Fatal("accepted shared synchronization identity")
	}
	b.SyncID = ""
	a.Devices, b.Devices = map[string]string{token: "one"}, map[string]string{token: "two"}
	if save(d) == nil {
		t.Fatal("accepted ambiguous legacy subscription")
	}
	b.Auto = map[string]bool{token: true}
	batchSave(t, d)
}

func TestAccountSessionChanges(t *testing.T) {
	batch2Setup(t)
	h, err := bcrypt.GenerateFromPassword([]byte("local password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	d := DB{Default: Plan{Extra: "hidden-route"}, Users: map[string]*User{
		"alice": {Name: "alice", Hash: string(h), Devices: map[string]string{"slot": "phone"}},
	}}
	batchSave(t, d)
	for _, action := range []string{"edit", "default", "renew", "deleteUser", "inviteMode"} {
		w := batchRequest(t, Request{Action: action}, "member", 400)
		if strings.TrimSpace(w.Body.String()) != "需要管理员权限" {
			t.Fatalf("%s returned a business error after a role change", action)
		}
	}
	for _, action := range []string{"logout", "drop", "rename", "changePassword", "resetSub", "edit"} {
		batchRequest(t, Request{Action: action, Actor: "bob", Token: "slot"}, "member", 409)
	}
	if sessions["member"] != "alice" || batch2Read(t).Users["alice"].Devices["slot"] == "" {
		t.Fatal("stale tab changed the new login")
	}
	login := Request{Action: "login", Name: "alice", Password: "local password"}
	if err := os.Mkdir("state.tmp", 0700); err != nil {
		t.Fatal(err)
	}
	w := batchRequest(t, login, "administrator", 400)
	if len(w.Result().Cookies()) != 0 || len(sessions) != 2 || sessions["administrator"] != "admin" {
		t.Fatal("failed login persistence changed a session")
	}
	if err := os.Remove("state.tmp"); err != nil {
		t.Fatal(err)
	}
	w = batchRequest(t, login, "administrator", 200)
	if sessions["administrator"] != "" || sessions[w.Result().Cookies()[0].Value] != "alice" ||
		strings.Contains(w.Body.String(), d.Default.Extra) {
		t.Fatal("login did not replace the session or exposed admin data")
	}
}

func TestUnavailableRegistrationAndDisable(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	views[p.Name] = p.view()
	u := batchPanelUser(p.regions()[0])
	u.Plan.Days = 30
	d := DB{NoInvite: true, Default: u.Plan, Users: map[string]*User{"alice": u}}
	batchSave(t, d)
	for _, action := range []string{"register", "sendCode"} {
		w := batchRequest(t, Request{Action: action, Name: "Carol", Password: "password"}, "", 400)
		if strings.TrimSpace(w.Body.String()) != defaultUnavailable {
			t.Fatal("unavailable default plan was not detected")
		}
	}
	edit := Request{Action: "edit", Name: "alice", Off: true, Plan: u.Plan}
	edit.Plan.Max++
	batchRequest(t, edit, "administrator", 400)
	edit.Plan = u.Plan
	batchRequest(t, edit, "administrator", 200)
	edit.Off = false
	batchRequest(t, edit, "administrator", 400)
	if !batch2Read(t).Users["alice"].Off {
		t.Fatal("could not keep account disabled while its route was offline")
	}
	p.LinkHashes.R = "available"
	views[p.Name] = p.view()
	batchRequest(t, edit, "administrator", 200)
}

func TestAccountRequestValidation(t *testing.T) {
	for _, email := range []string{strings.Repeat("x", 65) + "@example.org", "a@" + strings.Repeat("x", 64) + ".org"} {
		if validAddress(email) {
			t.Fatal("accepted overlong mailbox or domain label")
		}
	}
	for _, body := range []string{`{}{}`, `{}!`, `{}` + strings.Repeat(" ", 4096)} {
		r := httptest.NewRequest("POST", "/api", strings.NewReader(body))
		var q json.RawMessage
		if decodeJSON(httptest.NewRecorder(), r, 4096, &q) == nil {
			t.Fatal("accepted trailing or overlong input")
		}
	}
}
