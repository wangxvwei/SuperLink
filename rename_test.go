package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestRename(t *testing.T) {
	testDir(t)
	d := DB{NoInvite: true, Users: map[string]*User{"Taken": {}, "demo": {}}}
	if e := save(d); e != nil {
		t.Fatal(e)
	}
	defer func() { clear(sessions) }()
	cookie := ""
	call := func(action, name, password string, want int) {
		t.Helper()
		b, _ := json.Marshal(Request{Action: action, Name: name, Password: password})
		r := httptest.NewRequest("POST", "/api", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Cookie", cookie)
		w := httptest.NewRecorder()
		serve(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d", action, name, w.Code)
		}
		if cs := w.Result().Cookies(); len(cs) > 0 {
			cookie = "superlink=" + cs[0].Value
		}
		if want == 200 && action == "rename" {
			var result struct {
				Me string
				DB DB
			}
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Me != name || result.DB.Users[name] == nil || len(result.DB.Users) != 1 {
				t.Fatal("incorrect response")
			}
		}
	}
	call("rename", "New", "pw", 400)
	call("register", "Empty", "", 400)
	call("register", "Over", strings.Repeat("x", 73), 400)
	for i, pw := range []string{"1", "abc", "UPPER", "!@#", " aB3!+&< > "} {
		name := "User" + string(rune('a'+i))
		call("register", name, pw, 200)
		call("login", name, pw, 200)
	}
	pw := " aB3!+&< > "
	d, _ = readDB()
	u := d.Users["Usere"]
	u.SyncID = ""
	u.Total = 98765
	u.Devices = map[string]string{"token": "phone"}
	u.PanelBytes = map[string]int64{"metric": 123}
	u.PanelLinks = map[string]map[string][]string{"107-测试": {"token": {"link"}}}
	oldID := u.syncID()
	if err := save(d); err != nil {
		t.Fatal(err)
	}
	call("rename", "New", "wrong", 400)
	for _, n := range []string{"Taken", "Usere", "A1", "张三", "admin", "demo"} {
		call("rename", n, pw, 400)
	}
	call("rename", "New", pw, 200)
	after, _ := readDB()
	u.Name = "New"
	u.SyncID = oldID
	if after.Users["Usere"] != nil || !reflect.DeepEqual(after.Users["New"], u) {
		t.Fatal("account data changed")
	}
	for _, name := range sessions {
		if name == "Usere" {
			t.Fatal("stale session")
		}
	}
	call("logout", "", "", 200)
	call("login", "Usere", pw, 400)
	call("login", "New", pw, 200)
}

func TestAdminCredentials(t *testing.T) {
	testDir(t)
	defer clear(sessions)
	defer clear(passwordFailures)
	if err := save(DB{Admin: hash("old"), NoInvite: true, Users: map[string]*User{"alice": {Name: "alice", Sub: "unchanged"}}}); err != nil {
		t.Fatal(err)
	}
	sessions["member"] = "alice"
	login := func(name, pw string, status int) string {
		w := batchRequest(t, Request{Action: "login", Name: name, Password: pw}, "", status)
		if status != 200 {
			return ""
		}
		id := w.Result().Cookies()[0].Value
		if sessions[id] != "admin" {
			t.Fatal("lost role")
		}
		return id
	}
	id := login("admin", "old", 200)
	q := Request{Action: "adminRename", Name: "Owner", Password: "old"}
	batchRequest(t, q, "member", 400)
	q.Password = "bad"
	batchRequest(t, q, id, 400)
	q.Password = "old"
	q.Name = "ALICE"
	batchRequest(t, q, id, 400)
	q.Name = "Owner"
	batchRequest(t, q, id, 204)
	if sessions[id] != "" {
		t.Fatal("stale login")
	}
	login("admin", "old", 400)
	batchRequest(t, Request{Action: "register", Name: "owner", Password: "pw"}, "", 400)
	id = login("Owner", "old", 200)
	sessions["second"] = "admin"
	change := Request{Action: "adminPassword", Password: "old", NewPassword: "Updated!"}
	batchRequest(t, change, "member", 400)
	batchRequest(t, change, id, 204)
	if sessions[id] != "" || sessions["second"] != "" || sessions["member"] != "alice" {
		t.Fatal("incorrect session revocation")
	}
	login("Owner", "old", 400)
	login("Owner", "Updated!", 200)
	d, err := readDB()
	if err != nil || d.Users["alice"].Sub != "unchanged" {
		t.Fatal("subscription changed")
	}
	if strings.Contains(batchRequest(t, Request{Action: "state"}, "member", 200).Body.String(), "Owner") {
		t.Fatal("admin name leaked")
	}
}
