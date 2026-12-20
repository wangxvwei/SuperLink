package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPasswordChanges(t *testing.T) {
	testDir(t)
	u := &User{Name: "alice", Hash: hash("Old1!"), Email: "ALICE@example.org", Sub: key(), Devices: map[string]string{"token": "phone"}, Total: 123, SyncID: identifier(key())}
	d := DB{Users: map[string]*User{"alice": u, "bob": {Name: "bob"}, "demo": {Name: "demo", Email: "demo@example.org"}}}
	if err := save(d); err != nil {
		t.Fatal(err)
	}
	if err := writeCDNFile(mailFile, mailbox{Sender: "test@qq.com", Auth: "abcdefghijklmnop"}); err != nil {
		t.Fatal(err)
	}
	out := make(chan string, 5)
	deliver = func(m mailbox, to, body string) error {
		if to != u.Email {
			t.Error("wrong destination")
		}
		out <- regexp.MustCompile("[0-9]{6}").FindString(body)
		return nil
	}
	sessions["a"] = "alice"
	sessions["b"] = "alice"
	sessions["other"] = "bob"
	defer func() {
		deliver = sendSMTP
		clear(sessions)
		clear(pending)
		clear(cooldown)
		sentReg, sentReset = nil, nil
	}()
	call := func(session string, q Request, status int) {
		t.Helper()
		raw, _ := json.Marshal(q)
		r := httptest.NewRequest("POST", "/api", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Cookie", "superlink="+session)
		w := httptest.NewRecorder()
		serve(w, r)
		if w.Code != status {
			t.Fatalf("%s got %d", q.Action, w.Code)
		}
	}
	send := Request{Action: "sendResetCode", Email: "nobody@example.org"}
	call("", send, 204)
	send.Email = "demo@example.org"
	call("", send, 204)
	if len(pending) != 0 {
		t.Fatal("invalid account")
	}
	send.Email = "Alice@Example.org"
	get := func() string {
		t.Helper()
		call("", send, 204)
		select {
		case v := <-out:
			if len(v) != 6 {
				t.Fatal("code")
			}
			return v
		case <-time.After(time.Second):
			t.Fatal("no code")
			return ""
		}
	}
	reset := Request{Action: "resetPassword", Email: u.Email, Code: get(), NewPassword: "Next#123"}
	if verified(strings.ToLower(u.Email), reset.Code) {
		t.Fatal("registration accepted recovery code")
	}
	call("", send, 204)
	if len(sentReset) != 1 || len(sentReg) != 0 {
		t.Fatal("cooldown")
	}
	change := Request{Action: "changePassword", NewPassword: "Updated&2", Password: "bad"}
	call("a", change, 400)
	change.Password = "Old1!"
	call("", change, 400)
	call("a", change, 204)
	if sessions["a"] != "" || sessions["b"] != "" || sessions["other"] != "bob" {
		t.Fatal("session invalidation")
	}
	call("", reset, 400)
	login := Request{Action: "login", Name: "alice", Password: "Old1!"}
	call("", login, 400)
	login.Password = change.NewPassword
	call("", login, 200)
	clear(cooldown)
	reset.Code = get()
	wrong := reset
	wrong.Email = "bob@example.org"
	call("", wrong, 400)
	wrong = reset
	wrong.Code = "invalid"
	for i := 0; i < 5; i++ {
		call("", wrong, 400)
	}
	call("", reset, 400)
	clear(cooldown)
	reset.Code = get()
	call("", reset, 204)
	call("", reset, 400)
	for _, n := range sessions {
		if n == "alice" {
			t.Fatal("session survived reset")
		}
	}
	call("", login, 400)
	login.Password = reset.NewPassword
	call("", login, 200)
	after, err := readDB()
	if err != nil {
		t.Fatal(err)
	}
	u.Hash = after.Users["alice"].Hash
	if !reflect.DeepEqual(d, after) {
		t.Fatal("unexpected account modification")
	}
}

func TestLegacyEmailAndAccountDeletion(t *testing.T) {
	batch2Setup(t)
	alice := &User{Name: "alice", Email: "Alice@Example.org"}
	d := DB{NoInvite: true, VerifyEmail: true, Users: map[string]*User{"alice": alice}}
	q := Request{Email: "alice@example.org"}
	if q.eligible(d) || d.recoveryUser(q.Email) != alice {
		t.Fatal("legacy email must block registration and allow recovery")
	}
	lower := *alice
	lower.Email = q.Email
	if lower.resetKey() != alice.resetKey() {
		t.Fatal("email case changed the reset key")
	}
	d.Users["bob"] = &User{Name: "bob", Email: q.Email}
	if d.recoveryUser(q.Email) != nil {
		t.Fatal("ambiguous recovery email")
	}
	delete(d.Users, "bob")
	batchSave(t, d)
	for _, action := range []string{"rotateInvite", "setEmail"} {
		for session, want := range map[string]string{"stale": sessionExpired, "member": "需要管理员权限"} {
			w := batchRequest(t, Request{Action: action}, session, 403)
			if strings.TrimSpace(w.Body.String()) != want {
				t.Fatalf("%s with %s returned %q", action, session, w.Body.String())
			}
		}
	}
	ch := &challenge{code: "123456", expires: time.Now().Add(time.Minute), attempts: 5}
	pending[alice.resetKey()] = ch
	del := Request{Action: "deleteUser", Name: "alice", Token: "alice"}
	if err := os.Mkdir("state.tmp", 0700); err != nil {
		t.Fatal(err)
	}
	batchRequest(t, del, "administrator", 400)
	if pending[alice.resetKey()] != ch || batch2Read(t).Users["alice"] == nil {
		t.Fatal("failed deletion invalidated the account or reset code")
	}
	if err := os.Remove("state.tmp"); err != nil {
		t.Fatal(err)
	}
	batchRequest(t, del, "administrator", 200)
	if pending[alice.resetKey()] != nil || batch2Read(t).Users["alice"] != nil {
		t.Fatal("deleted account or reset code survived")
	}
}

func TestCloseOwnAccount(t *testing.T) {
	batch2Setup(t)
	alice := &User{Name: "alice", Hash: hash("correct"), Sub: key(), Email: "a@example.org", Devices: map[string]string{key(): "Mac"}}
	batchSave(t, DB{Users: map[string]*User{"alice": alice, "bob": {Name: "bob"}, "demo": {}}})
	sessions["other"] = "alice"
	sessions["demo"] = "demo"
	sessions["bob"] = "bob"
	pending[alice.resetKey()] = &challenge{}
	q := Request{Action: "closeAccount", Name: "alice", Token: "alice", Password: "correct"}
	for _, session := range []string{"", "administrator", "demo", "bob"} {
		batchRequest(t, q, session, 400)
	}
	bad := q
	bad.Token = ""
	batchRequest(t, bad, "member", 400)
	bad = q
	bad.Password = "wrong"
	batchRequest(t, bad, "member", 400)
	if err := os.Mkdir("state.tmp", 0700); err != nil {
		t.Fatal(err)
	}
	w := batchRequest(t, q, "member", 400)
	if w.Header().Get("Set-Cookie") != "" || batch2Read(t).Users["alice"] == nil || pending[alice.resetKey()] == nil || sessions["member"] != "alice" {
		t.Fatal("failed save removed account or session")
	}
	if err := os.Remove("state.tmp"); err != nil {
		t.Fatal(err)
	}
	w = batchRequest(t, q, "member", 200)
	d := batch2Read(t)
	if d.Users["alice"] != nil || d.Users["bob"] == nil || pending[alice.resetKey()] != nil || sessions["member"] != "" || sessions["other"] != "" || sessions["bob"] != "bob" || sessions["administrator"] != "admin" {
		t.Fatal("wrong account cleanup")
	}
	if !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") || !strings.Contains(w.Body.String(), `"me":""`) || strings.Contains(w.Body.String(), alice.Sub) {
		t.Fatal("account data or cookie retained")
	}
	req := httptest.NewRequest("GET", "/s/"+alice.Sub, nil)
	w = httptest.NewRecorder()
	serve(w, req)
	if w.Code != 404 {
		t.Fatal("old subscription still available", w.Code)
	}
}
