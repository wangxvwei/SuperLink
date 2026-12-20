package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"
)

func TestRegistration(t *testing.T) {
	testDir(t)
	invite := key()
	d := DB{Invite: invite, Users: map[string]*User{}, Default: Plan{Days: 30, GB: 10, Max: 2, US: true, R: true}}
	if err := save(d); err != nil {
		t.Fatal(err)
	}
	sessions["boss"] = "admin"
	defer func() {
		delete(sessions, "boss")
		deliver = sendSMTP
		sentReg, sentReset = nil, nil
		clear(cooldown)
		clear(pending)
	}()
	call := func(q Request, admin bool, status int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(q)
		r := httptest.NewRequest("POST", "/api", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		if admin {
			r.Header.Set("Cookie", "superlink=boss")
		}
		w := httptest.NewRecorder()
		serve(w, r)
		if w.Code != status {
			t.Fatalf("%s got %d", q.Action, w.Code)
		}
		return w
	}
	q := Request{Action: "register", Name: "sample", Password: key()}
	call(q, false, 400)
	q.Invite = invite
	for _, name := range []string{"张三", "zhang3", "zhang_san", "zhang-san", "zhang san", "A", "abcdefghijklmnopqrstuvwxyz"} {
		bad := q
		bad.Name = name
		call(bad, false, 400)
	}
	q.Name = "ZhangSan"
	w := call(q, false, 200)
	session := w.Result().Cookies()[0].Value
	d, _ = readDB()
	old := d.Users[q.Name]
	if old.Sub == "" || old.Email != "" || old.active() || !old.AwaitingApproval {
		t.Fatal("invite")
	}
	del := Request{Action: "deleteUser", Name: q.Name, Token: q.Name}
	call(del, false, 400)
	call(del, true, 200)
	if sessions[session] != "" {
		t.Fatal("session survived")
	}
	w = httptest.NewRecorder()
	serve(w, httptest.NewRequest("GET", "/s/"+old.Sub, nil))
	if w.Code != 404 {
		t.Fatal("old sub")
	}
	call(q, false, 200)
	d, _ = readDB()
	if d.Users[q.Name].syncID() == old.syncID() {
		t.Fatal("traffic identity reused")
	}
	on, off := true, false
	mode := Request{Action: "inviteMode", NoInvite: &on, VerifyEmail: &on}
	call(mode, false, 400)
	call(mode, true, 400)
	var body string
	deliver = func(m mailbox, to, s string) error { body = s; return nil }
	cfg := Request{Action: "mailbox", Email: "test@qq.com", Auth: "abcdefghijklmnop"}
	call(cfg, false, 403)
	call(cfg, true, 204)
	if m := senderConfig(); m.Provider != "qq" || m.Port != 465 || m.Host != "smtp.qq.com" {
		t.Fatal("QQ default")
	}
	gmail := Request{Action: "mailbox", Email: "test@gmail.com", Auth: "abcd efgh ijkl mnop", MailSettings: MailSettings{Provider: "gmail", Host: "wrong.example", Port: 123}}
	mock := deliver
	deliver = func(mailbox, string, string) error { return errors.New("unavailable") }
	call(gmail, true, 400)
	if senderConfig().Sender != cfg.Email {
		t.Fatal("failed test replaced active configuration")
	}
	deliver = mock
	custom := Request{Action: "mailbox", Email: "mail@example.org", Auth: "test secret", MailSettings: MailSettings{Provider: "custom", Username: "relay", Host: "smtp.example.org", Port: 2525, Security: "starttls"}}
	call(custom, true, 204)
	if m := senderConfig(); m.Auth != custom.Auth || m.Username != "relay" || m.Port != 2525 {
		t.Fatal("custom config")
	}
	custom.Security = "none"
	call(custom, true, 400)
	call(gmail, true, 204)
	if m := senderConfig(); m.Auth != cfg.Auth || m.Port != 587 || m.Security != "starttls" || m.Host != "smtp.gmail.com" {
		t.Fatal("Gmail preset")
	}
	send := Request{Action: "sendCode", Email: "tester@example.org", Invite: invite}
	call(send, false, 400)
	w = call(mode, true, 200)
	if bytes.Contains(w.Body.Bytes(), []byte(cfg.Auth)) {
		t.Fatal("auth leaked")
	}
	send.Invite = ""
	call(send, false, 204)
	call(send, false, 429)
	q.Invite = ""
	q.Name = "verify"
	q.Email = send.Email
	call(q, false, 400)
	q.Code = regexp.MustCompile("[0-9]{6}").FindString(body)
	if q.Code == "" {
		t.Fatal("code")
	}
	call(q, false, 200)
	q.Name = "another"
	call(q, false, 400)
	if verified(q.Email, q.Code) {
		t.Fatal("replay")
	}
	pending[q.Email] = &challenge{"123456", time.Now().Add(time.Minute), 5}
	for i := 0; i < 5; i++ {
		verified(q.Email, "000000")
	}
	if verified(q.Email, "123456") {
		t.Fatal("brute force")
	}
	pending[q.Email] = &challenge{"123456", time.Now().Add(-time.Second), 5}
	if verified(q.Email, "123456") {
		t.Fatal("expired")
	}
	mode.NoInvite = &off
	mode.VerifyEmail = &off
	call(mode, true, 200)
	call(q, false, 400)
}
