package main

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type MailSettings struct {
	Provider, Host, Security, Username string
	Port                               int
}
type mailbox struct {
	MailSettings
	Sender, Auth string
}

const mailFile = "smtp.json"

func senderConfig() mailbox {
	var m mailbox
	b, err := os.ReadFile(mailFile)
	if os.IsNotExist(err) {
		b, err = os.ReadFile("qq-mail.json")
	}
	if err != nil || json.Unmarshal(b, &m) != nil || m.normalize() != nil {
		return mailbox{}
	}
	return m
}

var smtpHost = regexp.MustCompile("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

func (m *mailbox) normalize() error {
	m.Sender = strings.ToLower(strings.TrimSpace(m.Sender))
	if !validAddress(m.Sender) {
		return fmt.Errorf("请检查发件邮箱地址")
	}
	switch m.Provider {
	case "", "qq", "gmail":
		m.Auth = strings.ReplaceAll(strings.TrimSpace(m.Auth), " ", "")
		m.Username = m.Sender
		if m.Provider == "gmail" {
			m.Host = "smtp.gmail.com"
			m.Port = 587
			m.Security = "starttls"
			if !appCode.MatchString(m.Auth) {
				return fmt.Errorf("请输入 Google 生成的 16 位应用专用密码")
			}
		} else {
			m.Provider = "qq"
			m.Host = "smtp.qq.com"
			m.Port = 465
			m.Security = "tls"
			if !strings.HasSuffix(m.Sender, "@qq.com") || !appCode.MatchString(m.Auth) {
				return fmt.Errorf("请填写 QQ 邮箱和 16 位 SMTP 授权码")
			}
		}
	case "custom":
		m.Host = strings.ToLower(strings.TrimSpace(m.Host))
		m.Username = strings.TrimSpace(m.Username)
		if m.Username == "" {
			m.Username = m.Sender
		}
		if len(m.Host) > 253 || !smtpHost.MatchString(m.Host) || !strings.Contains(m.Host, ".") || strings.Contains(m.Host, "..") || m.Port < 1 || m.Port > 65535 || (m.Security != "tls" && m.Security != "starttls") {
			return fmt.Errorf("请检查 SMTP 服务器、端口和加密方式")
		}
		if m.Auth == "" || strings.ContainsAny(m.Username+m.Auth, "\r\n\x00") {
			return fmt.Errorf("请检查 SMTP 用户名和密码")
		}
	default:
		return fmt.Errorf("未知的发信服务")
	}
	return nil
}

var address = regexp.MustCompile(`^[a-z0-9_+-]+(\.[a-z0-9_+-]+)*@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
var appCode = regexp.MustCompile(`^[a-zA-Z0-9]{16}$`)

func validAddress(email string) bool {
	return len(email) <= 254 && strings.IndexByte(email, '@') <= 64 && address.MatchString(email)
}

func (q Request) eligible(d DB) bool {
	if (!d.NoInvite && (len(d.Invite) < 12 || d.Invite != q.Invite)) || len(d.Users) >= 40 {
		return false
	}
	if !d.VerifyEmail {
		return true
	}
	if !validAddress(q.Email) {
		return false
	}
	for _, u := range d.Users {
		if u != nil && strings.EqualFold(u.Email, q.Email) {
			return false
		}
	}
	return true
}

var deliver = sendSMTP

// Some servers only advertise LOGIN. Authenticate only after verified TLS.
type loginAuth struct {
	username, password string
	step               int
}

func (a *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, fmt.Errorf("TLS required")
	}
	return "LOGIN", nil, nil
}
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, fmt.Errorf("unexpected LOGIN challenge")
}
func sendSMTP(m mailbox, to, body string) error {
	host := m.Host
	deadline := time.Now().Add(15 * time.Second)
	dialer := net.Dialer{Deadline: deadline, Timeout: 6 * time.Second, Control: publicDial}
	addr := net.JoinHostPort(host, strconv.Itoa(m.Port))
	conn, err := dialer.Dial("tcp", addr)
	// Retry only before an SMTP session exists, never after submitting a message.
	if err != nil && m.Provider == "gmail" && m.Port == 587 {
		m.Security = "tls"
		conn, err = dialer.Dial("tcp", net.JoinHostPort(host, "465"))
	}
	if err != nil {
		return fmt.Errorf("无法连接 SMTP 服务器，请检查地址、端口和 NAS 出站网络")
	}
	defer conn.Close()
	if err = conn.SetDeadline(deadline); err != nil {
		return err
	}
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	return smtpSession(conn, cfg, m, to, body)
}
func smtpSession(conn net.Conn, cfg *tls.Config, m mailbox, to, body string) error {
	host := m.Host
	if m.Security == "tls" {
		secure := tls.Client(conn, cfg)
		if err := secure.Handshake(); err != nil {
			return fmt.Errorf("TLS 握手失败，请检查证书和端口")
		}
		conn = secure
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("SMTP 握手失败，请检查端口和加密方式")
	}
	defer c.Close()
	if m.Security == "starttls" {
		if err = c.StartTLS(cfg); err != nil {
			return fmt.Errorf("STARTTLS 失败，请检查服务端支持和证书")
		}
	}
	ok, methods := c.Extension("AUTH")
	if !ok {
		return fmt.Errorf("服务器没有提供 SMTP 认证")
	}
	methods = strings.ToUpper(methods)
	auth := smtp.PlainAuth("", m.Username, m.Auth, host)
	if !strings.Contains(methods, "PLAIN") && strings.Contains(methods, "LOGIN") {
		auth = &loginAuth{username: m.Username, password: m.Auth}
	}
	if err = c.Auth(auth); err != nil {
		return fmt.Errorf("SMTP 认证失败，请检查用户名和授权码或应用专用密码")
	}
	if err = c.Mail(m.Sender); err != nil {
		return fmt.Errorf("服务器拒绝了邮件地址，请确认发件权限")
	}
	if err = c.Rcpt(to); err != nil {
		return fmt.Errorf("服务器拒绝了邮件地址，请确认发件权限")
	}
	out, err := c.Data()
	if err != nil {
		return fmt.Errorf("服务器拒绝接收邮件")
	}
	subject := mime.BEncoding.Encode("UTF-8", "SuperLink 邮箱验证")
	_, err = fmt.Fprintf(out, "From: SuperLink <%s>\r\nTo: %s\r\nDate: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n", m.Sender, to, time.Now().Format(time.RFC1123Z), subject, base64.StdEncoding.EncodeToString([]byte(body)))
	if err != nil {
		return err
	}
	if out.Close() != nil {
		return fmt.Errorf("服务器未确认接收邮件")
	}
	return nil
}

type challenge struct {
	code     string
	expires  time.Time
	attempts int
}

var pending = map[string]*challenge{}
var cooldown = map[string]time.Time{}
var sentReg, sentReset []time.Time

func (d DB) recoveryUser(email string) *User {
	if !validAddress(email) {
		return nil
	}
	var found *User
	for name, u := range d.Users {
		if name == "admin" || name == "demo" || u == nil || !strings.EqualFold(u.Email, email) {
			continue
		}
		if found != nil {
			return nil
		}
		found = u
	}
	return found
}

func (u *User) resetKey() string {
	return "reset:" + u.syncID() + ":" + strings.ToLower(u.Email)
}

func verified(email, code string) bool {
	v := pending[email]
	if v == nil || !time.Now().Before(v.expires) || v.attempts <= 0 {
		return false
	}
	v.attempts--
	return subtle.ConstantTimeCompare([]byte(code), []byte(v.code)) == 1
}
func mailAction(w http.ResponseWriter, r *http.Request, q Request) {
	fail := func(s string) { http.Error(w, s, 400) }
	if q.Action == "mailbox" {
		lock.Lock()
		admin := requireAdmin(w, r)
		lock.Unlock()
		if !admin {
			return
		}
		m := mailbox{MailSettings: q.MailSettings, Sender: q.Email, Auth: q.Auth}
		if err := m.normalize(); err != nil {
			fail(err.Error())
			return
		}
		if err := deliver(m, m.Sender, "测试邮件发送成功。此邮箱将用于发送 SuperLink 注册验证码。"); err != nil {
			fail(err.Error() + "。未更改发信配置。")
			return
		}
		lock.Lock()
		defer lock.Unlock()
		if !requireAdmin(w, r) {
			return
		}
		if writeCDNFile(mailFile, m) != nil {
			fail("保存发件配置失败")
			return
		}
		w.WriteHeader(204)
		return
	}
	m := senderConfig()
	lock.Lock()
	d, err := readDB()
	reset := q.Action == "sendResetCode"
	if err != nil {
		lock.Unlock()
		fail("数据不可用")
		return
	}
	if !reset && len(views) > 0 && !d.Default.ok() {
		lock.Unlock()
		fail(defaultUnavailable)
		return
	}
	if !reset && (!d.VerifyEmail || !q.eligible(d)) {
		lock.Unlock()
		fail("请检查邮箱、邀请码或注册名额，已注册邮箱不能重复使用")
		return
	}
	if m.Sender == "" {
		lock.Unlock()
		fail("管理员尚未配置发件邮箱")
		return
	}
	var target *User
	if reset {
		target = d.recoveryUser(q.Email)
		if target == nil {
			lock.Unlock()
			w.WriteHeader(204)
			return
		}
	}
	now := time.Now()
	for k, v := range pending {
		if !now.Before(v.expires) {
			delete(pending, k)
		}
	}
	for k, v := range cooldown {
		if !now.Before(v) {
			delete(cooldown, k)
		}
	}
	bucket := &sentReg
	if reset {
		bucket = &sentReset
	}
	sent := *bucket
	for len(sent) > 0 && now.Sub(sent[0]) >= time.Hour {
		sent = sent[1:]
	}
	*bucket = sent
	if len(sent) >= 60 || len(sent) >= 6 && now.Sub(sent[len(sent)-6]) < time.Minute || cooldown[q.Email].After(now) {
		lock.Unlock()
		if reset {
			w.WriteHeader(204)
			return
		}
		http.Error(w, "发送过于频繁，请稍后再试", 429)
		return
	}
	*bucket = append(sent, now)
	cooldown[q.Email] = now.Add(time.Minute)
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		lock.Unlock()
		fail("生成验证码失败")
		return
	}
	code := fmt.Sprintf("%06d", n.Int64())
	if reset {
		k := target.resetKey()
		ch := &challenge{code, now.Add(5 * time.Minute), 5}
		pending[k] = ch
		send := deliver
		lock.Unlock()
		// Respond independently of SMTP timing so the response does not identify registered addresses.
		go func() {
			if send(m, target.Email, "你的 SuperLink 密码重置验证码为 "+code+"，5 分钟内有效。请勿转发。如非本人操作，请忽略此邮件。") != nil {
				lock.Lock()
				if pending[k] == ch {
					delete(pending, k)
				}
				lock.Unlock()
			}
		}()
		w.WriteHeader(204)
		return
	}
	lock.Unlock()
	if deliver(m, q.Email, "你的 SuperLink 注册验证码为 "+code+"，5 分钟内有效。请勿转发。如非本人操作，请忽略此邮件。") != nil {
		fail("验证码发送失败，请稍后重试或联系管理员")
		return
	}
	lock.Lock()
	pending[q.Email] = &challenge{code, time.Now().Add(5 * time.Minute), 5}
	lock.Unlock()
	w.WriteHeader(204)
}
