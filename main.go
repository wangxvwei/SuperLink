package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	_ "embed"
	"net"
	"path/filepath"

	"encoding/hex"
	"encoding/json"
	"io"

	"golang.org/x/crypto/bcrypt"
	"log"
	"maps"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"sync"
	"time"
)

//go:embed index.html
var page []byte

//go:embed favicon.svg
var favicon []byte

//go:embed cdn.js
var poolJS []byte

type Plan struct {
	Extra                string
	GB, Days             int
	Max                  int `json:",omitempty"`
	TW, US, R, H, X, CDN bool
}
type User struct {
	AwaitingApproval bool `json:",omitempty"`
	Protection       Protection
	History          []Visit                        `json:",omitempty"`
	Sharing          string                         `json:",omitempty"`
	DeviceRevision   string                         `json:",omitempty"`
	PanelLinks       map[string]map[string][]string `json:",omitempty"`
	PanelBytes       map[string]int64               `json:",omitempty"`
	PanelBase        map[string]int64
	SyncID           string `json:",omitempty"`
	Email            string `json:",omitempty"`
	AdminRemark      string `json:",omitempty"`
	Sub              string
	Auto             map[string]bool `json:",omitempty"`
	Total, Base      int64
	Links            map[string][]string `json:",omitempty"`
	Bound            map[string]string   `json:",omitempty"`
	Usage            map[string]int64
	Name             string
	Plan             Plan
	Used             float64
	Until            int64
	Off              bool
	Devices          map[string]string
	Fetch            map[string]FetchInfo `json:",omitempty"`
	Paused           map[string]bool      `json:",omitempty"`
	Presence         map[string]Presence  `json:",omitempty"` // Response only.
	Hash             string               `json:",omitempty"`
	LegacyUsage      bool                 `json:",omitempty"` // Response only, no per-device renewal snapshot.
}
type Notice struct{ ID, Text string }
type DB struct {
	Policy        Policy
	Notice        Notice
	VerifyEmail   bool
	NoInvite      bool
	NoApproval    bool `json:",omitempty"`
	Last          int64
	Default       Plan
	Users         map[string]*User
	Invite, Admin string
	AdminName     string `json:",omitempty"`
	Edge          int
}
type Request struct {
	Policy     *Policy
	NoticeText *string
	MailSettings
	Actor                                 string
	VerifyEmail                           *bool
	Email, Code, Auth                     string
	NewPassword                           string
	TargetEmail                           *string
	AdminRemark                           *string
	NoInvite                              *bool
	NoApproval                            *bool
	Action, Name, Password, Invite, Token string
	Plan                                  Plan
	Off                                   bool
}

var lock sync.Mutex
var sessions = map[string]string{}
var valid = regexp.MustCompile("^[a-zA-Z0-9_一-龥-]{2,24}$")
var customInvite = regexp.MustCompile(`^[\p{L}\p{N}\p{P}\p{S}]{12,64}$`)
var registrationName = regexp.MustCompile("^[A-Za-z]{2,24}$")

type passwordFailure struct {
	count int
	until time.Time
}

var passwordFailures = map[string]passwordFailure{}

// Called with lock held, for existing accounts only (including admin).
func verifyPassword(w http.ResponseWriter, name, hash, password, message string) bool {
	key := strings.ToLower(name)
	now := time.Now()
	failure := passwordFailures[key]
	if !now.Before(failure.until) {
		failure = passwordFailure{until: now.Add(5 * time.Minute)}
	}
	if failure.count < 8 {
		if password != "" && len(password) <= 72 && bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil {
			delete(passwordFailures, key)
			return true
		}
		failure.count++
		passwordFailures[key] = failure
	}
	if failure.count >= 8 {
		http.Error(w, "密码验证失败次数过多，请稍后再试", http.StatusTooManyRequests)
	} else {
		http.Error(w, message, http.StatusBadRequest)
	}
	return false
}

func (d DB) nameTaken(name, except string) bool {
	for existing := range d.Users {
		if existing != except && strings.EqualFold(existing, name) {
			return true
		}
	}
	return false
}

func key() string {
	b := make([]byte, 24)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func hash(s string) string {
	b, e := bcrypt.GenerateFromPassword([]byte(s), 11)
	if e != nil {
		panic(e)
	}
	return string(b)
}
func save(d DB) error {
	if err := d.validateUsers(); err != nil {
		return err
	}
	d.pruneVisits(time.Now().Unix())
	b, e := json.Marshal(d)
	if e != nil {
		return e
	}
	if e = os.WriteFile("state.tmp", b, 0600); e != nil {
		return e
	}
	return os.Rename("state.tmp", "state.json")
}
func (p Plan) ok() bool {
	return p.GB > 0 && p.GB <= 9999 && p.Max > 0 && p.Max <= 20 && p.Days > 0 && p.Days <= 3650 && (p.TW || p.US || p.Extra != "") && p.validPanels() && (p.R || p.H || p.X) && (!p.CDN || p.X)
}
func (u User) active() bool {
	return !u.AwaitingApproval && !u.Off && u.Used < float64(u.Plan.GB) && u.Until > time.Now().Unix()
}
func isJSON(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/json"
}

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

const sessionExpired = "登录已失效，请重新登录"
const defaultUnavailable = "默认套餐暂不可用，请联系管理员检查线路和协议"

// Call with lock held.
func sessionName(r *http.Request) string {
	if c, err := r.Cookie("superlink"); err == nil {
		return sessions[c.Value]
	}
	return ""
}

func forgetSession(r *http.Request) {
	if c, err := r.Cookie("superlink"); err == nil {
		delete(sessions, c.Value)
	}
}

func revokeSessions(account string) {
	for id, name := range sessions {
		if name == account {
			delete(sessions, id)
		}
	}
}
func requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	switch sessionName(r) {
	case "admin":
		return true
	case "":
		http.Error(w, sessionExpired, http.StatusForbidden)
	default:
		http.Error(w, "需要管理员权限", http.StatusBadRequest)
	}
	return false
}

func expireSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "superlink", Path: "/", HttpOnly: true, Secure: os.Getenv("PUBLIC") == "1", SameSite: http.SameSiteStrictMode, MaxAge: -1})
}
func serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	fail := func(s string) { http.Error(w, s, 400) }
	switch r.URL.Path {
	case "/api/v1/version":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"data": currentVersion})
		return
	case "/api/v1/update/check", "/api/v1/update/apply":
		updateAPI(w, r)
		return
	}
	if r.URL.Path == "/favicon.svg" {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write(favicon)
		return
	}
	if r.URL.Path == "/cdn.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(poolJS)
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/admin" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
		return
	}
	if r.URL.Path == "/panels" {
		panelAPI(w, r)
		return
	}
	if r.URL.Path == "/cdn" {
		cdnAPI(w, r)
		return
	}
	var q Request
	if strings.HasPrefix(r.URL.Path, "/s/") || strings.HasPrefix(r.URL.Path, "/sub/") {
		subscription(w, r)
		return
	}
	if r.URL.Path != "/api" || r.Method != "POST" || !isJSON(r) || decodeJSON(w, r, 4096, &q) != nil {
		http.NotFound(w, r)
		return
	}
	q.Email = strings.ToLower(strings.TrimSpace(q.Email))
	if q.Action == "sendCode" || q.Action == "sendResetCode" || q.Action == "mailbox" {
		mailAction(w, r, q)
		return
	}
	lock.Lock()
	defer lock.Unlock()
	me := sessionName(r)
	if q.Actor != "" && me != "" && q.Actor != me {
		http.Error(w, "登录账号已切换，请确认当前账号后重试", http.StatusConflict)
		return
	}
	if q.Action == "logout" {
		forgetSession(r)
		expireSessionCookie(w)
		me = ""
	}
	d, e := readDB()
	if e != nil {
		fail("数据不可用")
		return
	}
	adminName := cmp.Or(d.AdminName, "admin")
	if me != "" && me != "admin" && d.Users[me] == nil {
		forgetSession(r)
		me = ""
	}
	switch q.Action {
	case "subscriptionLog", "approve", "setPolicy", "exempt", "monitor", "secureReset", "history", "setNotice", "clearDevices", "drop", "pauseDevice", "resumeDevice", "adminRename", "adminPassword", "inviteMode", "deleteUser", "default", "edit", "renew", "setInvite", "rotateInvite", "setEmail", "setRemark":
		if me != "admin" {
			status := http.StatusBadRequest
			if q.Action == "setInvite" || q.Action == "rotateInvite" || q.Action == "setEmail" || q.Action == "setRemark" {
				status = http.StatusForbidden
			}
			message := "需要管理员权限"
			if me == "" {
				message = sessionExpired
			}
			http.Error(w, message, status)
			return
		}
	case "rename", "changePassword", "resetSub", "closeAccount":
		if me == "" {
			fail(sessionExpired)
			return
		}
	}
	if q.Action == "register" || q.Action == "rename" {
		if !registrationName.MatchString(q.Name) || strings.EqualFold(q.Name, adminName) || strings.EqualFold(q.Name, "admin") || strings.EqualFold(q.Name, "demo") {
			fail("请使用真实名字的拼音，限 2–24 个英文字母，不能使用系统保留名称")
			return
		}
	}
	if q.Action == "register" {
		if q.Password == "" || len(q.Password) > 72 {
			fail("密码不能为空，最长 72 字节")
			return
		}
	}
	if q.Action == "register" || q.Action == "login" {
		if !valid.MatchString(q.Name) {
			fail("用户名格式不正确")
			return
		}
		if q.Action == "register" {
			if len(views) > 0 && !d.Default.ok() {
				fail(defaultUnavailable)
				return
			}
			if !q.eligible(d) || d.nameTaken(q.Name, "") {
				fail("邮箱或账号已注册、邀请码无效或名额已满")
				return
			}
			if !d.VerifyEmail {
				q.Email = ""
			}
			if d.VerifyEmail && !verified(q.Email, q.Code) {
				fail("验证码错误或已失效，请检查邮箱和验证码")
				return
			}
			user := &User{Name: q.Name, SyncID: identifier(key()), Email: q.Email, Sub: key(), Plan: d.Default, AwaitingApproval: !d.NoApproval, Hash: hash(q.Password), Devices: map[string]string{}, PanelBase: map[string]int64{}}
			if d.NoApproval {
				user.Until = time.Now().Unix() + int64(d.Default.Days)*86400
			}
			d.Users[q.Name] = user
			if save(d) != nil {
				fail("注册保存失败，请重试")
				return
			}
			if d.VerifyEmail {
				delete(pending, q.Email)
			}
		} else {
			h := d.Admin
			if q.Name == adminName {
				q.Name = "admin" // Sessions use a stable role even after a login rename.
			} else {
				if q.Name == "admin" || d.Users[q.Name] == nil {
					fail("登录失败")
					return
				}
				h = d.Users[q.Name].Hash
			}
			if !verifyPassword(w, q.Name, h, q.Password, "登录失败") {
				return
			}
		}
		me = q.Name
	}
	u := d.Users[me]
	admin := me == "admin"
	var oldResetKey string
	switch q.Action {
	case "state", "logout", "register", "login":
	case "subscriptionLog":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(subscriptionEvents(d))
		return
	case "approve":
		v := d.Users[q.Name]
		if v == nil || !v.AwaitingApproval || q.Name == "demo" || q.Token != v.deviceRevision() || v.Off || !v.Plan.ok() {
			fail("请刷新并检查待审核账号、套餐和可用线路")
			return
		}
		v.AwaitingApproval = false
		v.Until = time.Now().Unix() + int64(v.Plan.Days)*86400
	case "setPolicy":
		if q.Policy == nil || !q.Policy.valid() || q.Token != d.Policy.ID {
			fail("设置无效或已变化，请刷新后重试")
			return
		}
		d.Policy = *q.Policy
		d.Policy.ID = key()[:16]
		for _, v := range d.Users {
			v.Protection.restart(time.Now().Unix())
		}
	case "exempt", "monitor", "secureReset":
		v := d.Users[q.Name]
		if v == nil || q.Name == "demo" || q.Token != v.deviceRevision() {
			fail("账号状态已变化，请刷新后重试")
			return
		}
		now := time.Now().Unix()
		if q.Action == "secureReset" {
			v.secureReset(now, "管理员重置")
		} else {
			g := &v.Protection
			g.restart(now)
			g.Exempt = q.Action == "exempt"
			g.Review = false
			if g.Exempt {
				g.log(now, "管理员豁免", "")
			} else {
				g.log(now, "管理员恢复监测", "")
			}
		}
	case "history":
		v := d.Users[q.Name]
		if v == nil || q.Name == "demo" {
			fail("用户不存在")
			return
		}
		d.pruneVisits(time.Now().Unix())
		for i := range v.History {
			v.History[i].Hardware = ""
			if len(v.History[i].Link) > 8 {
				v.History[i].Link = v.History[i].Link[:8]
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v.History)
		return
	case "setNotice":
		if q.NoticeText == nil || q.Token != d.Notice.ID {
			fail("公告已更新，请刷新后再试")
			return
		}
		text := strings.TrimSpace(*q.NoticeText)
		if utf8.RuneCountInString(text) > 500 {
			fail("公告最多 500 字")
			return
		}
		d.Notice = Notice{ID: key()[:16], Text: text}
	case "clearDevices":
		v := d.Users[q.Name]
		if v == nil || q.Name == "demo" || len(v.Devices) == 0 || q.Token != v.deviceRevision() {
			fail("登记列表已变化，请刷新后重试")
			return
		}
		v.clearDevices()
		v.Protection.restart(time.Now().Unix())
	case "adminRename", "adminPassword":
		if !verifyPassword(w, "admin", d.Admin, q.Password, "当前密码不正确") {
			return
		}
		if q.Action == "adminRename" {
			if !registrationName.MatchString(q.Name) || strings.EqualFold(q.Name, "demo") || q.Name == adminName || d.nameTaken(q.Name, "") {
				fail("请使用未占用的 2–24 个英文字母作为新用户名")
				return
			}
			d.AdminName = q.Name
		} else {
			if q.NewPassword == "" || len(q.NewPassword) > 72 {
				fail("新密码不能为空，最长 72 字节")
				return
			}
			d.Admin = hash(q.NewPassword)
		}
		if save(d) != nil {
			fail("管理员账号保存失败，请重试")
			return
		}
		revokeSessions("admin")
		expireSessionCookie(w)
		w.WriteHeader(204)
		return
	case "changePassword", "resetPassword":
		if q.NewPassword == "" || len(q.NewPassword) > 72 {
			fail("新密码不能为空，最长 72 字节")
			return
		}
		if q.Action == "changePassword" {
			if admin || me == "demo" {
				fail("请使用个人账号修改密码")
				return
			}
			if !verifyPassword(w, me, u.Hash, q.Password, "当前密码不正确") {
				return
			}
		} else {
			u = d.recoveryUser(q.Email)
			if u == nil || !verified(u.resetKey(), q.Code) {
				fail("邮箱或验证码不正确，或验证码已失效")
				return
			}
		}
		u.Hash = hash(q.NewPassword)
		if save(d) != nil {
			fail("密码保存失败，请重试")
			return
		}
		delete(passwordFailures, strings.ToLower(u.Name))
		delete(pending, u.resetKey())
		revokeSessions(u.Name)
		if me == u.Name {
			expireSessionCookie(w)
		}
		w.WriteHeader(204)
		return
	case "rename":
		if admin || me == "demo" {
			fail("请登录个人账号后修改用户名")
			return
		}
		if !verifyPassword(w, me, u.Hash, q.Password, "当前密码不正确") {
			return
		}
		if q.Name == me || d.nameTaken(q.Name, me) {
			fail("请换一个未被使用的新用户名")
			return
		}
		// Preserve the original identity for accounts created before SyncID was stored.
		u.SyncID = u.syncID()
		delete(d.Users, me)
		u.Name = q.Name
		d.Users[q.Name] = u
	case "setInvite":
		if !customInvite.MatchString(q.Invite) {
			fail("邀请码需为 12–64 个字符，可用中文、字母、数字和符号，不能含空格")
			return
		}
		if q.Invite == d.Invite {
			fail("新邀请码与当前邀请码相同")
			return
		}
		d.Invite = q.Invite
	case "rotateInvite":
		d.Invite = key()[:24]
	case "setRemark":
		v := d.Users[q.Name]
		if v == nil || q.Name == "demo" || q.AdminRemark == nil {
			fail("请选择个人账号并提交备注")
			return
		}
		remark := strings.TrimSpace(*q.AdminRemark)
		if utf8.RuneCountInString(remark) > 300 {
			fail("备注不能超过 300 个字符")
			return
		}
		v.AdminRemark = remark
	case "setEmail":
		v := d.Users[q.Name]
		if v == nil || q.Name == "admin" || q.Name == "demo" || q.TargetEmail == nil {
			fail("请选择个人账号并填写目标邮箱")
			return
		}
		next := strings.ToLower(strings.TrimSpace(*q.TargetEmail))
		if next != "" {
			if !validAddress(next) {
				fail("邮箱格式不正确")
				return
			}
			for name, other := range d.Users {
				if name != q.Name && other != nil && strings.EqualFold(other.Email, next) {
					fail("该邮箱已被其他账号绑定")
					return
				}
			}
		}
		oldResetKey = v.resetKey()
		v.Email = next
	case "inviteMode":
		if q.NoInvite == nil || q.VerifyEmail == nil {
			fail("请指定注册方式")
			return
		}
		if *q.VerifyEmail && senderConfig().Sender == "" {
			fail("请先配置 SMTP 发件邮箱并测试发信")
			return
		}
		d.VerifyEmail = *q.VerifyEmail
		d.NoInvite = *q.NoInvite
		if q.NoApproval != nil {
			d.NoApproval = *q.NoApproval
		}
	case "deleteUser", "closeAccount":
		if q.Action == "closeAccount" {
			if admin || u == nil || me == "demo" || q.Name != me || q.Token != me {
				fail("请确认本人的用户名")
				return
			}
			if !verifyPassword(w, me, u.Hash, q.Password, "当前密码不正确") {
				return
			}
			u = nil
		}
		if q.Name == "admin" || q.Name == "demo" || d.Users[q.Name] == nil || q.Token != q.Name {
			fail("请确认要删除的用户名")
			return
		}
		oldResetKey = d.Users[q.Name].resetKey()
		delete(d.Users, q.Name)
	case "default", "edit":
		v := d.Users[q.Name]
		if q.Action == "edit" && (v == nil || q.Name == "demo") {
			fail("请选择个人账号")
			return
		}
		// Disabling an existing plan must still work when a route is offline.
		disableOnly := q.Action == "edit" && q.Off && v.Plan == q.Plan
		if !disableOnly && !q.Plan.ok() {
			fail("请检查额度和设备数，并为每台选中的 VPS 选择至少一个可用协议。CDN 需要开启 XHTTP")
			return
		}
		if q.Action == "default" {
			d.Default = q.Plan
		} else {
			if !disableOnly && len(v.Devices) > q.Plan.Max {
				fail("请先解绑多余设备，再保存")
				return
			}
			if v.Plan != q.Plan || q.Off || v.Off {
				v.Links = nil
				v.PanelLinks = nil
			}
			v.Plan = q.Plan
			v.Off = q.Off
		}
	case "renew":
		if d.Users[q.Name] == nil || q.Name == "demo" {
			fail("请选择个人账号")
			return
		}
		v := d.Users[q.Name]
		if v.AwaitingApproval {
			fail("请先审核账号")
			return
		}
		v.Until = max(v.Until, time.Now().Unix()) + int64(v.Plan.Days)*86400
		v.Base = v.Total
		v.Used = 0
		v.PanelBase = maps.Clone(v.PanelBytes)
		if v.PanelBase == nil {
			v.PanelBase = map[string]int64{}
		}
		v.Links = nil
		v.PanelLinks = nil
	case "resetSub":
		if admin || me == "demo" {
			fail("请使用个人账号重置订阅")
			return
		}
		if u.Sub == "" || q.Token != u.Sub {
			fail("订阅链接已变更，请刷新页面")
			return
		}
		if u.AwaitingApproval || len(u.Paused) > 0 || u.Off {
			fail("当前账号或设备受限，请联系管理员")
			return
		}
		u.Sub = key()
		u.clearDevices()
		u.Protection.log(time.Now().Unix(), "本人重置", "旧节点等待同步撤销")
	case "drop", "pauseDevice", "resumeDevice":
		u = d.Users[q.Name]
		if u == nil || u.Name == "demo" || u.Devices[q.Token] == "" {
			fail("未找到设备")
			return
		}
		if q.Action != "drop" {
			if q.Action == "pauseDevice" {
				if u.Paused == nil {
					u.Paused = map[string]bool{}
				}
				u.Paused[q.Token] = true
				delete(u.Links, q.Token)
				for _, m := range u.PanelLinks {
					delete(m, q.Token)
				}
			} else {
				delete(u.Paused, q.Token)
			}
			break
		}
		delete(u.Paused, q.Token)
		delete(u.Fetch, q.Token)
		delete(u.Auto, q.Token)
		delete(u.Devices, q.Token)
		for _, m := range u.PanelLinks {
			delete(m, q.Token)
		}
		delete(u.Links, q.Token)
		delete(u.Bound, q.Token)
		delete(u.Usage, q.Token)
	default:
		fail("无效操作")
		return
	}
	issue := u != nil && !admin && u.Name != "demo" && u.Sub == ""
	if issue {
		u.Sub = key()
	}
	if (issue || q.Action != "state" && q.Action != "login" && q.Action != "logout" && q.Action != "register") && save(d) != nil {
		fail("保存失败")
		return
	}
	if q.Action == "login" || q.Action == "register" {
		forgetSession(r)
		t := key()
		sessions[t] = me
		time.AfterFunc(8*time.Hour, func() { lock.Lock(); delete(sessions, t); lock.Unlock() })
		http.SetCookie(w, &http.Cookie{Name: "superlink", Value: t, Path: "/", HttpOnly: true, Secure: os.Getenv("PUBLIC") == "1", SameSite: http.SameSiteStrictMode, MaxAge: 28800})
	}
	if oldResetKey != "" {
		delete(pending, oldResetKey)
	}
	if q.Action == "rename" {
		for id, name := range sessions {
			if name == me {
				sessions[id] = q.Name
			}
		}
		me = q.Name
	}
	if q.Action == "deleteUser" || q.Action == "closeAccount" {
		if q.Action == "closeAccount" {
			me = ""
			expireSessionCookie(w)
		}
		delete(passwordFailures, strings.ToLower(q.Name))
		for id, name := range sessions {
			if name == q.Name {
				delete(sessions, id)
			}
		}
	}
	if q.Action != "state" && q.Action != "login" && q.Action != "logout" && q.Action != "setRemark" && q.Action != "setNotice" {
		notify()
	}
	w.Header().Set("Content-Type", "application/json")
	var responseDB any
	if !admin {
		users := map[string]any{}
		if u != nil {
			if u.AwaitingApproval {
				u.Sub = ""
			}
			users[me] = map[string]any{"Name": u.Name, "Email": u.Email, "Plan": u.Plan, "Used": u.Used, "Until": u.Until, "Off": u.Off, "Sub": u.Sub, "Profile": identifier("profile:" + u.syncID()), "ResetAt": u.Protection.ResetAt, "AwaitingApproval": u.AwaitingApproval}
		}
		public := map[string]any{"NoInvite": d.NoInvite, "VerifyEmail": d.VerifyEmail, "NoApproval": d.NoApproval, "Users": users}
		if u != nil {
			public["Notice"] = d.Notice
		}
		responseDB = public
	} else {
		d.Policy = d.Policy.effective()
		d.AdminName = adminName
		d.Admin = ""
		now := time.Now().Unix()
		d.pruneVisits(now)
		for _, v := range d.Users {
			v.Sharing = v.sharing(now)
			v.History = nil
			v.DeviceRevision = v.deviceRevision()

			v.Protection.expire(d.Policy, now)
			if v.Links == nil {
				v.Links = map[string][]string{}
			}
			// Only accounts without a renewal snapshot still need legacy carry-over.
			v.LegacyUsage = v.PanelBase == nil
			if v.PanelBase != nil || v.Usage == nil {
				v.Usage = map[string]int64{}
			}
			v.Presence = map[string]Presence{}
			for t := range v.Devices {
				v.Presence[t] = v.presence(t, now)
				if !v.Paused[t] && v.ready(t) {
					v.Links[t] = nil
				} else {
					delete(v.Links, t)
				}
				for _, p := range panels {
					for _, r := range p.regions() {
						email := r.email(v.syncID(), t)
						v.Usage[t] += max(0, v.PanelBytes[email]-v.PanelBase[email])
					}
				}
			}
			v.PanelLinks = nil
			v.PanelBytes = nil
			v.PanelBase = nil
			v.SyncID = ""
			v.Hash = ""
			v.Sub = ""
			for t := range v.Links {
				v.Links[t] = nil
			}
			for t := range v.Bound {
				if strings.HasPrefix(v.Bound[t], "ua:link:") {
					v.Bound[t] = "link"
				} else if strings.HasPrefix(v.Bound[t], "ua:") {
					v.Bound[t] = "client"
				} else {
					v.Bound[t] = "hwid"
				}
			}
		}
		responseDB = d
	}
	mail := senderConfig()
	sender := mail.Sender
	result := map[string]any{"cdnCount": len(pools.ips()), "me": me, "db": responseDB, "mailReady": sender != ""}
	if admin {
		result["sender"] = sender
		result["smtp"] = mail.MailSettings
		result["panels"] = views
	} else if u != nil && len(u.Plan.routeNames()) > 0 {
		allowed := map[string]PanelView{}
		for name, v := range views {
			for _, route := range v.Routes {
				if u.Plan.has(route) {
					allowed[name] = PanelView{Name: name, R: v.Available.R, X: v.Available.X, H: v.Available.H, Available: v.Available, CDN: v.CDN}
					break
				}
			}
		}
		result["panels"] = allowed
	}
	json.NewEncoder(w).Encode(result)
}

var legacyHost = os.Getenv("SUPERLINK_LEGACY_HOST")
var fallbackCDN = os.Getenv("SUPERLINK_CDN_HOST")

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-init" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 75))
		pw := strings.TrimRight(string(b), "\r\n")
		if err != nil || len(pw) < 12 || len(pw) > 72 {
			log.Fatal("请从标准输入提供 12 至 72 字节的管理员密码")
		}
		d := DB{Admin: hash(pw), Invite: key()[:16], Users: map[string]*User{"demo": {Name: "demo"}}, Default: Plan{GB: 10, Days: 30, Max: 2, TW: true, R: true}}
		f, err := os.OpenFile("state.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(f).Encode(d); err != nil {
			log.Fatal(err)
		}
		if err = f.Close(); err != nil {
			log.Fatal(err)
		}
		return
	}
	page = bytes.ReplaceAll(page, []byte("__VERSION__"), []byte(currentVersion))
	d, e := readDB()
	if e != nil {
		log.Fatal(e)
	}
	if e = loadPools(d.Edge); e != nil {
		log.Fatal(e)
	}
	if err := loadPanels(); err != nil {
		log.Fatal(err)
	}

	addr := "127.0.0.1:18625"
	if os.Getenv("PUBLIC") == "1" {
		addr = ":18625"
	}
	s := http.Server{Addr: addr, Handler: http.HandlerFunc(serve), ReadTimeout: 8 * time.Second, WriteTimeout: 28 * time.Second, IdleTimeout: 30 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	if updates != "" {
		if err = os.Remove(filepath.Join(updates, "starting")); err != nil && !os.IsNotExist(err) {
			log.Fatal(err)
		}
	}
	loadProxy()
	startSubscriptionLog()
	go activityWorker()
	go panelWorker()
	go scheduleCDN()
	log.Fatal(s.Serve(ln))
}
