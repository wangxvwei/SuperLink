package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/wangxvwei/SuperLink/node"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const panelFile = "panels.json"

type Panel struct {
	Name, Host, URL, Token, Owner, CDNHost string
	Codes                                  []string
	Migrated                               []string
	code                                   string
	R, X, H                                int
	LinkHashes                             struct{ R, X, H string }
}
type PanelView struct {
	Name, Host, Status string
	Routes             []string
	R, X, H            int
	Available          struct{ R, X, H int }
	CDN                bool
	Last               int64
}

var panels []Panel
var views = map[string]PanelView{}
var panelWake = make(chan struct{}, 1)
var panelSync sync.Mutex

func notify() {
	select {
	case panelWake <- struct{}{}:
	default:
	}
}
func loadPanels() error {
	b, e := os.ReadFile(panelFile)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if e = json.Unmarshal(b, &panels); e != nil {
		return e
	}
	for _, p := range panels {
		if len(p.Owner) != 48 {
			return errors.New("invalid panel owner")
		}
		views[p.Name] = p.view()
	}
	return nil
}

var locations = map[string]string{"vps": "本机", "us": "加州", "tw": "台湾", "ph": "菲律宾"}

func (p Panel) regions() []Panel {
	var all []Panel
	codes := p.Codes
	if p.Migrated == nil && p.Name != "192" {
		codes = append([]string{"vps"}, codes...)
	}
	for _, code := range codes {
		r := p
		r.code = code
		r.Name = p.Name + "-" + locations[code]
		all = append(all, r)
	}
	return all
}
func (p Panel) view() PanelView {
	v := PanelView{Name: p.Name, Host: p.Host, R: p.R, X: p.X, H: p.H, Status: "等待同步"}
	if p.LinkHashes.R != "" {
		v.Available.R = p.R
	}
	if p.LinkHashes.X != "" {
		v.Available.X = p.X
	}
	if p.LinkHashes.H != "" {
		v.Available.H = p.H
	}
	v.CDN = v.Available.X > 0 && p.CDNHost != ""
	for _, r := range p.regions() {
		v.Routes = append(v.Routes, r.Name)
	}
	return v
}
func (p Plan) routeNames() []string {
	var names []string
	if p.TW {
		names = append(names, "192-台湾")
	}
	if p.US {
		names = append(names, "192-加州")
	}
	if p.Extra != "" {
		names = append(names, strings.Split(p.Extra, ",")...)
	}
	return names
}
func (p Plan) has(name string) bool { return slices.Contains(p.routeNames(), name) }
func (p Plan) validPanels() bool {
	seen := map[string]bool{}
	for _, n := range p.routeNames() {
		if seen[n] {
			return false
		}
		seen[n] = true
		found := false
		for _, v := range views {
			if slices.Contains(v.Routes, n) && (p.R && v.Available.R > 0 || p.X && v.Available.X > 0 || p.H && v.Available.H > 0) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

var panelHTTP = &http.Client{Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{ForceAttemptHTTP2: true, DialContext: (&net.Dialer{Timeout: 5 * time.Second, Control: publicDial}).DialContext}}

func publicDial(_, address string, _ syscall.RawConn) error {
	ip, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	_, err = PublicCDNIP(ip)
	return err
}

func (p Panel) call(path string, data, out any) error {
	method := "GET"
	var b []byte
	if data != nil {
		method = "POST"
		b, _ = json.Marshal(data)
	}
	req, e := http.NewRequest(method, p.URL+"/panel/api/"+path, bytes.NewReader(b))
	if e != nil {
		return errors.New("面板地址无效")
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, e := panelHTTP.Do(req)
	if e != nil {
		return errors.New("无法连接面板，请检查 HTTPS 地址、证书和网络")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("面板 HTTP %d", res.StatusCode)
	}
	var reply struct {
		Success bool
		Msg     string
		Obj     json.RawMessage
	}
	if json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&reply) != nil {
		return errors.New("面板数据格式不兼容")
	}
	if !reply.Success {
		switch strings.ToLower(strings.TrimSpace(reply.Msg)) {
		case "timeout", "temporarily unavailable", "try again later":
			return errors.New("面板暂时无法完成请求，请稍后重试")
		}
		return errors.New("3x-ui 拒绝请求，请检查 API 权限与版本")
	}
	if path == "clients/bulkDisable" || path == "clients/bulkDel" {
		return checkBulkReply(reply.Obj)
	}
	if out != nil && (string(reply.Obj) == "null" || json.Unmarshal(reply.Obj, out) != nil) {
		return errors.New("面板数据格式不兼容")
	}
	return nil
}

func checkBulkReply(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		return errors.New("面板批量操作结果无法确认，请重试")
	}
	for key, value := range fields {
		key = strings.ToLower(key)
		if key != "skipped" && key != "nodepending" && key != "errors" && !strings.HasPrefix(key, "fail") {
			continue
		}
		switch v := value.(type) {
		case nil:
			continue
		case bool:
			if !v {
				continue
			}
		case float64:
			if v == 0 {
				continue
			}
		case string:
			if v == "" || v == "0" {
				continue
			}
		case []any:
			if len(v) == 0 {
				continue
			}
		case map[string]any:
			if len(v) == 0 {
				continue
			}
		}
		return errors.New("面板批量操作未完成，请重试或确认节点状态")
	}
	return nil
}

type inbound struct {
	ID, Port         int
	Enable           bool
	Listen, Protocol string
	Settings         struct {
		Encryption string
		Version    int
	}
	StreamSettings struct {
		Network, Security string
		RealitySettings   struct {
			ServerNames, ShortIds []string
			Settings              struct{ PublicKey, Fingerprint string }
		}
		XHTTPSettings struct{ Host, Path, Mode string }
		TLSSettings   struct{ ServerName string }
		ExternalProxy []struct {
			Dest, SNI string
			Port      int
		}
	}
}

func (i inbound) xhttpPort() int {
	if proxy := i.StreamSettings.ExternalProxy; len(proxy) > 0 {
		return proxy[0].Port
	}
	return i.Port
}

func (i inbound) kind() string {
	if !i.Enable || i.ID <= 0 || i.Port < 1 || i.Port > 65535 {
		return ""
	}
	s := i.StreamSettings
	r := s.RealitySettings
	if i.Protocol == "vless" && i.Settings.Encryption != "" && i.Settings.Encryption != "none" {
		return ""
	}
	switch {
	case i.Protocol == "vless" && s.Security == "reality" && (s.Network == "tcp" || s.Network == "raw") && len(r.ServerNames) > 0 && len(r.ShortIds) > 0 && r.Settings.PublicKey != "":
		return "reality"
	case i.Protocol == "vless" && s.Network == "xhttp" && s.XHTTPSettings.Host != "" && (s.Security == "tls" || len(s.ExternalProxy) > 0):
		host := s.XHTTPSettings.Host
		if strings.ContainsAny(host, "/?#@ []\\\t\r\n") || strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return ""
		}
		if port := i.xhttpPort(); port < 1 || port > 65535 || retiredXHTTP(host, port) {
			return ""
		}
		return "xhttp"
	case i.Protocol == "hysteria" && s.Network == "hysteria" && s.Security == "tls" && s.TLSSettings.ServerName != "" && i.Settings.Version == 2:
		return "hysteria"
	}
	return ""
}

func (p Panel) inboundMatches(id int, in inbound) bool {
	if id <= 0 || in.ID != id {
		return false
	}
	switch id {
	case p.R:
		return in.kind() == "reality"
	case p.X:
		return in.kind() == "xhttp"
	case p.H:
		return in.kind() == "hysteria"
	}
	return false
}

func (p Panel) discover() (map[int]inbound, error) {
	var list []inbound
	if err := p.call("inbounds/list", nil, &list); err != nil {
		return nil, err
	}
	found := map[int]inbound{}
	for _, i := range list {
		if _, duplicate := found[i.ID]; duplicate {
			found[i.ID] = inbound{}
		} else {
			found[i.ID] = i
		}
	}
	maps.DeleteFunc(found, func(_ int, i inbound) bool { return i.kind() == "" })
	return found, nil
}

// Hash the exact subscription parameters, independent of device credentials.
func (p *Panel) describeLinks(ins map[int]inbound) {
	c := panelClient{UUID: "id", Auth: "auth"}
	hash := func(link string) string {
		if link == "" {
			return ""
		}
		return identifier(link)
	}
	x := p.link(ins[p.X], c)
	p.LinkHashes.R = hash(p.link(ins[p.R], c))
	p.LinkHashes.X = hash(x)
	p.LinkHashes.H = hash(p.link(ins[p.H], c))
	p.CDNHost = ""
	if tpl, err := node.ParseCDNTemplate(x); err == nil && tpl.Port == 443 {
		p.CDNHost = tpl.Host
	}
}

func (p *Panel) check() error {
	u, e := url.Parse(p.URL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || p.Token == "" || !regexp.MustCompile("^[a-zA-Z0-9一-龥_-]{1,24}$").MatchString(p.Name) {
		return errors.New("检查名称、HTTPS 面板根地址和 API Token")
	}
	host, e := PublicCDNIP(p.Host)
	if e != nil {
		return errors.New("请填写 VPS 公网 IP")
	}
	p.Host = host
	p.URL = strings.TrimRight(p.URL, "/")
	ins, e := p.discover()
	if e != nil {
		return e
	}
	for _, id := range []int{p.R, p.X, p.H} {
		if id < 0 {
			return errors.New("入站编号无效")
		}
	}
	for _, pair := range []struct {
		kind string
		id   *int
	}{{"reality", &p.R}, {"xhttp", &p.X}, {"hysteria", &p.H}} {
		var matches []int
		for id, i := range ins {
			if i.kind() == pair.kind {
				matches = append(matches, id)
			}
		}
		if *pair.id != 0 && !slices.Contains(matches, *pair.id) {
			return fmt.Errorf("入站 %d 未启用或不兼容", *pair.id)
		}
		if *pair.id == 0 && len(matches) > 1 {
			return fmt.Errorf("存在多个 %s 入站，请指定编号", pair.kind)
		}
		if *pair.id == 0 && len(matches) == 1 {
			*pair.id = matches[0]
		}
	}
	if p.R+p.X+p.H == 0 {
		return errors.New("未找到支持的已启用入站")
	}
	p.describeLinks(ins)
	var clients []panelClient
	return p.call("clients/list", nil, &clients)
}

// Call with lock held.
func panelIndex(name string) int {
	return slices.IndexFunc(panels, func(p Panel) bool { return p.Name == name })
}

// Check only this panel's routes. Keep the original DB intact for rollback.
func (p Panel) checkPlans(old Panel, d *DB) (bool, error) {
	routes := p.view().Routes
	affected := func(plan Plan) bool {
		changed := plan.R && (old.R != p.R || old.LinkHashes.R != p.LinkHashes.R) ||
			plan.H && (old.H != p.H || old.LinkHashes.H != p.LinkHashes.H) ||
			plan.X && (old.X != p.X || old.LinkHashes.X != p.LinkHashes.X || old.CDNHost != p.CDNHost)
		return changed && slices.ContainsFunc(routes, plan.has)
	}
	if affected(d.Default) && len(old.ids(d.Default)) > 0 && len(p.ids(d.Default)) == 0 {
		return false, errors.New("默认套餐在该面板将没有可用入站，请先调整套餐")
	}
	dirty := false
	for name, u := range d.Users {
		if name == "demo" || !affected(u.Plan) {
			continue
		}
		if len(old.ids(u.Plan)) > 0 && len(p.ids(u.Plan)) == 0 {
			return false, errors.New("已有用户套餐在该面板将没有可用入站，请先调整套餐")
		}
		next := *u
		next.PanelLinks = maps.Clone(u.PanelLinks)
		for _, route := range routes {
			delete(next.PanelLinks, route)
		}
		if len(u.Links) == 0 && len(next.PanelLinks) == len(u.PanelLinks) {
			continue
		}
		// Legacy links have no route key and bypass the per-route readiness check.
		next.Links = nil
		if !dirty {
			d.Users = maps.Clone(d.Users)
			dirty = true
		}
		d.Users[name] = &next
	}
	return dirty, nil
}

func panelAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || !isJSON(r) {
		http.NotFound(w, r)
		return
	}
	action := r.URL.Query().Get("action")
	update := action == "update"
	existing := update || action == "sync"
	admin := func() bool {
		if name := sessionName(r); update && name != "" && name != "admin" {
			http.Error(w, "需要管理员权限", http.StatusForbidden)
			return false
		}
		return requireAdmin(w, r)
	}
	lock.Lock()
	ok := admin()
	lock.Unlock()
	if !ok {
		return
	}
	if !existing && action != "" && action != "add" {
		http.Error(w, "无效面板操作", 400)
		return
	}
	var p Panel
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&p) != nil {
		http.Error(w, "参数无效", 400)
		return
	}
	var original Panel
	if existing {
		deadline := time.Now().Add(5 * time.Second)
		for !panelSync.TryLock() {
			if time.Now().After(deadline) {
				http.Error(w, "正在同步，请稍后重试", 409)
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
		defer panelSync.Unlock()
		lock.Lock()
		if !admin() {
			lock.Unlock()
			return
		}
		index := panelIndex(p.Name)
		if index >= 0 {
			original = panels[index]
		}
		lock.Unlock()
		if index < 0 {
			http.Error(w, "未找到已添加的 VPS", 404)
			return
		}
		requested := p
		p = original
		if update {
			if (requested.Host != "" && requested.Host != p.Host) || (requested.URL != "" && requested.URL != p.URL) {
				http.Error(w, "暂不支持修改面板地址或 IP", 400)
				return
			}
			if requested.Token != "" {
				p.Token = requested.Token
			}
			p.R, p.X, p.H = requested.R, requested.X, requested.H
		}
	} else {
		p.Owner = key()
		p.Codes = nil
		p.Migrated = nil
	}
	if e := p.check(); e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	lock.Lock()
	defer lock.Unlock()
	if !admin() {
		return
	}
	if existing {
		p.Host, p.URL = original.Host, original.URL
	}
	if status, err := p.savePanel(existing); err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	notify()
	json.NewEncoder(w).Encode(views[p.Name])
}

// Call with lock held. Updates also hold panelSync during discovery and save.
func (p Panel) savePanel(existing bool) (int, error) {
	next := slices.Clone(panels)
	var rollback *DB
	if existing {
		index := panelIndex(p.Name)
		if index < 0 {
			return 404, errors.New("未找到已添加的 VPS")
		}
		d, err := panelState()
		if err != nil {
			return 500, errors.New("读取账号数据失败")
		}
		before := d
		dirty, err := p.checkPlans(panels[index], &d)
		if err != nil {
			return 409, err
		}
		// Invalidate first so a crash cannot publish a new panel with old links.
		if dirty {
			if save(d) != nil {
				return 500, errors.New("保存账号数据失败")
			}
			rollback = &before
		}
		next[index] = p
	} else {
		for _, old := range panels {
			oldHost, _ := PublicCDNIP(old.Host)
			if old.Name == p.Name || old.URL == p.URL || oldHost == p.Host {
				return 409, errors.New("该名称、IP 或面板已添加")
			}
		}
		if (legacyHost != "" && p.Host == legacyHost) || p.Name == "192" {
			return 409, errors.New("192 已接入")
		}
		next = append(next, p)
	}
	if writeCDNFile(panelFile, next) != nil {
		if rollback != nil && save(*rollback) != nil {
			notify()
			return 500, errors.New("面板保存失败，订阅缓存待重新同步")
		}
		return 500, errors.New("保存失败")
	}
	panels = next
	views[p.Name] = p.view()
	return 200, nil
}

type panelClient struct {
	Email, UUID, Auth, Comment                 string
	Flow                                       string `json:"flow,omitempty"`
	Enable                                     bool
	ExpiryTime, TotalGB                        int64
	InboundIds                                 []int
	flowKnown, enableKnown, trafficEnableKnown bool
	Traffic                                    struct {
		Up, Down int64
		Enable   bool
	}
}

func (c *panelClient) UnmarshalJSON(b []byte) error {
	type fields panelClient
	var wire struct {
		fields
		Flow    *string `json:"flow"`
		Enable  *bool
		Traffic struct {
			Up, Down int64
			Enable   *bool
		}
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		return err
	}
	*c = panelClient(wire.fields)
	c.Traffic.Up, c.Traffic.Down = wire.Traffic.Up, wire.Traffic.Down
	if wire.Flow != nil {
		c.Flow, c.flowKnown = *wire.Flow, true
	}
	if wire.Enable != nil {
		c.Enable, c.enableKnown = *wire.Enable, true
	}
	if wire.Traffic.Enable != nil {
		c.Traffic.Enable, c.trafficEnableKnown = *wire.Traffic.Enable, true
	}
	return nil
}

func (c panelClient) explicitlyDisabled() bool {
	return c.enableKnown && c.trafficEnableKnown && !c.Enable && !c.Traffic.Enable
}

func (p Panel) email(uid, t string) string {
	if legacyHost != "" && p.Host == legacyHost {
		suffix := "-" + p.code + "r"
		old := "sx443-" + uid + "-" + identifier(t) + suffix
		if slices.Contains(p.Migrated, old) {
			return old
		}
		// Keep the installed routing pattern, with a signed device field for new clients.
		prefix := "sx443-" + uid + "-" + identifier(t)[:8]
		return prefix + p.sign(prefix + suffix)[:16] + suffix
	}
	s := "sxl-" + p.code + "-" + uid + "-" + identifier(t)
	return s + "-" + p.sign(s)[:16]
}
func (p Panel) sign(s string) string {
	h := hmac.New(sha256.New, []byte(p.Owner))
	h.Write([]byte(s))
	return fmt.Sprintf("%x", h.Sum(nil))
}

var sxName = regexp.MustCompile("^sx443-[a-f0-9]{24}-[a-f0-9]{24}-(tw|us)r$")
var ownedName = regexp.MustCompile("^sxl-(vps|tw|us|ph)-[a-f0-9]{24}-[a-f0-9]{24}-[a-f0-9]{16}$")

func (p Panel) owns(s string) bool {
	if legacyHost != "" && p.Host == legacyHost {
		suffix := "-" + p.code + "r"
		if !sxName.MatchString(s) || !strings.HasSuffix(s, suffix) {
			return false
		}
		cut := len(s) - len(suffix) - 16
		return slices.Contains(p.Migrated, s) || s == s[:cut]+p.sign(s[:cut] + suffix)[:16]+suffix
	}
	return strings.HasPrefix(s, "sxl-"+p.code+"-") && ownedName.MatchString(s) && s[len(s)-16:] == p.sign(s[:len(s)-17])[:16]
}
func (p Panel) ids(plan Plan) []int {
	var ids []int
	if plan.R && p.R > 0 {
		ids = append(ids, p.R)
	}
	if plan.H && p.H > 0 {
		ids = append(ids, p.H)
	}
	if plan.X && p.X > 0 {
		ids = append(ids, p.X)
	}
	return ids
}
func (p Panel) link(i inbound, c panelClient) string {
	if !p.inboundMatches(i.ID, i) {
		return ""
	}
	s := i.StreamSettings
	addr := p.Host
	port := i.Port
	user := c.UUID
	proto := "vless"
	label := "Reality"
	q := url.Values{}
	switch i.ID {
	case p.R:
		r := s.RealitySettings
		q.Set("security", "reality")
		q.Set("type", "tcp")
		q.Set("flow", realityFlow)
		q.Set("pbk", r.Settings.PublicKey)
		q.Set("sid", r.ShortIds[0])
		q.Set("fp", "chrome")
		q.Set("sni", r.ServerNames[0])
	case p.X:
		x := s.XHTTPSettings
		label = "XHTTP"
		addr = x.Host
		port = i.xhttpPort()
		q.Set("security", "tls")
		q.Set("type", "xhttp")
		q.Set("path", x.Path)
		q.Set("host", addr)
		q.Set("sni", addr)
		q.Set("fp", "chrome")
		q.Set("alpn", "h2")
		q.Set("mode", x.Mode)
	case p.H:
		user = c.Auth
		label = "HY2"
		proto = "hysteria2"
		q.Set("sni", s.TLSSettings.ServerName)
		q.Set("alpn", "h3")
	default:
		return ""
	}
	if user == "" || port <= 0 || strings.ContainsAny(addr, "/?#@ ") {
		return ""
	}
	if proto == "vless" {
		q.Set("encryption", "none")
	}
	u := url.URL{Scheme: proto, User: url.User(user), Host: net.JoinHostPort(addr, strconv.Itoa(port)), RawQuery: q.Encode(), Fragment: p.Name + "-" + label}
	return u.String()
}
func (p Panel) credentials(c panelClient, ids []int) bool {
	return ((p.R <= 0 || !slices.Contains(ids, p.R)) && (p.X <= 0 || !slices.Contains(ids, p.X)) || c.UUID != "") &&
		(p.H <= 0 || !slices.Contains(ids, p.H) || c.Auth != "")
}

const realityFlow = "xtls-rprx-vision"

// Older panels may omit flow. Retry failed changes in either direction even
// after attach/detach has already made the inbound IDs match.
var pendingRealityFlow sync.Map

func (p Panel) flowKey(email string) [2]string { return [2]string{p.URL, email} }

func (p Panel) needsFlow(c panelClient, reality bool) bool {
	if c.flowKnown || c.Flow != "" {
		want := ""
		if reality {
			want = realityFlow
		}
		if c.Flow != want {
			pendingRealityFlow.Store(p.flowKey(c.Email), struct{}{})
			return true
		}
		pendingRealityFlow.Delete(p.flowKey(c.Email))
		return false
	}
	_, pending := pendingRealityFlow.Load(p.flowKey(c.Email))
	return pending
}

func (p Panel) aligned(c panelClient, ids []int, expiry, limit int64) bool {
	return c.Enable && c.Traffic.Enable && c.ExpiryTime == expiry && c.TotalGB == limit &&
		sameIDs(ids, c.InboundIds) && p.credentials(c, ids) &&
		!p.needsFlow(c, slices.Contains(ids, p.R))
}

func (p Panel) apply(c panelClient, exists bool, ids []int, expiry, limit int64) (changed bool, err error) {
	if !p.owns(c.Email) {
		return false, errors.New("归属校验失败")
	}
	write := func(path string, data any) error {
		changed = true
		return p.call(path, data, nil)
	}
	if len(ids) == 0 {
		if exists && !c.explicitlyDisabled() {
			err = write("clients/bulkDisable", map[string]any{"emails": []string{c.Email}})
		}
		return changed, err
	}
	reality := slices.Contains(ids, p.R)
	if !exists {
		raw := key()
		uuid := raw[:8] + "-" + raw[8:12] + "-4" + raw[13:16] + "-a" + raw[17:20] + "-" + raw[20:32]
		cl := map[string]any{"email": c.Email, "id": uuid, "auth": key()[:40], "subId": key()[:24], "enable": true, "expiryTime": expiry, "totalGB": limit, "comment": "SuperLink"}
		if reality {
			cl["flow"] = realityFlow
		}
		err = write("clients/add", map[string]any{"client": cl, "inboundIds": ids})
		if err == nil {
			pendingRealityFlow.Delete(p.flowKey(c.Email))
		} else if reality {
			pendingRealityFlow.Store(p.flowKey(c.Email), struct{}{})
		}
		return changed, err
	}
	if !p.credentials(c, ids) {
		return false, errors.New("面板已有客户端缺少协议凭据，请确认后重试")
	}
	if p.aligned(c, ids, expiry, limit) {
		return false, nil
	}
	setFlow := reality != slices.Contains(c.InboundIds, p.R) || p.needsFlow(c, reality)
	if setFlow {
		defer func() {
			if err != nil {
				pendingRealityFlow.Store(p.flowKey(c.Email), struct{}{})
			}
		}()
	}
	for _, id := range ids {
		if !slices.Contains(c.InboundIds, id) {
			if err = write("clients/"+c.Email+"/attach", map[string]any{"inboundIds": []int{id}}); err != nil {
				return changed, err
			}
		}
	}
	for _, id := range c.InboundIds {
		if !slices.Contains(ids, id) {
			if err = write("clients/"+c.Email+"/detach", map[string]any{"inboundIds": []int{id}}); err != nil {
				return changed, err
			}
		}
	}
	update := map[string]any{"enable": true, "expiryTime": expiry, "totalGB": limit}
	if setFlow {
		update["flow"] = ""
		if reality {
			update["flow"] = realityFlow
		}
	}
	err = write("clients/update/"+c.Email, update)
	if err == nil && !reality {
		pendingRealityFlow.Delete(p.flowKey(c.Email))
	}
	return changed, err
}
func (p Panel) availableIDs(plan Plan, ins map[int]inbound) []int {
	return slices.DeleteFunc(p.ids(plan), func(id int) bool {
		return !p.inboundMatches(id, ins[id])
	})
}
func sameIDs(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for _, id := range a {
		if !slices.Contains(b, id) {
			return false
		}
	}
	return true
}
func (u *User) deviceLinks(t string) []string {
	lines := slices.Clone(u.Links[t])
	for _, n := range u.Plan.routeNames() {
		lines = append(lines, u.PanelLinks[n][t]...)
	}
	return lines
}
func (u *User) ready(t string) bool {
	usable := func(lines []string) bool {
		return slices.ContainsFunc(lines, func(link string) bool {
			return link != "" && !retiredLink(link)
		})
	}
	if usable(u.Links[t]) {
		return true
	}
	names := u.Plan.routeNames()
	for _, n := range names {
		if !usable(u.PanelLinks[n][t]) {
			return false
		}
	}
	return len(names) > 0
}
func knownCDN(host string) bool {
	if host != "" && host == fallbackCDN {
		return true
	}
	lock.Lock()
	defer lock.Unlock()
	return slices.ContainsFunc(panels, func(p Panel) bool { return p.CDNHost == host })
}

var errTrafficReset = errors.New("检测到面板流量计数回落，已保留累计用量")

func panelState() (DB, error) {
	d, err := readDB()
	if err != nil {
		return d, errors.New("账号数据读取失败，已暂停清理")
	}
	if len(d.Users) == 0 || d.Users["demo"] == nil {
		return d, errors.New("账号数据不完整，已暂停清理")
	}
	for _, u := range d.Users {
		if u == nil {
			return d, errors.New("账号数据不完整，已暂停清理")
		}
	}
	return d, nil
}

// The account-wide quota is enforced by periodic synchronization.
func (u *User) clientLimit(email string) int64 {
	planBytes := int64(u.Plan.GB) * 1000000000
	if u.PanelBase == nil {
		return u.Base + planBytes
	}
	return u.PanelBase[email] + planBytes
}

func (p Panel) record(list []panelClient, ins map[int]inbound) (DB, error) {
	return p.recordSnapshot(list, ins, nil)
}

// A duplicate must be distinguishable from a missing client (eligible for add).
// Keep the key but discard the ambiguous credential, flags and counters.
func (p Panel) ownedClients(list []panelClient) map[string]panelClient {
	current := map[string]panelClient{}
	for _, c := range list {
		if !p.owns(c.Email) {
			continue
		}
		if _, duplicate := current[c.Email]; duplicate {
			current[c.Email] = panelClient{}
		} else {
			current[c.Email] = c
		}
	}
	return current
}

// A deletion preflight accounts only for verified orphans and never publishes links.
func (p Panel) recordSnapshot(list []panelClient, ins map[int]inbound, purge []string) (DB, error) {
	lock.Lock()
	defer lock.Unlock()
	d, e := panelState()
	if e != nil {
		return d, e
	}
	byID := map[string]*User{}
	dirty := false
	var warning error
	current := p.ownedClients(list)
	for name, u := range d.Users {
		if name != "demo" {
			byID[u.syncID()] = u
		}
	}
	if len(purge) > 0 {
		inUse := map[string]bool{}
		for name, u := range d.Users {
			if name == "demo" {
				continue
			}
			for t := range u.Devices {
				inUse[p.email(u.syncID(), t)] = true
			}
		}
		verified := make(map[string]panelClient, len(purge))
		for _, email := range purge {
			c := current[email]
			if inUse[email] || !c.explicitlyDisabled() {
				return d, errors.New("孤立客户端停用状态无法确认")
			}
			verified[email] = c
		}
		current = verified
	}
	for _, c := range current {
		if c.Email == "" {
			continue
		}
		parts := strings.Split(c.Email, "-")
		uid := parts[2]
		if parts[0] == "sx443" {
			uid = parts[1]
		}
		u := byID[uid]
		if u == nil {
			continue
		}
		if u.PanelBytes == nil {
			u.PanelBytes = map[string]int64{}
		}
		n := c.Traffic.Up + c.Traffic.Down
		if n < u.PanelBytes[c.Email] {
			warning = errTrafficReset
		}
		if n > u.PanelBytes[c.Email] {
			dirty = true
			u.Total += n - u.PanelBytes[c.Email]
			u.PanelBytes[c.Email] = n
			u.Used = float64(u.Total-u.Base) / 1e9
		}
	}
	if len(purge) == 0 && ins != nil && p.publishLinks(byID, current, ins) {
		dirty = true
	}
	if dirty && save(d) != nil {
		return d, errors.New("保存面板同步状态失败")
	}
	return d, warning
}

func (p Panel) publishLinks(byID map[string]*User, current map[string]panelClient, ins map[int]inbound) bool {
	dirty := false
	for id, u := range byID {
		if _, ok := u.PanelLinks[p.Name]; ok {
			dirty = true
		}
		delete(u.PanelLinks, p.Name)
		if !u.Plan.has(p.Name) {
			continue
		}
		if len(u.Links) > 0 {
			u.Links = nil
			dirty = true
		}
		if !u.active() {
			continue
		}
		dirty = true
		if u.PanelLinks == nil {
			u.PanelLinks = map[string]map[string][]string{}
		}
		u.PanelLinks[p.Name] = map[string][]string{}
		ids := p.availableIDs(u.Plan, ins)
		for t := range u.Devices {
			if u.Paused[t] {
				continue
			}
			email := p.email(id, t)
			c := current[email]
			if len(ids) == 0 || !p.aligned(c, ids, u.Until*1000, u.clientLimit(email)) {
				continue
			}
			var lines []string
			for _, i := range ids {
				if link := p.link(ins[i], c); link != "" {
					lines = append(lines, link)
				}
			}
			if len(lines) == len(ids) {
				u.PanelLinks[p.Name][t] = lines
			}
		}
	}
	return dirty
}
func (p Panel) reconcile() error {
	var list []panelClient
	if e := p.call("clients/list", nil, &list); e != nil {
		return e
	}
	var errs []error
	ins, err := p.discover()
	if err == nil {
		p.describeLinks(ins)
		lock.Lock()
		if index := panelIndex(p.Name); index >= 0 {
			current := panels[index]
			if current.LinkHashes != p.LinkHashes || current.CDNHost != p.CDNHost {
				current.LinkHashes, current.CDNHost = p.LinkHashes, p.CDNHost
				_, err = current.savePanel(true)
			}
		}
		lock.Unlock()
	}
	if err != nil {
		// A nil snapshot allows accounting and revocation only. An empty map
		// means discovery succeeded and all configured inbounds are offline.
		ins = nil
		errs = append(errs, err)
	}
	for _, r := range p.regions() {
		if err := r.syncRegion(list, ins); err != nil {
			errs = append(errs, fmt.Errorf("%s：%w", r.Name, err))
		}
	}
	return errors.Join(errs...)
}
func (p Panel) syncRegion(list []panelClient, ins map[int]inbound) error {
	var warning error
	record := func(rows []panelClient, purge []string) (DB, error) {
		d, err := p.recordSnapshot(rows, ins, purge)
		if err == errTrafficReset {
			warning = err
			return d, nil
		}
		return d, err
	}
	d, err := record(list, nil)
	if err != nil {
		return err
	}
	var errs []error
	if ins == nil {
		errs = append(errs, errors.New("入站配置未确认，已暂停开通及清理"))
	} else {
		for _, id := range []int{p.R, p.X, p.H} {
			if id > 0 && !p.inboundMatches(id, ins[id]) {
				errs = append(errs, fmt.Errorf("入站 %d 不可用", id))
			}
		}
	}
	current := p.ownedClients(list)
	changed := false
	type target struct {
		ids           []int
		expiry, limit int64
		deleted       bool
	}
	verify := map[string]target{}
	apply := func(c panelClient, exists bool, want target) bool {
		wrote, err := p.apply(c, exists, want.ids, want.expiry, want.limit)
		changed = changed || wrote
		if err != nil {
			errs = append(errs, err)
		} else if wrote {
			verify[c.Email] = want
		}
		return wrote
	}
	latest := func() (DB, error) {
		lock.Lock()
		defer lock.Unlock()
		return panelState()
	}
	enabledUser := func(name, uid, token string) (*User, error) {
		fresh, err := latest()
		if err != nil {
			return nil, err
		}
		v := fresh.Users[name]
		// A rename preserves the sync identity. A recreated account does not.
		if v == nil || v.syncID() != uid {
			v = nil
			for n, candidate := range fresh.Users {
				if n != "demo" && candidate.syncID() == uid {
					v = candidate
					break
				}
			}
		}
		if v == nil || !v.active() || !v.Plan.has(p.Name) {
			return nil, nil
		}
		if _, exists := v.Devices[token]; !exists || v.Paused[token] {
			return nil, nil
		}
		return v, nil
	}
	for name, u := range d.Users {
		if name == "demo" {
			continue
		}
		uid := u.syncID()
		for t := range u.Devices {
			email := p.email(uid, t)
			c, exists := current[email]
			delete(current, email)
			if exists && c.Email == "" {
				errs = append(errs, errors.New("面板客户端重复，状态无法确认"))
				continue
			}
			c.Email = email

			v, err := enabledUser(name, uid, t)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			var want target
			if v != nil {
				if ins == nil {
					continue
				}
				want.ids = p.availableIDs(v.Plan, ins)
				if len(want.ids) == 0 && len(p.ids(v.Plan)) > 0 {
					continue
				}
				want.expiry = v.Until * 1000
				want.limit = v.clientLimit(email)
			}
			if !exists && len(want.ids) == 0 {
				continue
			}
			if apply(c, exists, want) && len(want.ids) > 0 {
				v, err = enabledUser(name, uid, t)
				if err != nil {
					errs = append(errs, err)
				} else if v == nil {
					// Revocation may have arrived while the panel request was in flight.
					c.Enable = true
					apply(c, true, target{})
				}
			}
		}
	}
	var purge []string
	for email, c := range current {
		if c.Email == "" {
			errs = append(errs, errors.New("面板客户端重复，状态无法确认"))
		} else if c.Enable || c.Traffic.Enable {
			apply(c, true, target{})
		} else {
			purge = append(purge, email)
		}
	}
	readBack := func() {
		list = nil
		if err := p.call("clients/list", nil, &list); err != nil {
			errs = append(errs, err)
			return
		}
		if _, err := record(list, nil); err != nil {
			errs = append(errs, err)
		}
		current = p.ownedClients(list)
		for email, want := range verify {
			c, exists := current[email]
			if want.deleted && exists || len(want.ids) > 0 && !p.aligned(c, want.ids, want.expiry, want.limit) ||
				!want.deleted && len(want.ids) == 0 && !c.explicitlyDisabled() {
				errs = append(errs, errors.New("面板回读状态未对齐，请重试"))
				break
			}
		}
		clear(verify)
	}
	if changed {
		readBack()
	}
	if len(purge) > 0 && len(errs) == 0 {
		var preflight []panelClient
		if err := p.call("clients/list", nil, &preflight); err != nil {
			errs = append(errs, err)
		} else if _, err := record(preflight, purge); err != nil {
			errs = append(errs, err)
		} else {
			if err := p.call("clients/bulkDel", map[string]any{"emails": purge, "keepTraffic": false}, nil); err != nil {
				errs = append(errs, err)
			} else {
				for _, email := range purge {
					verify[email] = target{deleted: true}
				}
			}
			readBack()
			if len(errs) == 0 {
				for _, email := range purge {
					pendingRealityFlow.Delete(p.flowKey(email))
				}
			}
		}
	}
	if len(purge) > 0 && len(errs) > 0 {
		errs = append(errs, errors.New("孤立客户端清理待确认"))
	}
	if warning != nil {
		errs = append(errs, warning)
	}
	return errors.Join(errs...)
}
func reconcilePanels() {
	lock.Lock()
	names := make([]string, len(panels))
	for i, p := range panels {
		names[i] = p.Name
	}
	lock.Unlock()
	for _, name := range names {
		panelSync.Lock()
		lock.Lock()
		index := panelIndex(name)
		if index < 0 {
			lock.Unlock()
			panelSync.Unlock()
			continue
		}
		p := panels[index]
		lock.Unlock()
		err := p.reconcile()
		lock.Lock()
		if v, ok := views[name]; ok && panelIndex(name) >= 0 {
			if err == nil {
				v.Last = time.Now().Unix()
				v.Status = "已连接"
			} else {
				v.Status = err.Error()
			}
			views[name] = v
		}
		lock.Unlock()
		panelSync.Unlock()
	}
}

func panelWorker() {
	for {
		reconcilePanels()
		select {
		case <-panelWake:
		case <-time.After(12 * time.Second):
		}
	}
}
