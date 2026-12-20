package main

import (
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/wangxvwei/SuperLink/node"
	"gopkg.in/yaml.v3"
)

// Keep device names independent of untrusted request headers.
func fingerprint(r *http.Request) (string, string) {
	id, label := clientFingerprint(r.UserAgent())
	if hw := strings.TrimSpace(r.Header.Get("X-HWID")); hw != "" {
		id = identifier(hw)
	}
	return id, label
}
func clientFingerprint(agent string) (string, string) {
	ua := strings.ToLower(agent)
	app, osName := "客户端", ""
	for _, s := range []string{"v2rayNG", "v2rayN", "Clash Verge", "Mihomo", "FlClash", "Clash", "Shadowrocket", "Hiddify", "sing-box", "V2Box", "Stash", "Happ", "Surge", "Quantumult", "NekoBox", "curl"} {
		if strings.Contains(ua, strings.ToLower(s)) {
			app = s
			break
		}
	}
	for _, s := range []string{"Android", "iPhone", "iPad", "Windows", "Macintosh", "Linux"} {
		if strings.Contains(ua, strings.ToLower(s)) {
			osName = " · " + s
			break
		}
	}
	// Without HWID, identical client families on the same OS share one slot.
	family := app
	if app == "客户端" {
		family, _, _ = strings.Cut(ua, "/")
	}
	return "ua:" + identifier(family+osName), app + osName
}
func (u *User) boundSlot(id string) string {
	var slot string
	if id != "" {
		for t := range u.Devices {
			if u.Bound[t] == id && (slot == "" || t < slot) {
				slot = t
			}
		}
	}
	return slot
}
func (u *User) allocate(id, label string) (string, bool) {
	if u.Devices == nil {
		u.Devices = map[string]string{}
	}
	if u.Bound == nil {
		u.Bound = map[string]string{}
	}
	var unused string
	for t := range u.Devices {
		if u.Bound[t] == id {
			return t, false
		}
		if u.Bound[t] == "" && (unused == "" || t < unused) {
			unused = t
		}
	}
	if unused == "" {
		if len(u.Devices) >= u.Plan.Max {
			return "", false
		}
		unused = key()
		u.Devices[unused] = label + " · " + unused[:4]
		if u.Auto == nil {
			u.Auto = map[string]bool{}
		}
		u.Auto[unused] = true
	}
	u.Bound[unused] = id
	return unused, true
}

// Keep only the SuperLink policy groups and rules, never client listeners or controller settings.
//
//go:embed template/live-clash.yaml
var clashTemplate string

func clashConfig(lines []string) ([]byte, error) {
	proxies := node.ClashProxies(lines, node.SqlConfig{Udp: true})
	if len(proxies) == 0 || len(proxies) != len(lines) {
		return nil, fmt.Errorf("incomplete proxy list")
	}
	// Marshal only the device-specific section. The rule list is static.
	header, rules, ok := strings.Cut(clashTemplate, "\nrules:\n")
	if !ok {
		return nil, fmt.Errorf("missing Clash rules")
	}
	var cfg struct {
		Mode    string       `yaml:"mode"`
		Proxies []node.Proxy `yaml:"proxies"`
		Groups  []struct {
			Name     string   `yaml:"name"`
			Type     string   `yaml:"type"`
			URL      string   `yaml:"url,omitempty"`
			Interval int      `yaml:"interval,omitempty"`
			Proxies  []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(header), &cfg); err != nil {
		return nil, err
	}
	cfg.Mode = "rule"
	used := map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "GLOBAL": true, "COMPATIBLE": true}
	for _, g := range cfg.Groups {
		used[g.Name] = true
	}
	names := make([]string, len(proxies))
	for i, p := range proxies {
		if p.Reality_opts["public-key"] != nil && p.Reality_opts["support-x25519mlkem768"] == nil {
			p.Reality_opts["support-x25519mlkem768"] = true
		}
		if p.Network == "raw" {
			proxies[i].Network = "tcp"
		}
		name := p.Name
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s (%d)", p.Name, n)
		}
		used[name], names[i], proxies[i].Name = true, name, name
	}
	cfg.Proxies = proxies
	for i := range cfg.Groups {
		g := &cfg.Groups[i]
		switch g.Name {
		case "🎯 全球直连", "🛑 全球拦截", "⛔️ 广告拦截", "🚫 运营劫持":
			continue
		}
		g.Proxies = append(g.Proxies, names...)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	out = append(out, "rules:\n"...)
	return append(out, rules...), nil
}
func subscriptionName(u *User) string {
	regions := []string{}
	if u.Plan.TW {
		regions = append(regions, "台湾")
	}
	if u.Plan.US {
		regions = append(regions, "加州")
	}
	if u.Plan.Extra != "" {
		regions = append(regions, strings.Split(u.Plan.Extra, ",")...)
	}
	if len(regions) == 0 {
		return u.Name
	}
	return u.Name + "-" + strings.Join(regions, "+")
}

func subscription(w http.ResponseWriter, r *http.Request) {
	code, personal := strings.CutPrefix(r.URL.Path, "/s/")
	if !personal {
		code = strings.TrimPrefix(code, "/sub/")
	} else if strings.Contains(code, "/") {
		// Use the same binding and history keys as existing query-style links.
		parts := strings.Split(code, "/")
		query := r.URL.Query()
		if len(parts) != 3 || len(parts[1]) != 32 || parts[2] == "" || query.Has("device") || query.Has("format") {
			http.NotFound(w, r)
			return
		}
		code = parts[0]
		query.Set("device", parts[1])
		query.Set("format", parts[2])
		r = r.Clone(r.Context())
		r.URL.Path = "/s/" + code
		r.URL.RawPath = ""
		r.URL.RawQuery = query.Encode()
	}
	if len(code) != 48 || (r.Method != "GET" && r.Method != "HEAD") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Vary", "User-Agent, X-HWID")
	format := strings.ToLower(r.URL.Query().Get("format"))
	switch format {
	case "", "auto":
		ua := strings.ToLower(r.UserAgent())
		if strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo") {
			format = "clash"
		}
	case "clash", "v2rayn":
	default:
		http.Error(w, "unknown format", 400)
		return
	}
	id, label := fingerprint(r)
	weak, alias := id, ""
	hardware := !strings.HasPrefix(id, "ua:")
	if hardware {
		weak, _ = clientFingerprint(r.UserAgent())
	}
	app, _, _ := strings.Cut(label, " · ")
	if app == "Mihomo" || app == "Clash Verge" || app == "FlClash" {
		alias = "ua:" + identifier("Clash"+strings.TrimPrefix(label, app))
	}
	// A copied URL identifies one installation when the client supplies no HWID.
	// Older URLs retain the original client-family matching.
	if personal && r.URL.Query().Has("device") {
		values := r.URL.Query()["device"]
		if len(values) != 1 || len(values[0]) != 32 {
			http.Error(w, "invalid device", 400)
			return
		}
		raw, err := hex.DecodeString(values[0])
		if err != nil {
			http.Error(w, "invalid device", 400)
			return
		}
		linkID := "ua:link:" + hex.EncodeToString(raw)
		alias = ""
		if hardware {
			weak = linkID
		} else {
			id = linkID
		}
	}
	var token string
	lookup := func() (*User, []string) {
		lock.Lock()
		defer lock.Unlock()
		d, err := readDB()
		if err != nil {
			http.Error(w, "storage", 503)
			return nil, nil
		}
		var user *User
		for _, u := range d.Users {
			if u == nil || u.Name == "demo" || !u.active() {
				continue
			}
			if (personal && u.Sub == code) || (!personal && u.Devices[code] != "" && !u.Auto[code]) {
				user = u
				break
			}
		}
		if user == nil {
			http.NotFound(w, r)
			return nil, nil
		}
		if !personal && user.Paused[code] {
			http.Error(w, "device disabled", 403)
			return nil, nil
		}
		if r.Method == "HEAD" || personal && r.Header.Get("Sec-Fetch-Dest") == "document" {
			if r.Method != "HEAD" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				fmt.Fprint(w, "请复制此地址到客户端的订阅管理中，添加后更新订阅。")
			}
			return nil, nil
		}
		changed := false
		exact := user.boundSlot(id)
		if !personal {
			token = code
			if bound := user.Bound[token]; bound != "" && !strings.HasPrefix(bound, "ua:") && id != bound {
				http.Error(w, "device mismatch", 403)
				return nil, nil
			}
		} else {
			slot := exact
			if slot == "" && hardware {
				slot = user.boundSlot(weak)
			}
			if slot == "" {
				slot = user.boundSlot(alias)
			}
			if token != "" && token != slot {
				http.NotFound(w, r)
				return nil, nil
			}
			token = slot
			if slot == "" {
				token, changed = user.allocate(id, label)
				if token == "" {
					http.Error(w, "device limit reached", 403)
					return nil, nil
				}
			}
		}
		if user.Paused[token] {
			http.Error(w, "device disabled", 403)
			return nil, nil
		}
		// Reserve a legacy slot on first use. Upgrade a matching client only
		// when its HWID is not already assigned to another device.
		bound := user.Bound[token]
		if exact == "" && (bound == "" || hardware && (bound == weak || bound == alias)) {
			if user.Bound == nil {
				user.Bound = map[string]string{}
			}
			user.Bound[token] = id
			changed = true
		}
		if changed {
			if save(d) != nil {
				http.Error(w, "storage", 503)
				return nil, nil
			}
			notify()
		}
		return user, pools.ips()
	}
	start := time.Now()
	end := start.Add(20 * time.Second)
	for {
		user, ips := lookup()
		if user == nil {
			return
		}
		// Do not let one slow panel exhaust the client timeout when another is ready.
		ready := user.ready(token)
		var lines []string
		if ready || time.Since(start) >= 4*time.Second {
			lines = links(*user, token, ips)
		}
		if len(lines) > 0 {
			if !ready {
				w.Header().Set("X-SuperLink-Partial", "1")
			}
			var body []byte
			if format == "clash" {
				var err error
				body, err = clashConfig(lines)
				if err != nil {
					http.Error(w, "Clash configuration unavailable", 503)
					return
				}
				w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			} else {
				w.Header().Set("Content-Type", "text/plain")
				body = []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n"))))
			}
			w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", max(int64(0), user.Total-user.Base), int64(user.Plan.GB)*1000000000, user.Until))
			w.Header().Set("Profile-Update-Interval", "1")
			name := subscriptionName(user)
			w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(name)))
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
			if _, err := w.Write(body); err == nil {
				recordFetch(r, user, token)
			}
			return
		}
		if time.Now().After(end) {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "正在分配节点，请稍后更新订阅", 503)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}
