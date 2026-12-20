package main

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

const historyAge = 7 * 24 * 60 * 60
const historyLimit = 512

type Visit struct {
	At                      int64
	Client, Version, OS, IP string
	Link                    string
	Hardware                string `json:",omitempty"`
	Count                   int
}

var clientVersion = regexp.MustCompile(`^[ /_-]*[vV]?([0-9]+(?:\.[0-9]+){0,4})`)

func clientDetails(agent string) (app, version, system string) {
	_, label := clientFingerprint(agent)
	app, system, _ = strings.Cut(label, " · ")
	if system == "" {
		ua := strings.ToLower(agent)
		switch {
		case strings.Contains(ua, "ios"):
			system = "iOS"
		case strings.Contains(ua, "mac os") || strings.Contains(ua, "macos") || strings.Contains(ua, "darwin"):
			system = "macOS"
		}
	}
	if system == "Macintosh" {
		system = "macOS"
	}
	if i := strings.Index(strings.ToLower(agent), strings.ToLower(app)); i >= 0 && i+len(app) <= len(agent) {
		if m := clientVersion.FindStringSubmatch(agent[i+len(app):]); m != nil {
			version = m[1]
		}
	}
	return app, version, system
}

func visitFor(r *http.Request, u *User, at int64) Visit {
	app, version, system := clientDetails(r.UserAgent())
	v := Visit{At: at, Client: app, Version: version, OS: system, IP: fetchIP(r), Count: 1}
	// Group formats of one link together. Never persist raw URLs or hardware IDs.
	v.Link = identifier(r.URL.Path + "#" + strings.ToLower(r.URL.Query().Get("device")))
	if h := strings.TrimSpace(r.Header.Get("X-HWID")); h != "" {
		v.Hardware = identifier(u.syncID() + ":" + h)
	}
	return v
}

func (u *User) addVisit(v Visit) {
	if n := len(u.History); n > 0 {
		last := &u.History[n-1]
		if v.At >= last.At && v.At-last.At < 300 && v.Link == last.Link && v.Hardware == last.Hardware && v.Client == last.Client && v.OS == last.OS && v.Version == last.Version && v.IP == last.IP {
			last.At = v.At
			last.Count++
			return
		}
	}
	u.History = append(u.History, v)
	if len(u.History) > historyLimit {
		u.History = u.History[len(u.History)-historyLimit:]
	}
}

func (d DB) pruneVisits(now int64) bool {
	changed := false
	for _, u := range d.Users {
		if u == nil {
			continue
		}
		n := len(u.History)
		u.History = slices.DeleteFunc(u.History, func(v Visit) bool { return v.At <= now-historyAge })
		if n != len(u.History) {
			changed = true
		}
		for t, f := range u.Fetch {
			if f.At <= now-historyAge && f.IP != "" {
				f.IP = ""
				u.Fetch[t] = f
				changed = true
			}
		}
	}
	return changed
}

// Only changes on the same subscription count. Version upgrades and IP changes
// alone never trigger an alert. Ignore unknown platform names.
func (u *User) sharing(now int64) string {
	type observations struct {
		hw, app, os   string
		apps, systems int
	}
	groups := map[string]*observations{}
	frequent := false
	for _, v := range u.History {
		if v.At <= now-historyAge {
			continue
		}
		a := groups[v.Link]
		if a == nil {
			a = &observations{}
			groups[v.Link] = a
		}
		if v.Hardware != "" {
			if a.hw != "" && a.hw != v.Hardware {
				return "同一链接出现不同 HWID"
			}
			a.hw = v.Hardware
		}
		if v.At < now-86400 {
			continue
		}
		app := v.family()
		if app != "" && app != "客户端" {
			if a.app != "" && a.app != app {
				a.apps++
			}
			a.app = app
		}
		if v.OS != "" {
			if a.os != "" && a.os != v.OS {
				a.systems++
			}
			a.os = v.OS
		}
		if a.apps >= 3 || a.systems >= 3 {
			frequent = true
		}
	}
	if frequent {
		return "同一链接在 24 小时内多次切换客户端或系统"
	}
	return ""
}

func (u *User) deviceRevision() string {
	paused := u.Paused
	if len(paused) == 0 {
		paused = nil // Match omitempty after a reload.
	}
	b, _ := json.Marshal([]any{u.Devices, paused, u.Sub, u.Protection, u.AwaitingApproval, u.Plan, u.Email})
	return identifier(u.syncID() + ":" + string(b))
}
