package main

import (
	"log"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

type FetchInfo struct {
	At     int64
	Client string
	IP     string `json:",omitempty"`
}
type Presence struct {
	ActiveRoutes int
	Status       string
	IPs          []string `json:",omitempty"`
	Partial      bool     `json:",omitempty"`

	Sample int64 `json:",omitempty"`
}

var trustedProxy netip.Addr

func loadProxy() {
	b, err := os.ReadFile("trusted-proxy.txt")
	if os.IsNotExist(err) {
		return
	}
	addr, e := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || e != nil {
		log.Print("无效的反代配置，忽略转发头")
		return
	}
	trustedProxy = addr.Unmap()
}

func fetchIP(r *http.Request) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	ip := peer.Addr().Unmap()
	if ip == trustedProxy {
		// Only the address appended by the configured last hop is trusted.
		chain := r.Header.Values("X-Forwarded-For")
		if len(chain) == 0 {
			return ""
		}
		last := chain[len(chain)-1]
		ip, err = netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:]))
		if err != nil {
			return ""
		}
		ip = ip.Unmap()
	}
	return ip.String()
}

// Re-read after rendering so a concurrent removal or rename is never overwritten.
func recordFetch(r *http.Request, u *User, token string) {
	lock.Lock()
	defer lock.Unlock()
	d, err := readDB()
	if err != nil {
		return
	}
	v := d.Users[u.Name]
	if v == nil || v.syncID() != u.syncID() || v.Sub != u.Sub || v.Devices[token] == "" || v.Paused[token] {
		return
	}
	if v.Fetch == nil {
		v.Fetch = map[string]FetchInfo{}
	}
	_, label := clientFingerprint(r.UserAgent())
	f := FetchInfo{time.Now().Unix(), label, fetchIP(r)}
	visit := visitFor(r, v, f.At)
	span := multiSource[token]
	multi := span.start > v.Protection.Since && span.last-span.start >= 600 && f.At >= span.last && f.At-span.last <= 90 && span.policy == d.Policy.ID
	reset := v.assess(d.Policy.effective(), visit, multi)
	v.addVisit(visit)
	if !reset {
		v.Fetch[token] = f
	}
	if save(d) != nil {
		log.Print("订阅更新时间保存失败")
	} else if reset {
		notify()
	}
}

type ipSample struct {
	IP        string
	Timestamp int64
}
type clientSources struct {
	ClientEmail string
	IPs         []ipSample
}
type panelActivity struct {
	at     int64
	online map[string]bool
	ips    map[string][]ipSample
}

var relayRanges = append(slices.Clone(cfRanges),
	netip.MustParsePrefix("2400:cb00::/32"), netip.MustParsePrefix("2606:4700::/32"),
	netip.MustParsePrefix("2803:f800::/32"), netip.MustParsePrefix("2405:b500::/32"),
	netip.MustParsePrefix("2405:8100::/32"), netip.MustParsePrefix("2a06:98c0::/29"),
	netip.MustParsePrefix("2c0f:f248::/32"), netip.MustParsePrefix("100.64.0.0/10"))
var activity = map[string]panelActivity{}

const sourceWindow = 180

func (p Panel) pollActivity() panelActivity {
	var online []string
	if p.call("clients/onlines", struct{}{}, &online) != nil {
		return panelActivity{}
	}
	a := panelActivity{at: time.Now().Unix(), online: map[string]bool{}}
	regions := p.regions()
	for _, email := range online {
		for _, r := range regions {
			if r.owns(email) {
				a.online[email] = true
				break
			}
		}
	}
	if len(a.online) == 0 {
		return a
	}
	var rows []clientSources
	if p.call("server/clientIps", nil, &rows) != nil {
		return a
	}
	a.ips = map[string][]ipSample{}
	for _, row := range rows {
		if !a.online[row.ClientEmail] {
			continue
		}
		for _, s := range row.IPs {
			if s.Timestamp > 1e12 {
				s.Timestamp /= 1000
			}
			if s.Timestamp < a.at-sourceWindow || s.Timestamp > a.at+15 {
				continue
			}
			ip, err := netip.ParseAddr(s.IP)
			if err != nil {
				continue
			}
			ip = ip.Unmap()
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || inCDNRanges(ip, relayRanges) {
				continue
			}
			s.IP = ip.String()
			a.ips[row.ClientEmail] = append(a.ips[row.ClientEmail], s)
		}
	}
	return a
}

type sourceSpan struct {
	start, last int64
	policy      string
	reported    bool
}

var multiSource = map[string]sourceSpan{}

// Keep only continuous samples. Missing panel data breaks the streak.
func sampleSources(d DB, now int64) bool {
	dirty := false
	p := d.Policy.effective()
	next := map[string]sourceSpan{}
	if p.Mode != "off" {
		for _, u := range d.Users {
			if u.Protection.Exempt || u.Name == "demo" || !u.active() {
				continue
			}
			for t := range u.Devices {
				if u.Paused[t] {
					continue
				}
				a := u.presence(t, now)
				if a.Partial || len(a.IPs) < p.MinIPs {
					continue
				}
				span := multiSource[t]
				if span.policy != p.ID || span.start <= u.Protection.Since || now < span.last || now-span.last > 90 {
					span = sourceSpan{start: now, policy: p.ID}
				}
				if !span.reported && now-span.start >= 600 {
					u.Protection.log(now, "多来源提醒", "同一凭据近期公网 IP 数持续 10 分钟达到阈值，仅供核对，不计异常次数")
					span.reported = true
					dirty = true
				}
				span.last = now
				next[t] = span
			}
		}
	}
	multiSource = next
	return dirty
}

func activityWorker() {
	var cleanup time.Time
	for {
		lock.Lock()
		if time.Now().After(cleanup) {
			if d, err := readDB(); err == nil && d.pruneVisits(time.Now().Unix()) {
				if save(d) != nil {
					log.Print("无法清理订阅历史")
				}
			}
			cleanup = time.Now().Add(time.Hour)
		}
		snapshot := slices.Clone(panels)
		lock.Unlock()
		for _, p := range snapshot {
			a := p.pollActivity()
			lock.Lock()
			if i := panelIndex(p.Name); i >= 0 && panels[i].URL == p.URL && panels[i].Token == p.Token {
				activity[p.Name] = a
			}
			lock.Unlock()
		}
		lock.Lock()
		if d, err := readDB(); err == nil {
			if sampleSources(d, time.Now().Unix()) && save(d) != nil {
				multiSource = nil
				log.Print("多来源提醒保存失败")
			}
		} else {
			multiSource = nil
		}
		lock.Unlock()
		time.Sleep(30 * time.Second)
	}
}

// Caller holds lock. Missing or old samples are not evidence of an offline device.
func (u *User) presence(t string, now int64) Presence {
	v := Presence{Status: "未知"}
	seen := map[string]bool{}
	covered := 0
	online := false
	for _, p := range panels {
		a := activity[p.Name]
		for _, r := range p.regions() {
			if !u.Plan.has(r.Name) || a.at == 0 || now-a.at > 90 {
				continue
			}
			covered++
			if v.Sample == 0 || a.at < v.Sample {
				v.Sample = a.at
			}
			email := r.email(u.syncID(), t)
			if !a.online[email] {
				continue
			}
			online = true
			v.ActiveRoutes++
			hasSource := false
			for _, s := range a.ips[email] {
				if s.Timestamp >= now-sourceWindow {
					seen[s.IP] = true
					hasSource = true
				}
			}
			if !hasSource {
				v.Partial = true
			}
		}
	}
	complete := covered > 0 && covered == len(u.Plan.routeNames())
	if online {
		v.Status = "在线"
	} else if complete {
		v.Status = "离线"
	}
	v.Partial = v.Partial || !complete || online && len(seen) == 0
	for ip := range seen {
		v.IPs = append(v.IPs, ip)
	}
	slices.Sort(v.IPs)
	return v
}
