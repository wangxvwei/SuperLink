package main

import (
	"context"
	"encoding/base64"
	"gopkg.in/yaml.v3"
	"mime"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDomainAndCDN(t *testing.T) {
	direct := map[string]string{"twx": "vless://t@192.0.2.10:8443?type=xhttp#tw", "usx": "vless://u@192.0.2.10:2053?type=xhttp#us"}
	raw := "vless://id@cdn.example.org:443?type=xhttp&security=tls&host=cdn.example.org&sni=cdn.example.org&path=%2Ftest#"
	for _, cdn := range []bool{true, false} {
		p := Plan{TW: true, US: true, X: true, CDN: cdn}
		in := []string{direct["twx"], raw + "tw", direct["usx"], raw + "us"}
		u := User{Plan: p, Links: map[string][]string{"a": in}}
		for edge, ip := range []string{"172.64.79.60", "104.17.155.100"} {
			got := links(u, "a", defaults(edge+1).ips())
			if !cdn {
				if len(got) != 2 || got[0] != raw+"tw" || got[1] != raw+"us" {
					t.Fatal("domain only")
				}
				continue
			}
			if len(got) != 12 {
				t.Fatal("wrong count", len(got))
			}
			for i, k := range []string{"twx", "usx"} {
				if got[i*6] != raw+k[:2] || !strings.Contains(got[i*6+1], "@162.159.160.43:443") || !strings.Contains(got[i*6+2], "@"+ip+":443") {
					t.Fatal("incorrect endpoint")
				}
			}
		}
	}
}

func TestFormats(t *testing.T) {
	testDir(t)
	code, slot := key(), key()
	u := &User{Name: "test", Sub: code, Plan: Plan{GB: 10, Max: 1, H: true, US: true}, Until: time.Now().Unix() + 3600,
		Devices: map[string]string{slot: "Clash"}, Bound: map[string]string{slot: "ua:" + identifier("Clash")},
		Links: map[string][]string{slot: {"hysteria2://abc@example.org:443?sni=example.org#HY2"}}}
	if err := save(DB{Users: map[string]*User{"test": u}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ua, suffix string
		status     int
		yaml       bool
	}{
		{"Clash", "", 200, true}, {"Mihomo/1", "", 200, true}, {"Clash", "?format=v2rayn", 200, false}, {"Clash", "?format=clash", 200, true}, {"v2rayN", "?format=clash", 403, false}, {"Clash", "?format=unknown", 400, false},
	} {
		r := httptest.NewRequest("GET", "/s/"+code+c.suffix, nil)
		r.Header.Set("User-Agent", c.ua)
		w := httptest.NewRecorder()
		serve(w, r)
		if c.yaml {
			var cfg struct {
				Groups []struct {
					Name, Type string
					Proxies    []string
				} `yaml:"proxy-groups"`
				Rules []string
			}
			if err := yaml.Unmarshal(w.Body.Bytes(), &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Groups) != 13 || len(cfg.Rules) < 9800 || cfg.Rules[len(cfg.Rules)-1] != "MATCH,🐟 漏网之鱼" {
				t.Fatal("incomplete SuperLink rules")
			}
			fixed := map[string][]string{
				"🎯 全球直连":  {"DIRECT"},
				"🛑 全球拦截":  {"REJECT", "DIRECT"},
				"⛔️ 广告拦截": {"🛑 全球拦截", "🎯 全球直连", "🔰 节点选择"},
				"🚫 运营劫持":  {"🛑 全球拦截", "🎯 全球直连", "🔰 节点选择"},
			}
			for i, name := range []string{"🔰 节点选择", "♻️ 自动选择", "🎥 NETFLIX", "⛔️ 广告拦截", "🚫 运营劫持", "🌍 国外媒体", "🌏 国内媒体", "Ⓜ️ 微软服务", "📲 电报信息", "🍎 苹果服务", "🎯 全球直连", "🛑 全球拦截", "🐟 漏网之鱼"} {
				g := cfg.Groups[i]
				if g.Name != name {
					t.Fatalf("got group %q, want %q", g.Name, name)
				}
				if want, ok := fixed[name]; ok {
					if !slices.Equal(g.Proxies, want) {
						t.Fatalf("%s: got %v, want %v", name, g.Proxies, want)
					}
				} else if !slices.Contains(g.Proxies, "HY2") {
					t.Fatal("missing HY2 in group", name)
				}
				if i == 1 && (g.Type != "url-test" || !slices.Equal(g.Proxies, []string{"HY2"})) {
					t.Fatal("unsafe automatic choice")
				}
			}
			last := -1
			for _, rule := range []string{"DOMAIN,super.wangxvwei.cn,DIRECT", "IP-CIDR,192.168.0.0/16,🎯 全球直连,no-resolve", "IP-CIDR6,fc00::/7,🎯 全球直连,no-resolve", "GEOSITE,cn,🎯 全球直连", "GEOIP,CN,🎯 全球直连", "MATCH,🐟 漏网之鱼"} {
				i := slices.Index(cfg.Rules, rule)
				if i <= last {
					t.Fatalf("missing or misplaced rule %s", rule)
				}
				last = i
			}
		}
		if c.status == 200 {
			_, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
			if err != nil || params["filename"] != "test-加州" {
				t.Fatal("wrong subscription name")
			}
		}
		if w.Code != c.status || strings.Contains(w.Body.String(), "proxy-groups:") != c.yaml {
			t.Errorf("%+v: status %d", c, w.Code)
		}
	}
}

func TestSubscriptionLinkDetails(t *testing.T) {
	encoded := func(s string) string { return "vless://" + base64.StdEncoding.EncodeToString([]byte(s)) }
	template := encoded("id@cdn.example.org:443?type=xhttp&security=tls&path=%2Fhttp#node")
	u := User{Plan: Plan{X: true, CDN: true}, Links: map[string][]string{"slot": {
		encoded("id@192.0.2.10:2053?type=xhttp"),
		"vless://id@192.0.2.10:8443?type=tcp#type=xhttp",
		"vless://id@cdn.example.org:443?type=ws&security=tls#type=xhttp",
		template,
	}}}
	got := links(u, "slot", []string{"104.16.0.1"})
	if len(got) != 4 || got[2] != template || !strings.Contains(got[3], "@104.16.0.1:443") {
		t.Fatal("subscription transport was inferred from the fragment or ignored encoded VLESS")
	}
	data, err := clashConfig([]string{
		"vless://id@a.example:443?type=tcp#same name",
		"vless://id@b.example:443?type=tcp#same name",
		"hy2://user:auth@c.example:443#DIRECT",
	})
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Proxies []struct{ Name, Password string }
		Groups  []struct{ Proxies []string } `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	want := []string{"same name", "same name (2)", "DIRECT (2)"}
	if !slices.Equal(config.Groups[1].Proxies, want) || config.Proxies[2].Password != "user:auth" {
		t.Fatal("Clash group names or HY2 password changed")
	}
	for i, p := range config.Proxies {
		if p.Name != want[i] {
			t.Fatal("Clash group refers to a different proxy")
		}
	}
}

func TestRegionName(t *testing.T) {
	u := &User{Name: "小王", Plan: Plan{TW: true}}
	if subscriptionName(u) != "小王-台湾" {
		t.Fatal("TW")
	}
	u.Plan.US = true
	if subscriptionName(u) != "小王-台湾+加州" {
		t.Fatal("multi")
	}
}

func TestCopiedLinksAcrossClients(t *testing.T) {
	for _, tc := range []struct {
		first, next, format string
		yaml                bool
	}{
		{"v2rayN/6.60 Windows", "v2rayN/7.25.6", "", false},
		{"v2rayNG/1.8 Android", "v2rayNG/1.10", "", false},
		{"Clash/1.0", "Mihomo/1.19", "", true},
		{"Clash Verge/1.7", "clash-verge/v2.4", "", true},
		{"FlClash/0.8 Android", "Mihomo/1.18 Linux", "", true},
		{"Shadowrocket/2.2 iPhone", "Shadowrocket/2.3", "", false},
		{"Hiddify/2", "Hiddify/3", "", false},
		{"", "UnknownClient/1", "&format=clash", true},
		{"Mihomo/1", "Clash/2", "&format=v2rayn", false},
	} {
		t.Run(tc.first+tc.format, func(t *testing.T) {
			testDir(t)
			u := &User{Name: "alice", Sub: key(), Plan: Plan{GB: 10, Max: 2, H: true, US: true}, Until: time.Now().Unix() + 600}
			d := DB{Users: map[string]*User{u.Name: u}}
			batchSave(t, d)
			get := func(device, ua, hw string, want int) *httptest.ResponseRecorder {
				t.Helper()
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				r := httptest.NewRequest("GET", "/s/"+u.Sub+"?device="+device+tc.format, nil).WithContext(ctx)
				r.Header.Set("User-Agent", ua)
				r.Header.Set("X-HWID", hw)
				w := httptest.NewRecorder()
				serve(w, r)
				if w.Code != want {
					t.Fatalf("%s status %d, want %d", ua, w.Code, want)
				}
				return w
			}
			a, b := key()[:32], key()[:32]
			get(a, tc.first, "", 200)
			get(b, tc.first, "", 200)
			d, err := readDB()
			if err != nil {
				t.Fatal(err)
			}
			u = d.Users["alice"]
			if len(u.Devices) != 2 {
				t.Fatal("same client on separate links merged")
			}
			u.Links = map[string][]string{}
			for slot := range u.Devices {
				u.Links[slot] = []string{"hysteria2://" + slot + "@example.org:443?sni=example.org#HY2"}
			}
			batchSave(t, d)
			original := get(a, tc.first, "", 200)
			updated := get(a, tc.next, "", 200)
			if original.Body.String() != updated.Body.String() || updated.Body.String() == get(b, tc.next, "", 200).Body.String() {
				t.Fatal("wrong device returned after version change")
			}
			if tc.yaml {
				if !strings.Contains(updated.Body.String(), "proxy-groups:") {
					t.Fatal("missing Clash configuration")
				}
			} else if raw, err := base64.StdEncoding.DecodeString(updated.Body.String()); err != nil || !strings.HasPrefix(string(raw), "hysteria2://") {
				t.Fatal("missing Base64 nodes")
			}
			get(key()[:32], tc.next, "", 403)
			if upgraded := get(a, tc.next, "stable-id", 200); upgraded.Body.String() != original.Body.String() {
				t.Fatal("HWID upgrade lost slot")
			}
			if get(key()[:32], tc.next, "stable-id", 200).Body.String() != original.Body.String() {
				t.Fatal("stable HWID lost slot")
			}
		})
	}
}
