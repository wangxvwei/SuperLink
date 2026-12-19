package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wangxvwei/SuperLink/node"
)

func batchSave(t *testing.T, d DB) {
	t.Helper()
	if err := save(d); err != nil {
		t.Fatal(err)
	}
}

func batchRequest(t *testing.T, q Request, session string, status int) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "superlink", Value: session})
	}
	w := httptest.NewRecorder()
	serve(w, req)
	if w.Code != status {
		t.Fatalf("%s: got %d, want %d", q.Action, w.Code, status)
	}
	return w
}

func TestBatch1Subscription(t *testing.T) {
	testDir(t)
	u := &User{Name: "alice", Plan: Plan{GB: 1, Max: 1}, Sub: key(), Until: time.Now().Unix() + 600}
	slot, changed := u.allocate("ua:"+identifier("Clash · Windows"), "Clash · Windows")
	if !changed || slot == "" || len(u.Devices) != 1 {
		t.Fatal("allocation with nil Devices failed")
	}
	u.Links = map[string][]string{slot: {"vless://test"}}
	d := DB{Users: map[string]*User{"alice": u}}
	batchSave(t, d)
	r := httptest.NewRequest("GET", "/s/"+u.Sub+"?format=v2rayn", nil)
	r.Header.Set("User-Agent", "FlClash/1.0 Windows")
	if id, label := fingerprint(r); label != "FlClash · Windows" || id != "ua:"+identifier(label) {
		t.Fatal("wrong FlClash fingerprint")
	}
	for _, tc := range []struct {
		path, method string
		status       int
	}{
		{r.URL.Path, "HEAD", 200}, {"/s/" + key(), "GET", 404}, {r.URL.Path, "GET", 200},
	} {
		w := httptest.NewRecorder()
		probe := r.Clone(r.Context())
		probe.URL.Path, probe.Method = tc.path, tc.method
		subscription(w, probe)
		if w.Code != tc.status {
			t.Fatalf("subscription %s returned %d, want %d", tc.method, w.Code, tc.status)
		}
		if !lock.TryLock() {
			t.Fatal("subscription left lock held")
		}
		lock.Unlock()
	}
	after, err := readDB()
	if err != nil || len(after.Users["alice"].Devices) != 1 || after.Users["alice"].Bound[slot] != u.Bound[slot] {
		t.Fatal("the original Clash slot was not reused")
	}

	u.Links[slot] = []string{"vless://test@192.0.2.10:2053?type=xhttp", "vless://test@192.0.2.10:8443?type=xhttp"}
	if u.ready(slot) || len(links(*u, slot, nil)) != 0 {
		t.Fatal("retired-only subscription was ready")
	}
	u.Links[slot] = append(u.Links[slot], "vless://test")
	if !u.ready(slot) || len(links(*u, slot, nil)) != 1 {
		t.Fatal("mixed legacy subscription lost its usable entry")
	}
}

func TestBatch1Mail(t *testing.T) {
	testDir(t)
	t.Setenv("PUBLIC", "1")
	t.Cleanup(func() {
		clear(sessions)
		clear(pending)
		clear(cooldown)
		sentReg, sentReset = nil, nil
	})
	now := time.Now()
	u := &User{Name: "alice", Email: "alice@example.org"}
	d := DB{Users: map[string]*User{"alice": u}, NoInvite: true, VerifyEmail: true}
	batchSave(t, d)
	sessions["batch-session"] = "alice"
	w := batchRequest(t, Request{Action: "logout"}, "batch-session", 200)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "superlink" || cookies[0].MaxAge != -1 || cookies[0].Path != "/" ||
		!cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode || sessions["batch-session"] != "" {
		t.Fatal("logout did not expire the authenticated cookie")
	}

	for _, tc := range []struct {
		q   Request
		key string
		ok  int
	}{
		{Request{Action: "register", Name: "sample", Email: "sample@example.org", Code: "125647", Password: "fixture password"}, "sample@example.org", 200},
		{Request{Action: "resetPassword", Email: u.Email, Code: "125647", NewPassword: "next fixture password"}, u.resetKey(), 204},
	} {
		pending[tc.key] = &challenge{"125647", now.Add(5 * time.Minute), 5}
		if err := os.Mkdir("state.tmp", 0700); err != nil {
			t.Fatal(err)
		}
		batchRequest(t, tc.q, "", 400)
		if c := pending[tc.key]; c == nil || c.attempts != 4 {
			t.Fatal("storage failure discarded verification or bypassed its attempt budget")
		}
		if err := os.Remove("state.tmp"); err != nil {
			t.Fatal(err)
		}
		batchRequest(t, tc.q, "", tc.ok)
		if pending[tc.key] != nil {
			t.Fatal("saved verification could be replayed")
		}
		if tc.q.Action == "register" {
			tc.q.Name = "second"
		}
		batchRequest(t, tc.q, "", 400)
	}

	known := batchRequest(t, Request{Action: "sendResetCode", Email: u.Email}, "", 400)
	unknown := batchRequest(t, Request{Action: "sendResetCode", Email: "unknown@example.org"}, "", 400)
	if known.Body.String() != unknown.Body.String() || strings.TrimSpace(known.Body.String()) != "管理员尚未配置发件邮箱" ||
		len(sentReg)+len(sentReset) != 0 {
		t.Fatal("missing SMTP exposed account existence or consumed quota")
	}

	if err := writeCDNFile(mailFile, mailbox{Sender: "fixture@qq.com", Auth: "abcdefghijklmnop"}); err != nil {
		t.Fatal(err)
	}
	messages := make(chan struct{}, 3)
	original := deliver
	deliver = func(_ mailbox, to, _ string) error {
		messages <- struct{}{}
		if to != u.Email {
			return errors.New("mock delivery failure")
		}
		return nil
	}
	t.Cleanup(func() { deliver = original })
	batchRequest(t, Request{Action: "sendResetCode", Email: "unknown@example.org"}, "", 204)
	if len(sentReg)+len(sentReset) != 0 {
		t.Fatal("unknown mailbox consumed a global slot")
	}
	sentReset = append(sentReset, now, now, now, now, now)
	batchRequest(t, Request{Action: "sendResetCode", Email: u.Email}, "", 204)
	select {
	case <-messages:
	case <-time.After(time.Second):
		t.Fatal("known mailbox did not send")
	}
	batchRequest(t, Request{Action: "sendResetCode", Email: u.Email}, "", 204)
	if len(sentReg) != 0 || len(sentReset) != 6 {
		t.Fatal("reset delivery affected registration quota or bypassed cooldown")
	}
	reg := Request{Action: "sendCode", Email: "new@example.org"}
	batchRequest(t, reg, "", 400)
	batchRequest(t, reg, "", 429)
	if len(sentReg) != 1 || len(sentReset) != 6 {
		t.Fatal("failed delivery bypassed throttling")
	}
}

type batchTransport func(*http.Request) (*http.Response, error)

func (f batchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func batchPanelHTTP(t *testing.T, handle func(string, *http.Request) any) {
	t.Helper()
	old := panelHTTP
	t.Cleanup(func() { panelHTTP = old })
	panelHTTP = &http.Client{Transport: batchTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "panel.example.org" {
			t.Fatal("unexpected fake panel host")
		}
		obj := handle(strings.TrimPrefix(r.URL.Path, "/panel/api/"), r)
		if response, ok := obj.(batchReply); ok {
			body, err := json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
		}
		body, err := json.Marshal(batchReply{Success: true, Obj: obj})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
}

type batchReply struct {
	Success bool
	Msg     string
	Obj     any
}

func batchBody(t *testing.T, req *http.Request, dst any) {
	t.Helper()
	if err := json.NewDecoder(req.Body).Decode(dst); err != nil {
		t.Fatal(err)
	}
}

func batchPanel() Panel {
	return Panel{Name: "fixture", URL: "https://panel.example.org", Token: "fixture-token", Host: "8.8.8.8",
		Owner: key(), R: 1, Codes: []string{"tw", "us"}, Migrated: []string{}}
}

func batchReality() inbound {
	i := inbound{ID: 1, Enable: true, Port: 443, Protocol: "vless"}
	i.StreamSettings.Network = "tcp"
	i.StreamSettings.Security = "reality"
	i.StreamSettings.RealitySettings.Settings.PublicKey = "public-key"
	i.StreamSettings.RealitySettings.ServerNames = []string{"example.org"}
	i.StreamSettings.RealitySettings.ShortIds = []string{"12"}
	return i
}

func batchPanelUser(p Panel) *User {
	return &User{Name: "alice", Devices: map[string]string{"device": "phone"},
		Plan: Plan{Extra: p.Name, R: true, GB: 1, Max: 1}, Until: time.Now().Unix() + 600}
}

func batchClient(p Panel, u *User, token string) panelClient {
	c := panelClient{Email: p.email(u.syncID(), token), UUID: "fixture-id", Enable: true,
		ExpiryTime: u.Until * 1000, TotalGB: u.Base + int64(u.Plan.GB)*1000000000, InboundIds: []int{p.R}}
	c.Traffic.Enable = true
	return c
}

func TestBatch1PanelRegions(t *testing.T) {
	testDir(t)
	p := batchPanel()
	tw, us := p.regions()[0], p.regions()[1]
	u := batchPanelUser(tw)
	c1, c2 := batchClient(tw, u, "device"), batchClient(us, u, "device")
	c1.TotalGB--
	c2.Traffic.Up = 123
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	disables, reads := 0, 0
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		switch path {
		case "inbounds/list":
			return []inbound{batchReality()}
		case "clients/list":
			reads++
			return []panelClient{c1, c2}
		case "clients/update/" + c1.Email:
			var data map[string]any
			batchBody(t, req, &data)
			if _, exists := data["flow"]; exists {
				t.Fatal("quota-only update changed Reality flow")
			}
			return batchReply{Msg: "sensitive REMOTE_MSG"}
		case "clients/bulkDisable":
			var data struct{ Emails []string }
			batchBody(t, req, &data)
			if !slices.Equal(data.Emails, []string{c2.Email}) {
				t.Fatal("unexpected disable target")
			}
			disables++
			c2.Enable, c2.Traffic.Enable = false, false
		default:
			t.Fatalf("unexpected fake panel path %s", path)
		}
		return nil
	})
	err := p.reconcile()
	after, readErr := readDB()
	if err == nil || strings.Contains(err.Error(), "REMOTE_MSG") || disables != 1 || reads != 3 || readErr != nil || after.Users["alice"].Total != 123 {
		t.Fatal("first-region error was leaked or blocked second-region accounting/revocation/readback")
	}
}

func TestBatch1PartialInbound(t *testing.T) {
	testDir(t)
	p := batchPanel().regions()[0]
	p.X = 2
	u := batchPanelUser(p)
	u.Plan.X = true
	c := batchClient(p, u, "device")
	c.InboundIds = []int{1, 2}
	c.TotalGB--
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	want := int64(1000000000)
	reads := 0
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		switch path {
		case "clients/" + c.Email + "/detach":
			var data struct{ InboundIds []int }
			batchBody(t, req, &data)
			if !slices.Equal(data.InboundIds, []int{2}) {
				t.Fatal("healthy inbound was detached")
			}
			c.InboundIds = []int{1}
		case "clients/update/" + c.Email:
			var data struct{ TotalGB int64 }
			batchBody(t, req, &data)
			c.TotalGB = data.TotalGB
		case "clients/list":
			reads++
			return []panelClient{c}
		default:
			t.Fatalf("unexpected panel operation %s", path)
		}
		return nil
	})
	ins := map[int]inbound{1: batchReality()}
	if err := p.syncRegion([]panelClient{c}, ins); err == nil || !strings.Contains(err.Error(), "入站 2") {
		t.Fatal("missing inbound was not reported")
	}
	after, err := readDB()
	if err != nil || reads != 1 || c.TotalGB != want || !after.Users["alice"].ready("device") {
		t.Fatal("healthy inbound or quota was not confirmed by readback")
	}
	if err := p.syncRegion([]panelClient{c}, nil); err == nil || reads != 1 {
		t.Fatal("entitled device should be left enabled when all target inbounds are missing")
	}
}

func TestBatch1PanelReplyAndAccounting(t *testing.T) {
	testDir(t)
	p := batchPanel()
	p.Host = " ::ffff:8.8.8.8 "
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		switch path {
		case "inbounds/list":
			return []inbound{batchReality()}
		case "clients/list":
			return []panelClient{}
		case "clients/bulkDisable":
			return map[string]any{"skipped": []string{"fixture"}}
		case "clients/bulkDel":
			return map[string]any{"nodePending": true}
		default:
			t.Fatalf("unexpected operation %s", path)
			return nil
		}
	})
	if err := p.check(); err != nil || p.Host != "8.8.8.8" {
		t.Fatal("check did not normalize the host")
	}
	p = p.regions()[0]
	u := batchPanelUser(p)
	c := batchClient(p, u, "device")
	c.Traffic.Up = 50
	u.Total, u.PanelBytes = 200, map[string]int64{c.Email: 100}
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	got, err := p.record([]panelClient{c}, map[int]inbound{1: batchReality()})
	if !errors.Is(err, errTrafficReset) || got.Users["alice"].Total != 200 || got.Users["alice"].PanelBytes[c.Email] != 100 {
		t.Fatal("reset counter was not reported or reduced stored usage")
	}
	if _, err := p.apply(c, true, nil, 0, 0); err == nil {
		t.Fatal("skipped disable was accepted")
	}
	if err := p.call("clients/bulkDel", map[string]any{"keepTraffic": false}, nil); err == nil {
		t.Fatal("pending delete was accepted")
	}
	if err := checkBulkReply(json.RawMessage(`{"failedCount":2}`)); err == nil {
		t.Fatal("partial failure count was accepted")
	}
	c.UUID = ""
	if changed, err := p.apply(c, true, []int{1}, c.ExpiryTime, c.TotalGB); err == nil || changed {
		t.Fatal("existing client without UUID was written")
	}
	for _, invalid := range []panelClient{
		c,
		{Email: c.Email, UUID: "fixture-id", Enable: true, InboundIds: []int{1}, ExpiryTime: c.ExpiryTime + 1, TotalGB: c.TotalGB, Traffic: c.Traffic},
		{Email: c.Email, UUID: "fixture-id", Enable: true, InboundIds: []int{1}, ExpiryTime: c.ExpiryTime, TotalGB: c.TotalGB - 1, Traffic: c.Traffic},
	} {
		d, _ := p.record([]panelClient{invalid}, map[int]inbound{1: batchReality()})
		if d.Users["alice"].ready("device") {
			t.Fatal("misaligned client was published")
		}
	}
	p.H = 3
	if p.credentials(panelClient{UUID: "fixture-id"}, []int{3}) {
		t.Fatal("HY2 client without auth was accepted")
	}
}

func TestBatch1RevocationDuringSync(t *testing.T) {
	testDir(t)
	p := batchPanel().regions()[0]
	u := batchPanelUser(p)
	u.Devices["second"] = "other phone"
	c1, c2 := batchClient(p, u, "device"), batchClient(p, u, "second")
	c1.TotalGB--
	c2.TotalGB--
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	updates, disables := 0, 0
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		switch path {
		case "clients/update/" + c1.Email, "clients/update/" + c2.Email:
			updates++
			fresh, err := readDB()
			if err != nil {
				t.Fatal(err)
			}
			// Remove both devices while the first update is in flight.
			clear(fresh.Users["alice"].Devices)
			batchSave(t, fresh)
		case "clients/bulkDisable":
			disables++
			var data struct{ Emails []string }
			batchBody(t, req, &data)
			if len(data.Emails) != 1 {
				t.Fatal("unexpected disable payload")
			}
			switch data.Emails[0] {
			case c1.Email:
				c1.Enable, c1.Traffic.Enable = false, false
			case c2.Email:
				c2.Enable, c2.Traffic.Enable = false, false
			default:
				t.Fatal("unexpected disable target")
			}
		case "clients/list":
			return []panelClient{c1, c2}
		default:
			t.Fatalf("unexpected panel operation %s", path)
		}
		return nil
	})
	list := []panelClient{c1, c2}
	if err := p.syncRegion(list, map[int]inbound{1: batchReality()}); err != nil || updates != 1 || disables != 2 || c1.Enable || c2.Enable {
		t.Fatal("in-flight or stale-snapshot update survived revocation")
	}
}

func TestBatch1PanelPurgeGate(t *testing.T) {
	for _, scenario := range []string{"empty DB", "failed list", "partial disable", "mismatched readback", "verified"} {
		t.Run(scenario, func(t *testing.T) {
			testDir(t)
			p := batchPanel()
			r := p.regions()[0]
			u := batchPanelUser(r)
			orphan := batchClient(r, u, "missing")
			orphan.Enable, orphan.Traffic.Enable = false, false
			c := batchClient(r, u, "device")
			list := []panelClient{c, orphan}
			d := DB{Users: map[string]*User{"demo": {}, "alice": u}}
			switch scenario {
			case "empty DB":
				clear(d.Users)
			case "partial disable":
				u.Off = true
			case "mismatched readback":
				list[0].TotalGB--
			}
			batchSave(t, d)
			deletes := 0
			batchPanelHTTP(t, func(path string, req *http.Request) any {
				switch path {
				case "inbounds/list":
					return []inbound{batchReality()}
				case "clients/list":
					if scenario == "failed list" {
						return batchReply{Msg: "try again later"}
					}
					if deletes > 0 {
						return list[:1]
					}
					return list
				case "clients/bulkDisable":
					return map[string]any{"nodePending": 1}
				case "clients/update/" + c.Email:
					return nil // A success reply without the requested state change.
				case "clients/bulkDel":
					var data struct {
						Emails      []string
						KeepTraffic *bool
					}
					batchBody(t, req, &data)
					if !slices.Equal(data.Emails, []string{orphan.Email}) || data.KeepTraffic == nil || *data.KeepTraffic {
						t.Fatal("wrong purge target or keepTraffic value")
					}
					deletes++
				default:
					t.Fatalf("unexpected panel operation %s", path)
				}
				return nil
			})
			err := p.reconcile()
			if scenario == "verified" {
				if err != nil || deletes != 1 {
					t.Fatal("verified isolated orphan was not removed")
				}
			} else if err == nil || deletes != 0 {
				t.Fatal("unconfirmed state permitted physical deletion")
			}
		})
	}
}

func TestBatch1CDNAndHY2(t *testing.T) {
	testDir(t)
	p := CDNProfile{Name: "fixture", Count: 2, RecommendationMode: "manual",
		PinnedIPs: []string{"172.64.79.60", "172.64.79.60", "104.17.155.100"},
		IPs:       []string{"104.17.155.100", "162.159.160.43", "162.159.160.43"}}
	if err := p.validate(true); err != nil ||
		!slices.Equal(p.PinnedIPs, []string{"172.64.79.60", "104.17.155.100"}) ||
		!slices.Equal(p.IPs, []string{"172.64.79.60", "104.17.155.100", "162.159.160.43"}) {
		t.Fatal("pinned/candidate addresses lost stable deduplication")
	}

	t.Setenv("APP_ENV", "development")
	trace, err := os.CreateTemp(".", "node-trace-")
	if err != nil {
		t.Fatal(err)
	}
	oldStdout, oldLog := os.Stdout, log.Writer()
	os.Stdout = trace
	log.SetOutput(trace)
	defer func() {
		os.Stdout = oldStdout
		log.SetOutput(oldLog)
		trace.Close()
	}()

	n := node.HY2{Host: "2001:db8::1", Port: 443, Password: "fake-hy2-password", Auth: "fake-hy2-auth",
		Sni: "example.org", ALPN: []string{"h3", "h2"}, Obfs: "salamander", ObfsPassword: "fake-obfs-password"}
	raw := node.EncodeHY2URL(n)
	got, err := node.DecodeHY2URL(raw)
	if err != nil || !strings.Contains(raw, "[2001:db8::1]:443") || got.Host != n.Host || got.Port != n.Port ||
		got.Password != n.Password || got.Auth != n.Auth || got.Sni != n.Sni || !slices.Equal(got.ALPN, n.ALPN) ||
		got.Obfs != n.Obfs || got.ObfsPassword != n.ObfsPassword {
		t.Fatal("HY2 IPv6/options did not round trip")
	}
	for _, port := range []string{"0", "65536", "not-a-port"} {
		bad := strings.Replace(raw, "]:443", "]:"+port, 1)
		if _, err := node.DecodeHY2URL(bad); err == nil || strings.Contains(err.Error(), n.Password) {
			t.Fatal("invalid port accepted or credentials exposed")
		}
	}
	node.ClashProxies([]string{
		strings.Replace(raw, "]:443", "]:65536", 1),
		"vless://fake-vless-id@example.org:443?type=tcp",
		"vless://fake-vless-id@example.org:wrong",
	}, node.SqlConfig{})
	if _, err := trace.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(trace)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{n.Password, n.Auth, n.ObfsPassword, "fake-vless-id"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("protocol parser logged a credential")
		}
	}
	if !bytes.Contains(data, []byte("HY2")) || !bytes.Contains(data, []byte("VLESS")) {
		t.Fatal("expected protocol-only error logs were not emitted")
	}
}

func TestBatch1RealityFlowRetry(t *testing.T) {
	testDir(t)
	p := batchPanel()
	p.Codes = []string{"tw"}
	r := p.regions()[0]
	u := batchPanelUser(r)
	c := batchClient(r, u, "device")
	c.InboundIds = nil
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	t.Cleanup(func() { pendingRealityFlow.Delete(r.flowKey(c.Email)) })
	attaches, updates := 0, 0
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		switch path {
		case "inbounds/list":
			return []inbound{batchReality()}
		case "clients/list":
			return []panelClient{c}
		case "clients/" + c.Email + "/attach":
			attaches++
			c.InboundIds = []int{r.R}
		case "clients/update/" + c.Email:
			var data struct{ Flow string }
			batchBody(t, req, &data)
			if data.Flow != realityFlow {
				t.Fatal("Reality update omitted the required flow")
			}
			updates++
			switch updates {
			case 1:
				return batchReply{Msg: "try again later"}
			case 3, 4:
				c.Flow = data.Flow
			}
		default:
			t.Fatalf("unexpected operation %s", path)
		}
		return nil
	})
	for round := 1; round <= 3; round++ {
		err := p.reconcile()
		after, readErr := readDB()
		if readErr != nil || attaches != 1 || updates != round || (err == nil) != (round == 3) ||
			after.Users["alice"].ready("device") != (round == 3) {
			t.Fatalf("round %d: attaches=%d updates=%d ready=%t sync error=%v storage error=%v", round, attaches, updates, readErr == nil && after.Users["alice"].ready("device"), err, readErr)
		}
	}
	decoded := c
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	body = bytes.Replace(body, []byte("xtls-rprx-vision"), []byte(""), 1)
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.flowKnown || r.aligned(decoded, c.InboundIds, c.ExpiryTime, c.TotalGB) {
		t.Fatal("an explicitly empty Reality flow was treated as ready")
	}
	c.Flow = "unexpected"
	if err := p.reconcile(); err != nil || updates != 4 || attaches != 1 {
		t.Fatal("an explicitly wrong Reality flow on matching inbounds was not repaired")
	}
}

func TestBatch1ReplacedInbound(t *testing.T) {
	testDir(t)
	p := batchPanel()
	p.Codes = []string{"tw"}
	p.X = 2
	r := p.regions()[0]
	u := batchPanelUser(r)
	u.Plan.X = true
	c := batchClient(r, u, "device")
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	replaced := inbound{ID: 2, Port: 443, Enable: true, Protocol: "hysteria"}
	replaced.Settings.Version = 2
	replaced.StreamSettings.Network, replaced.StreamSettings.Security = "hysteria", "tls"
	replaced.StreamSettings.TLSSettings.ServerName = "example.org"
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		switch path {
		case "inbounds/list":
			return []inbound{batchReality(), replaced}
		case "clients/list":
			return []panelClient{c}
		default:
			t.Fatalf("replacement inbound caused an unexpected write: %s", path)
			return nil
		}
	})
	if err := p.reconcile(); err == nil || !strings.Contains(err.Error(), "入站 2") {
		t.Fatal("replacement protocol was accepted")
	}
	d, err := readDB()
	if err != nil {
		t.Fatal(err)
	}
	user := d.Users["alice"]
	if got := user.deviceLinks("device"); !user.ready("device") || len(got) != 1 || !strings.Contains(got[0], "security=reality") {
		t.Fatal("healthy Reality link was lost or the replacement protocol was published")
	}
}

func TestBatch1PurgePreflight(t *testing.T) {
	for _, scenario := range []string{"missing enable", "missing traffic.enable", "reenabled", "duplicate", "rebound"} {
		t.Run(scenario, func(t *testing.T) {
			testDir(t)
			p := batchPanel()
			us := p.regions()[1]
			u := batchPanelUser(us)
			c := batchClient(us, u, "device")
			batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
			orphan := us.email(u.syncID(), "orphan")
			traffic := map[string]any{"enable": false}
			row := map[string]any{"email": orphan, "enable": false, "traffic": traffic}
			switch scenario {
			case "missing enable":
				delete(row, "enable")
			case "missing traffic.enable":
				delete(traffic, "enable")
			}
			lists := 0
			batchPanelHTTP(t, func(path string, _ *http.Request) any {
				switch path {
				case "inbounds/list":
					return []inbound{batchReality()}
				case "clients/list":
					lists++
					rows := []any{c, row}
					if lists > 1 {
						traffic["up"] = 120
						switch scenario {
						case "reenabled":
							row["enable"] = true
						case "duplicate":
							rows = append(rows, row)
						case "rebound":
							d := batch2Read(t)
							d.Users["alice"].Devices["orphan"] = "rebound"
							batchSave(t, d)
						}
					}
					return rows
				default:
					t.Fatalf("unconfirmed stopped client caused a write: %s", path)
					return nil
				}
			})
			if err := p.reconcile(); err == nil || !strings.Contains(err.Error(), "停用状态无法确认") || lists != 2 {
				t.Fatalf("expected a fresh preflight and warning, got %d lists and %v", lists, err)
			}
			if batch2Read(t).Users["alice"].Total != 0 {
				t.Fatal("unverified preflight traffic was charged")
			}
		})
	}
}

func TestBatch1PurgeAccounting(t *testing.T) {
	for _, scenario := range []string{"retry", "save failure", "counter reset", "preflight reset"} {
		t.Run(scenario, func(t *testing.T) {
			testDir(t)
			p := batchPanel().regions()[0]
			u := batchPanelUser(p)
			c, orphan := batchClient(p, u, "device"), batchClient(p, u, "missing")
			orphan.Enable, orphan.Traffic.Enable = false, false
			orphan.Traffic.Up = 100
			u.Total, u.PanelBytes = 50, map[string]int64{c.Email: 50}
			c.Traffic.Down = 50
			if scenario == "counter reset" {
				c.Traffic.Down = 10
			}
			batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
			check := func(want int64) {
				t.Helper()
				got := batch2Read(t).Users["alice"]
				if got.PanelBytes[c.Email] != 50 || got.PanelBytes[orphan.Email] != want ||
					got.Total != 50+want || got.Used != float64(50+want)/1e9 {
					t.Fatalf("wrong persisted usage, want orphan=%d and total=%d", want, 50+want)
				}
			}
			want := int64(120)
			if scenario == "preflight reset" || scenario == "save failure" {
				want = 100
			}
			deletes := 0
			deleted := false
			batchPanelHTTP(t, func(path string, _ *http.Request) any {
				switch path {
				case "clients/list":
					if deleted {
						return []panelClient{c}
					}
					orphan.Traffic.Down = 20
					if scenario == "preflight reset" {
						orphan.Traffic.Up = 0
					}
					if scenario == "save failure" {
						check(100)
						if err := os.Mkdir("state.tmp", 0700); err != nil {
							t.Fatal(err)
						}
					}
					return []panelClient{c, orphan}
				case "clients/bulkDel":
					check(want)
					deletes++
					if scenario == "retry" && deletes == 1 {
						return batchReply{Msg: "try again later"}
					}
					deleted = true
				default:
					t.Fatalf("unexpected operation %s", path)
				}
				return nil
			})
			sync := func() error { return p.syncRegion([]panelClient{c, orphan}, map[int]inbound{1: batchReality()}) }
			err := sync()
			switch scenario {
			case "retry":
				if err == nil || sync() != nil || deletes != 2 {
					t.Fatal("failed deletion did not retry cleanly")
				}
			case "save failure":
				if err == nil || !strings.Contains(err.Error(), "保存面板同步状态失败") || deletes != 0 {
					t.Fatal("deletion was not blocked by a failed accounting write")
				}
			default:
				if !errors.Is(err, errTrafficReset) || strings.Contains(err.Error(), "清理待确认") || deletes != 1 {
					t.Fatalf("reset warning blocked cleanup or was lost: %v", err)
				}
			}
			check(want)
		})
	}
}

func TestBatch1SessionExpiry(t *testing.T) {
	testDir(t)
	u := &User{Name: "alice", Sub: key(), Hash: hash("test password")}
	batchSave(t, DB{Users: map[string]*User{"alice": u}})
	sessions["batch-session"] = "alice"
	t.Cleanup(func() { delete(sessions, "batch-session") })
	for _, action := range []string{"rename", "changePassword", "resetSub", "drop", "edit"} {
		w := batchRequest(t, Request{Action: action}, "stale", 400)
		if strings.TrimSpace(w.Body.String()) != sessionExpired {
			t.Fatalf("%s did not identify expiry", action)
		}
	}
	for _, q := range []Request{
		{Action: "login", Name: "alice", Password: "incorrect"},
		{Action: "resetSub", Token: "old subscription"},
		{Action: "changePassword", NewPassword: "next", Password: "incorrect"},
	} {
		w := batchRequest(t, q, "batch-session", 400)
		if strings.Contains(w.Body.String(), "登录已失效") || strings.Contains(w.Body.String(), "请重新登录") {
			t.Fatalf("%s reported expiry for an ordinary validation error", q.Action)
		}
	}
	for _, path := range []string{"/panels?action=sync", "/cdn", "/api"} {
		for _, session := range []string{"stale", "batch-session"} {
			req := httptest.NewRequest("POST", path, strings.NewReader("{\"Action\":\"mailbox\"}"))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(&http.Cookie{Name: "superlink", Value: session})
			w := httptest.NewRecorder()
			serve(w, req)
			want := 400
			if session == "stale" {
				want = 403
			}
			if w.Code != want || strings.Contains(w.Body.String(), sessionExpired) != (want == 403) {
				t.Fatalf("%s did not distinguish expired login from insufficient privileges", path)
			}
		}
	}
}
