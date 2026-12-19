package main

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func finalXHTTP(t *testing.T, proxy string) inbound {
	t.Helper()
	x := inbound{ID: 2, Enable: true, Port: 8443, Protocol: "vless"}
	x.StreamSettings.Network, x.StreamSettings.Security = "xhttp", "tls"
	x.StreamSettings.XHTTPSettings.Host = "cdn.example.org"
	if err := json.Unmarshal([]byte(proxy), &x.StreamSettings.ExternalProxy); err != nil {
		t.Fatal(err)
	}
	return x
}

func TestPanelFinalAvailability(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	p.X, p.Codes = 2, []string{"tw"}
	r := p.regions()[0]
	u := batchPanelUser(r)
	u.Plan.X = true
	c := batchClient(r, u, "device")
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	x := finalXHTTP(t, `[{"port":443}]`)
	p.describeLinks(map[int]inbound{1: batchReality(), 2: x})
	panels, views[p.Name] = []Panel{p}, p.view()
	xOnly := u.Plan
	xOnly.R = false
	if !xOnly.validPanels() || !views[p.Name].CDN {
		t.Fatal("verified XHTTP not available")
	}
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		switch path {
		case "inbounds/list":
			return []inbound{batchReality(), x}
		case "clients/list":
			return []panelClient{c}
		default:
			t.Fatalf("unexpected operation %s", path)
			return nil
		}
	})
	for _, proxy := range []string{`[{}]`, `[{"port":-1}]`, `[{"port":65536}]`} {
		x = finalXHTTP(t, proxy)
		reconcilePanels()
		v := views[p.Name]
		if v.X != 2 || v.Available.X != 0 || v.Available.R != 1 || v.CDN || xOnly.validPanels() || !u.Plan.validPanels() || !strings.Contains(v.Status, "入站 2") {
			t.Fatalf("%s: incorrect availability %+v", proxy, v)
		}
		if lines := batch2Read(t).Users["alice"].deviceLinks("device"); len(lines) != 1 || !strings.Contains(lines[0], "security=reality") {
			t.Fatalf("%s: invalid XHTTP affected Reality", proxy)
		}
		var state struct{ Panels map[string]PanelView }
		w := batchRequest(t, Request{Action: "state"}, "member", 200)
		if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
		if visible := state.Panels[p.Name]; visible.R != 1 || visible.X != 0 || visible.CDN {
			t.Fatalf("user page advertised unavailable protocols: %+v", visible)
		}
	}
	if err := loadPanels(); err != nil || views[p.Name].X != 2 || xOnly.validPanels() {
		t.Fatal("offline inbound became assignable on reload")
	}
}

func TestPanelFinalDiscovery(t *testing.T) {
	batch2Setup(t)
	p := batchPanel()
	batch2PanelRequest(t, "unknown", "administrator", p, 400)
	for proxy, valid := range map[string]bool{"[]": false, `[{"port":2053}]`: false, `[{"port":443}]`: true} {
		x := finalXHTTP(t, proxy)
		if x.kind() != "xhttp" {
			t.Fatal("ordinary domain on a valid port was rejected")
		}
		x.StreamSettings.XHTTPSettings.Host = "192.0.2.10"
		if (x.kind() == "xhttp") != valid {
			t.Fatalf("incorrect retired endpoint handling for %s", proxy)
		}
	}
	x := finalXHTTP(t, "[]")
	x.StreamSettings.XHTTPSettings.Host = "cdn.example.org:badport"
	if x.kind() != "" {
		t.Fatal("unusable XHTTP host was accepted")
	}
	batchPanelHTTP(t, func(path string, _ *http.Request) any {
		if path != "inbounds/list" {
			t.Fatalf("unexpected operation %s", path)
		}
		return []inbound{batchReality(), finalXHTTP(t, "[]"), finalXHTTP(t, `[{"port":443}]`)}
	})
	if ins, err := p.discover(); err != nil || len(ins) != 1 || ins[1].kind() != "reality" {
		t.Fatal("ambiguous inbound ID was accepted or affected an unrelated inbound")
	}
}

func TestPanelFinalDisableReadback(t *testing.T) {
	for _, missing := range []string{"enable", "traffic.enable", "row", "duplicate"} {
		t.Run(missing, func(t *testing.T) {
			batch2Setup(t)
			r := batchPanel().regions()[0]
			u := batchPanelUser(r)
			u.Off = true
			batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
			c, orphan := batchClient(r, u, "device"), batchClient(r, u, "old")
			orphan.Enable, orphan.Traffic.Enable = false, false
			traffic := map[string]any{"enable": false}
			row := map[string]any{"email": c.Email, "enable": false, "traffic": traffic}
			rows := []any{orphan, row}
			switch missing {
			case "enable":
				delete(row, "enable")
			case "traffic.enable":
				delete(traffic, "enable")
			case "row":
				rows = rows[:1]
			case "duplicate":
				rows = append([]any{c}, rows...)
			}
			disables, reads := 0, 0
			batchPanelHTTP(t, func(path string, _ *http.Request) any {
				switch path {
				case "clients/bulkDisable":
					disables++
				case "clients/list":
					reads++
					return rows
				default:
					t.Fatalf("unconfirmed disable allowed %s", path)
				}
				return nil
			})
			err := r.syncRegion([]panelClient{c, orphan}, map[int]inbound{1: batchReality()})
			if err == nil || !strings.Contains(err.Error(), "回读") || disables != 1 || reads != 1 {
				t.Fatalf("incomplete readback not rejected: %v", err)
			}
			if missing == "enable" || missing == "traffic.enable" {
				b, err := json.Marshal(row)
				if err != nil || json.Unmarshal(b, &c) != nil {
					t.Fatal("invalid fixture")
				}
				rows = []any{c} // The next readback contains both explicit false flags.
				if err := r.syncRegion([]panelClient{c}, map[int]inbound{1: batchReality()}); err != nil || disables != 2 || reads != 2 {
					t.Fatalf("unconfirmed disable not retried: %v", err)
				}
			}
		})
	}
}

func TestPanelFinalFlowClearRetry(t *testing.T) {
	batch2Setup(t)
	var unknown panelClient
	if err := json.Unmarshal([]byte(`{"flow":null}`), &unknown); err != nil || unknown.flowKnown {
		t.Fatal("null flow must not confirm an explicit clear")
	}
	p := batchPanel()
	p.X, p.Codes = 2, []string{"tw"}
	r := p.regions()[0]
	u := batchPanelUser(r)
	u.Plan.R, u.Plan.X = false, true
	c := batchClient(r, u, "device")
	c.Flow = realityFlow
	t.Cleanup(func() { pendingRealityFlow.Delete(r.flowKey(c.Email)) })
	batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u}})
	attaches, detaches, updates := 0, 0, 0
	batchPanelHTTP(t, func(path string, req *http.Request) any {
		switch path {
		case "inbounds/list":
			return []inbound{batchReality(), finalXHTTP(t, "[]")}
		case "clients/list":
			return []panelClient{c}
		case "clients/" + c.Email + "/attach":
			attaches++
			c.InboundIds = []int{1, 2}
		case "clients/" + c.Email + "/detach":
			detaches++
			c.InboundIds = []int{2}
		case "clients/update/" + c.Email:
			var data struct{ Flow *string }
			batchBody(t, req, &data)
			if data.Flow == nil || *data.Flow != "" {
				t.Fatal("missing flow clear")
			}
			updates++
			c.Flow = ""
			if updates == 1 {
				return batchReply{Msg: "timeout"}
			}
			if updates == 2 {
				c.Flow = realityFlow
			}
		default:
			t.Fatalf("unexpected operation %s", path)
		}
		return nil
	})
	for round := 1; round <= 3; round++ {
		err := p.reconcile()
		ready := batch2Read(t).Users["alice"].ready("device")
		if attaches != 1 || detaches != 1 || updates != round || ready != (round == 3) || (err == nil) != ready {
			t.Fatalf("round %d: updates=%d ready=%v err=%v", round, updates, ready, err)
		}
		c.Flow = "" // Legacy panels may omit flow on the next list.
	}
}

func TestPanelFinalUnconfirmedMetadata(t *testing.T) {
	for _, fail := range []string{"save", "discovery"} {
		t.Run(fail, func(t *testing.T) {
			batch2Setup(t)
			p := batchPanel()
			p.Codes = []string{"tw"}
			p.describeLinks(map[int]inbound{1: batchReality()})
			panels, views[p.Name] = []Panel{p}, p.view()
			r := p.regions()[0]
			u, off := batchPanelUser(r), batchPanelUser(r)
			off.Name, off.Off = "bob", true
			u.Devices["pending"] = "pending device"
			u.PanelLinks = map[string]map[string][]string{r.Name: {"device": {"old"}}}
			batchSave(t, DB{Users: map[string]*User{"demo": {}, "alice": u, "bob": off}})
			c, blocked := batchClient(r, u, "device"), batchClient(r, off, "device")
			c.Traffic.Up = 18
			if fail == "save" {
				if err := os.Mkdir(panelFile+".new", 0700); err != nil {
					t.Fatal(err)
				}
			}
			disables := 0
			batchPanelHTTP(t, func(path string, req *http.Request) any {
				switch path {
				case "inbounds/list":
					if fail == "discovery" {
						return batchReply{Msg: "timeout"}
					}
					next := batchReality()
					next.Port++
					return []inbound{next}
				case "clients/list":
					return []panelClient{c, blocked}
				case "clients/bulkDisable":
					var data struct{ Emails []string }
					batchBody(t, req, &data)
					if !slices.Equal(data.Emails, []string{blocked.Email}) {
						t.Fatal("unexpected revocation")
					}
					disables++
					blocked.Enable, blocked.Traffic.Enable = false, false
				default:
					t.Fatalf("unconfirmed metadata allowed %s", path)
				}
				return nil
			})
			err := p.reconcile()
			got := batch2Read(t).Users["alice"]
			if err == nil || disables != 1 || got.Total != 18 || !slices.Equal(got.deviceLinks("device"), []string{"old"}) || panels[0].LinkHashes != p.LinkHashes {
				t.Fatalf("unconfirmed metadata: disables=%d usage=%d err=%v", disables, got.Total, err)
			}
		})
	}
}
