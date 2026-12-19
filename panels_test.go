package main

import (
	"net/http/httptest"

	"strings"
	"testing"
	"time"
)

func TestPanelIsolation(t *testing.T) {
	testDir(t)
	p := Panel{Name: "107", R: 1, X: 8, Owner: key(), Host: "198.51.100.10", Codes: []string{"tw", "us", "ph"}}
	p.describeLinks(map[int]inbound{1: batchReality()})
	views[p.Name] = p.view()
	defer delete(views, p.Name)
	r := p.regions()[1]
	u := &User{Name: "tester", Devices: map[string]string{"dev": "phone"}, Plan: Plan{Extra: r.Name, R: true, GB: 1, Max: 1, Days: 2}, Until: time.Now().Unix() + 600, Total: 100}
	if !u.Plan.ok() || len(u.Plan.routeNames()) != 1 {
		t.Fatal("panel only")
	}
	email := r.email(u.syncID(), "dev")
	if !r.owns(email) || p.regions()[2].owns(email) || r.owns("107test") || r.owns(email+"x") {
		t.Fatal("ownership")
	}
	d := DB{Users: map[string]*User{"tester": u, "demo": {}}}
	if e := save(d); e != nil {
		t.Fatal(e)
	}
	i := batchReality()
	c := panelClient{Email: email, UUID: "sample", Enable: true, InboundIds: []int{1}, ExpiryTime: u.Until * 1000, TotalGB: 1000000000}
	c.Traffic.Up = 33
	c.Traffic.Enable = true
	for n := 0; n < 2; n++ {
		got, e := r.record([]panelClient{c}, map[int]inbound{1: i})
		if e != nil {
			t.Fatal(e)
		}
		v := got.Users["tester"]
		if v.Total != 133 || !v.ready("dev") || len(v.deviceLinks("dev")) != 1 {
			t.Fatal("usage or links")
		}
	}
	req := httptest.NewRequest("POST", "/panels", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	serve(w, req)
	if w.Code != 403 {
		t.Fatal("admin only")
	}
}
