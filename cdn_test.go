package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"

	"github.com/wangxvwei/SuperLink/node"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestScheduledFailureKeepsPool(t *testing.T) {
	testDir(t)
	old, prev := pools, job
	defer func() { pools, job = old, prev }()
	pools = defaults(1)
	before := slices.Clone(pools.ips())
	p := pools.active()
	p.IPs = nil // Manual mode exits before any network access.
	lock.Lock()
	startCDN(p, true)
	lock.Unlock()
	for {
		lock.Lock()
		done := !job.Running
		lock.Unlock()
		if done {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := loadPools(1); err != nil || pools.Version != 1 || pools.Message != job.Message || !strings.Contains(job.Message, "候选 IP") || !slices.Equal(pools.ips(), before) {
		t.Fatal("failed scheduled run did not persist the message and retain the original IPs", err)
	}
}

func TestCDNPools(t *testing.T) {
	testDir(t)
	old := pools
	defer func() { pools = old; delete(sessions, "pools") }()
	sessions["pools"] = "admin"
	pools = defaults(1)
	p := pools.active()
	if len(pools.ips()) != 5 {
		t.Fatal("default count")
	}
	call := func(action string, admin bool, version int64, status int) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"Profile": p, "Action": action, "Version": version, "Original": p.Name})
		req := httptest.NewRequest("POST", "/cdn", bytes.NewReader(data))
		if admin {
			req.Header.Set("Cookie", "superlink=pools")
		}
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		serve(w, req)
		if w.Code != status {
			t.Fatalf("got %d want %d %s", w.Code, status, w.Body.String())
		}
		if (w.Header().Get("X-CDN-Conflict") == "1") != (status == 400 && version != pools.Version) {
			t.Fatal("wrong version-conflict response")
		}
	}
	call("state", false, 403, 403)
	call("apply", false, 0, 403)
	call("delete", true, 0, 400)
	p.Count = 6
	call("apply", true, 0, 400)
	p.IPs = append(slices.Clone(p.IPs), "127.0.0.1")
	call("run", true, 0, 400)
	p.IPs = p.IPs[:3]
	p.Count = 3
	p.PinnedIPs = []string{p.IPs[2]}
	call("apply", true, 0, 200)
	call("apply", true, 0, 400)
	if err := loadPools(1); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pools.ips(), []string{p.IPs[2], p.IPs[0], p.IPs[1]}) {
		t.Fatal("pin order")
	}
	raw := "vless://test@cdn.example.org:443?type=xhttp&security=tls&sni=cdn.example.org&host=cdn.example.org&path=%2Ftest#example"
	u := User{Plan: Plan{X: true, CDN: true}, Links: map[string][]string{"t": {raw}}}
	list := links(u, "t", pools.ips())
	if len(list) != 4 || list[0] != raw || !strings.Contains(list[1], "@104.17.155.100:443") {
		t.Fatal("copies")
	}
	p.Count = 0
	p.PinnedIPs = nil
	call("apply", true, 1, 200)
	if !slices.Equal(links(u, "t", pools.ips()), []string{raw}) {
		t.Fatal("domain must remain")
	}
	bad := pools
	bad.Profiles = append(slices.Clone(pools.Profiles), pools.active())
	bad.Profiles[1].Name += " "
	if err := writeCDNFile(cdnPath, bad); err != nil {
		t.Fatal(err)
	}
	if loadPools(1) == nil || pools.Version != 2 || len(pools.ips()) != 0 {
		t.Fatal("ambiguous profile reload replaced the last valid configuration")
	}
}
func TestCDNRank(t *testing.T) {
	testDir(t)
	now := time.Now()
	p := defaults(1).active()
	p.Network.Carrier = "CU"
	p.RecommendationMode = "mixed"
	rows := []cdnCandidate{{IP: "104.17.155.100", Carrier: "CU", UpdatedAt: now, Port: 443, Quality: 1, Source: "uouin"}, {IP: "172.64.79.60", Carrier: "CT", UpdatedAt: now, Port: 443, Quality: 1, Source: "cfyes"}}
	for i := 0; i < 2; i++ {
		h, e := history(rows, now)
		if e != nil || len(h) != 2 {
			t.Fatal("history", e)
		}
		r, e := selectCDNRecommendations(&p, node.CDNTemplate{Port: 443}, cfRanges, rows, h, now)
		if e != nil || len(r) != 1 || r[0].IP != rows[0].IP {
			t.Fatal("ranking", e)
		}
	}
}
