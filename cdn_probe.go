package main

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/wangxvwei/SuperLink/node"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Fixed Cloudflare IPv4 scope for NAS measurements, including offline manual mode.
var cfRanges = func() []netip.Prefix {
	var ranges []netip.Prefix
	for _, s := range strings.Fields("173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22") {
		ranges = append(ranges, netip.MustParsePrefix(s))
	}
	return ranges
}()

func cdnProbeHost() string {
	lock.Lock()
	defer lock.Unlock()
	for _, panel := range panels {
		if panel.CDNHost != "" {
			return panel.CDNHost
		}
	}
	if fallbackCDN != "" {
		return fallbackCDN
	}
	return "speed.cloudflare.com"
}

func measureIP(ctx context.Context, r *CDNResult, p *CDNProfile, probeHost string) {
	a, e := netip.ParseAddr(r.IP)
	if e != nil || !a.Is4() || !inCDNRanges(a, cfRanges) {
		r.Loss, r.Basis = 1, "不在允许的测速地址段内"
		return
	}
	target := net.JoinHostPort(r.IP, "443")
	dialer := net.Dialer{Timeout: 3 * time.Second}
	td := tls.Dialer{NetDialer: &dialer, Config: &tls.Config{ServerName: probeHost, MinVersion: tls.VersionTLS12}}
	var ok int
	for i := 0; i < 3 && ctx.Err() == nil; i++ {
		start := time.Now()
		conn, err := td.DialContext(ctx, "tcp", target)
		if err == nil {
			ok++
			r.Delay += time.Since(start).Seconds() * 1000
			conn.Close()
		}
	}
	r.Loss = float64(3-ok) / 3
	if ok == 0 {
		r.Basis = "TLS 未连通"
		return
	}
	r.Delay /= float64(ok)
	if r.Loss > p.MaxLoss || p.MaxDelay > 0 && r.Delay > p.MaxDelay {
		r.Basis = "延迟或失败率超限"
		return
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", target)
	}, DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://speed.cloudflare.com/__down?bytes=1048576", nil)
	req.Header.Set("User-Agent", "SuperLink-CDN/"+currentVersion)
	start := time.Now()
	if resp, err := client.Do(req); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			if n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1048576)); err == nil && n == 1048576 {
				r.Speed = float64(n) / 1e6 / time.Since(start).Seconds()
			}
		}
	}
	r.TLSOK = r.Speed >= p.MinSpeed
	if !r.TLSOK {
		r.Basis = "下载未达标"
	} else if r.Speed == 0 {
		r.Basis = "TLS 通过，下载未测得"
	} else {
		r.Basis = "通过"
	}
}
func candidates(ctx context.Context, p *CDNProfile, scheduled bool) ([]CDNResult, error) {
	var rows []CDNResult
	if p.RecommendationMode == "manual" {
		if len(p.IPs) == 0 {
			return nil, errors.New("请先添加候选 IP")
		}
		for _, ip := range p.IPs {
			rows = append(rows, CDNResult{IP: ip})
		}
	} else {
		p.Network.Carrier = p.Carrier
		if p.SourceIP != "" {
			if err := lookupCDNNetwork(ctx, p); err != nil {
				return nil, err
			}
		}
		ranges, err := cloudflareRanges(ctx)
		if err != nil {
			ranges = cfRanges
			p.Network.Warning = "地址段查询失败，使用内置 Cloudflare 列表"
		}
		count := p.Count
		p.Count = min(100, max(20, count*3))
		rows, err = rankCDNRecommendations(ctx, p, node.CDNTemplate{Port: 443}, ranges, time.Now())
		p.Count = count
		if err != nil {
			return nil, err
		}
		if !scheduled {
			return rows, nil
		}
	}
	probeHost := cdnProbeHost()
	var wg sync.WaitGroup
	jobs := make(chan int)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() == nil {
					measureIP(ctx, &rows[i], p, probeHost)
				}
			}
		}()
	}
	for i := range rows {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.TLSOK != b.TLSOK {
			return a.TLSOK
		}
		if a.Speed != b.Speed {
			return a.Speed > b.Speed
		}
		return a.Delay < b.Delay
	})
	return rows, nil
}
