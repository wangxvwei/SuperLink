package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

// Each profile generates copies of the requesting device's own XHTTP link.
type CDNProfile struct {
	Name, Carrier, SourceIP, RecommendationMode string
	IPs, PinnedIPs                              []string
	Count, Hours                                int
	MaxDelay, MaxLoss, MinSpeed                 float64
	Network                                     CDNNetwork `json:",omitempty"`
}
type cdnStore struct {
	Profiles []CDNProfile
	Active   string
	Updated  int64
	Message  string
	Version  int64
}
type cdnJob struct {
	Running       bool
	Name, Message string
	Results       []CDNResult
	Network       CDNNetwork
	cancel        context.CancelFunc
}

var pools cdnStore
var job cdnJob

const cdnPath = "cdn-pools.json"

func writeCDNFile(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if e = os.WriteFile(path+".new", b, 0600); e != nil {
		return e
	}
	return os.Rename(path+".new", path)
}
func (s cdnStore) find(name string) int {
	return slices.IndexFunc(s.Profiles, func(p CDNProfile) bool { return p.Name == name })
}
func (s cdnStore) active() CDNProfile {
	if i := s.find(s.Active); i >= 0 {
		return s.Profiles[i]
	}
	return CDNProfile{}
}
func (s cdnStore) ips() []string {
	p := s.active()
	return p.IPs[:min(len(p.IPs), max(p.Count, 0))]
}
func defaults(edge int) cdnStore {
	ips := []string{"162.159.160.43", "172.64.79.60", "104.17.155.100", "162.159.160.48", "104.17.142.168"}
	if edge == 2 {
		ips[1], ips[2] = ips[2], ips[1]
	}
	p := CDNProfile{Name: "默认线路", IPs: ips, Count: 5, RecommendationMode: "manual", MaxDelay: 1200, MaxLoss: 0.34}
	return cdnStore{Profiles: []CDNProfile{p}, Active: p.Name, Updated: time.Now().Unix()}
}
func loadPools(edge int) error {
	data, e := os.ReadFile(cdnPath)
	if os.IsNotExist(e) {
		pools = defaults(edge)
		return nil
	}
	if e != nil {
		return e
	}
	var s cdnStore
	if e = json.Unmarshal(data, &s); e != nil {
		return e
	}
	for i := range s.Profiles {
		if e := s.Profiles[i].validate(true); e != nil {
			return e
		}
		if s.find(s.Profiles[i].Name) != i {
			return errors.New("duplicate profile name")
		}
	}
	if s.find(s.Active) < 0 {
		return errors.New("invalid active profile")
	}
	pools = s
	return nil
}
func (p *CDNProfile) validate(save bool) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 96 || strings.ContainsAny(p.Name, "\r\n") {
		return errors.New("请填写方案名称，最多 32 个汉字")
	}
	if p.Count < 0 || p.Count > 50 || len(p.IPs) > 256 || len(p.PinnedIPs) > 50 {
		return errors.New("节点数为 0–50，每个方案最多 256 个候选 IP")
	}
	if p.Hours < 0 || p.Hours > 720 || p.MaxDelay < 0 || p.MaxDelay > 10000 || p.MaxLoss < 0 || p.MaxLoss > 1 || p.MinSpeed < 0 || p.MinSpeed > 10000 {
		return errors.New("检查更新周期或测速阈值")
	}
	if !slices.Contains([]string{"", "CU", "CT", "CM"}, p.Carrier) || !slices.Contains([]string{"manual", "mixed", "single"}, p.RecommendationMode) {
		return errors.New("运营商或来源无效")
	}
	if p.SourceIP != "" {
		ip, e := PublicCDNIP(p.SourceIP)
		if e != nil || !netip.MustParseAddr(ip).Is4() {
			return errors.New("目标地区请填公网 IPv4")
		}
		p.SourceIP = ip
	}
	if p.RecommendationMode != "manual" && p.SourceIP == "" && p.Carrier == "" {
		return errors.New("推荐模式请选择运营商，或者输入目标公网 IP")
	}
	p.Network = CDNNetwork{}
	pins := uniqueIPs(nil, p.PinnedIPs)
	list := uniqueIPs(slices.Clone(pins), p.IPs)
	for _, ip := range list {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() || !inCDNRanges(a, cfRanges) {
			return fmt.Errorf("请使用 Cloudflare 公网 IPv4，检查 %s", ip)
		}
	}
	if len(list) > 256 || len(pins) > p.Count || save && len(list) < p.Count {
		return errors.New("请补足不重复的候选 IP，保留数不能超过下发数")
	}
	p.PinnedIPs, p.IPs = pins, list
	return nil
}
func uniqueIPs(list, more []string) []string {
	for _, ip := range more {
		if !slices.Contains(list, ip) {
			list = append(list, ip)
		}
	}
	return list
}
func persistPools(s cdnStore) error {
	s.Version++
	if err := writeCDNFile(cdnPath, s); err != nil {
		return err
	}
	pools = s
	return nil
}
func cdnAPI(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Action, Original string
		Profile          CDNProfile
		Version          int64
	}
	fail := func(msg string) { http.Error(w, msg, 400) }
	if r.Method != "POST" || !isJSON(r) || decodeJSON(w, r, 32768, &q) != nil {
		fail("请求无效")
		return
	}
	lock.Lock()
	defer lock.Unlock()
	if !requireAdmin(w, r) {
		return
	}
	s := pools
	p := q.Profile
	if q.Action != "state" && q.Action != "cancel" && q.Version != s.Version {
		w.Header().Set("X-CDN-Conflict", "1")
		fail("方案已更新，请刷新后再试")
		return
	}
	switch q.Action {
	case "state":
	case "cancel":
		if job.Running {
			job.cancel()
		}
	case "run", "save", "apply", "delete":
		if job.Running {
			fail("请先停止正在运行的任务")
			return
		}
		i := s.find(q.Original)
		s.Profiles = slices.Clone(s.Profiles)
		if q.Action == "delete" {
			if i < 0 || q.Original == s.Active {
				fail("不能删除生效中的方案")
				return
			}
			s.Profiles = slices.Delete(s.Profiles, i, i+1)
		} else {
			if e := p.validate(q.Action != "run"); e != nil {
				fail(e.Error())
				return
			}
			if q.Action == "run" {
				startCDN(p, false)
				break
			}
			if j := s.find(p.Name); j >= 0 && j != i {
				fail("方案名称已存在")
				return
			}
			if q.Original != "" && i < 0 {
				fail("方案不存在")
				return
			}
			if i < 0 {
				if len(s.Profiles) >= 40 {
					fail("最多保存 40 个方案")
					return
				}
				s.Profiles = append(s.Profiles, p)
			} else {
				s.Profiles[i] = p
			}
			if q.Action == "apply" || s.Active == q.Original {
				s.Active = p.Name
				s.Updated = time.Now().Unix()
				s.Message = "已保存，更新订阅后生效"
			}
		}
		if persistPools(s) != nil {
			fail("方案保存失败")
			return
		}
	default:
		fail("未知操作")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"Store": pools, "Job": job})
}

func startCDN(p CDNProfile, scheduled bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	job = cdnJob{Running: true, Name: p.Name, Message: "正在优选", cancel: cancel}
	go func() {
		defer cancel()
		rows, e := candidates(ctx, &p, scheduled)
		lock.Lock()
		defer lock.Unlock()
		if ctx.Err() != nil {
			e = errors.New("已停止或超时，原方案保留")
		}
		job = cdnJob{Name: p.Name, Results: rows, Network: p.Network, Message: fmt.Sprintf("获得 %d 个候选地址", len(rows))}
		if e != nil {
			job.Message = e.Error()
		}
		if !scheduled {
			return
		}
		s := pools
		s.Updated = time.Now().Unix()
		i := s.find(s.Active)
		if i < 0 || s.Active != p.Name {
			job.Message = "生效方案已变更，保留现有配置"
			return
		}
		s.Profiles = slices.Clone(s.Profiles)
		cur := s.Profiles[i]
		cur.PinnedIPs = uniqueIPs(nil, cur.PinnedIPs)
		if len(cur.PinnedIPs) > cur.Count {
			job.Message = "固定保留数超过下发数，保留现有配置"
			return
		}
		ips := slices.Clone(cur.PinnedIPs)
		for _, row := range rows {
			if row.TLSOK && !slices.Contains(ips, row.IP) {
				ips = append(ips, row.IP)
			}
		}
		if e == nil && len(ips) >= cur.Count {
			ips = uniqueIPs(ips, cur.IPs)
			cur.IPs = ips[:min(len(ips), 256)]
			s.Profiles[i] = cur
			job.Message = "定时优选已完成"
		} else if e == nil {
			job.Message = "合格 IP 不足，保留上次方案"
		}
		s.Message = job.Message
		if persistPools(s) != nil {
			job.Message = "定时优选保存失败"
		}
	}()
}
func scheduleCDN() {
	for range time.Tick(time.Minute) {
		lock.Lock()
		p := pools.active()
		if !job.Running && p.Count > 0 && p.Hours > 0 && time.Now().Unix()-pools.Updated >= int64(p.Hours)*3600 {
			startCDN(p, true)
		}
		lock.Unlock()
	}
}
