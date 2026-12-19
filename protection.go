package main

import "slices"

type Policy struct {
	ID, Mode                                    string
	Days, Limit, GapHours, CooldownDays, MinIPs int
}

func (p Policy) valid() bool {
	return (p.Mode == "off" || p.Mode == "observe" || p.Mode == "auto") &&
		p.Days >= 1 && p.Days <= 30 && p.Limit >= 2 && p.Limit <= 10 &&
		p.GapHours >= 1 && p.GapHours <= 24 && (p.Limit-1)*p.GapHours < p.Days*24 &&
		p.CooldownDays >= 1 && p.CooldownDays <= 90 && p.MinIPs >= 3 && p.MinIPs <= 10
}

func (p Policy) effective() Policy {
	if !p.valid() {
		return Policy{ID: p.ID, Mode: "observe", Days: 7, Limit: 3, GapHours: 6, CooldownDays: 7, MinIPs: 3}
	}
	return p
}

type Event struct {
	At             int64
	Action, Reason string
}

type Protection struct {
	Exempt, Review       bool
	Since, Last, ResetAt int64
	Hits                 []int64
	Events               []Event
}

func (g *Protection) restart(now int64) {
	g.Since = now
	g.Last = 0
	g.Hits = nil
}

func (g *Protection) log(now int64, action, reason string) {
	g.Events = append(g.Events, Event{now, action, reason})
	if len(g.Events) > 50 {
		g.Events = g.Events[len(g.Events)-50:]
	}
}

func (u *User) clearDevices() {
	u.Devices = map[string]string{}
	u.Auto = nil
	u.Bound = nil
	u.Links = nil
	u.PanelLinks = nil
	u.Usage = nil
	u.Fetch = nil
	u.Paused = nil
}

func (u *User) secureReset(now int64, reason string) {
	u.Sub = key()
	u.clearDevices()
	g := &u.Protection
	g.restart(now)
	g.ResetAt = now
	g.Review = true
	g.log(now, "已重置", reason)
}

func (v Visit) family() string {
	switch v.Client {
	case "Clash Verge", "Mihomo", "FlClash":
		return "Clash"
	case "客户端":
		return ""
	}
	return v.Client
}

// Count only a new transition on the same link, never a cached warning.
func (u *User) evidence(v Visit, multi bool) string {
	hw := v.Hardware
	hardware := false
	// If the most recent known value is unchanged, do not recount older switches.
	type transition struct {
		last  string
		count int
	}
	step := func(t *transition, previous string) {
		if t.last == "" || previous == "" {
			return
		}
		if t.last != previous {
			t.count++
		} else if t.count == 0 {
			t.last = ""
			return
		}
		t.last = previous
	}
	app, system := transition{last: v.family()}, transition{last: v.OS}
	for i := len(u.History) - 1; i >= 0; i-- {
		old := u.History[i]
		if old.Link != v.Link || old.At <= u.Protection.Since || old.At < v.At-86400 || old.At > v.At {
			continue
		}
		if hw != "" && old.Hardware != "" {
			hardware = old.Hardware != hw
			hw = ""
		}
		step(&app, old.family())
		step(&system, old.OS)
	}
	changed := app.count >= 3 || system.count >= 3
	switch {
	case hardware && changed:
		return "同一链接更换 HWID，且客户端或系统反复切换"
	case hardware && multi:
		return "同一链接更换 HWID，且同一凭据持续出现多个来源 IP"
	case changed && multi:
		return "同一链接反复切换客户端或系统，且同一凭据持续出现多个来源 IP"
	}
	return ""
}

func (g *Protection) expire(p Policy, now int64) {
	g.Hits = slices.DeleteFunc(g.Hits, func(at int64) bool { return at <= now-int64(p.Days)*86400 })
}

func (u *User) assess(p Policy, v Visit, multi bool) bool {
	g := &u.Protection
	if u.Name == "demo" || g.Exempt || p.Mode == "off" || !p.valid() || v.At <= g.Since {
		return false
	}
	reason := u.evidence(v, multi)
	if reason == "" {
		return false
	}
	now := v.At
	if now < g.Last {
		return false
	}
	last := g.Last
	g.Last = now
	if last != 0 && now-last < int64(p.GapHours)*3600 {
		return false
	}
	g.expire(p, now)
	g.Hits = append(g.Hits, now)
	action := "需关注"
	if len(g.Hits) >= p.Limit {
		switch {
		case g.Review:
			action = "等待管理员复核"
		case g.ResetAt != 0 && now-g.ResetAt < int64(p.CooldownDays)*86400:
			action = "冷却期内，仅记录"
		case p.Mode == "observe":
			action = "观察达标，未重置"
		case p.Mode == "auto":
			u.secureReset(now, "自动处理 · "+reason)
			return true
		}
	}
	g.log(now, action, reason)
	return false
}
