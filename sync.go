package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/wangxvwei/SuperLink/node"
	"os"
	"strings"
)

func identifier(t string) string { return fmt.Sprintf("%.12x", sha256.Sum256([]byte(t))) }

func readDB() (DB, error) {
	var d DB
	b, e := os.ReadFile("state.json")
	if e == nil {
		e = json.Unmarshal(b, &d)
	}
	if e == nil {
		e = d.validateUsers()
	}
	return d, e
}

func (d DB) validateUsers() error {
	if d.Users == nil {
		return fmt.Errorf("账号列表缺失")
	}
	ids, subs, legacy := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for name, u := range d.Users {
		if name == "" || name == "admin" || u == nil || u.Name != "" && u.Name != name {
			return fmt.Errorf("账号数据不完整或用户名不一致")
		}
		// Legacy records may carry the username only as the map key.
		if u.Name == "" {
			u.Name = name
		}
		if name == "demo" {
			continue
		}
		id := u.syncID()
		if ids[id] {
			return fmt.Errorf("账号同步标识重复")
		}
		ids[id] = true
		// Only 48-byte tokens are accepted by /s/ and the legacy /sub/ handler.
		if len(u.Sub) == 48 {
			if subs[u.Sub] {
				return fmt.Errorf("个人订阅地址重复")
			}
			subs[u.Sub] = true
		}
		for token, label := range u.Devices {
			if len(token) != 48 || label == "" || u.Auto[token] {
				continue
			}
			if legacy[token] {
				return fmt.Errorf("旧设备订阅地址重复")
			}
			legacy[token] = true
		}
	}
	return nil
}
func (u *User) syncID() string {
	if u.SyncID != "" {
		return u.SyncID
	}
	return identifier(u.Name)
}

func retiredXHTTP(host string, port int) bool {
	return legacyHost != "" && host == legacyHost && (port == 2053 || port == 8443)
}

func retiredLink(v string) bool {
	if !strings.HasPrefix(v, "vless://") || strings.Contains(v, "@") && !strings.Contains(v, "@"+legacyHost+":") {
		return false
	}
	n, err := node.DecodeVLESSURL(v)
	return err == nil && n.Query.Type == "xhttp" && retiredXHTTP(n.Server, n.Port)
}

func links(u User, t string, ips []string) []string {
	var a []string
	for _, v := range u.deviceLinks(t) {
		// Older cached subscriptions may still include the retired direct endpoints.
		if v == "" || retiredLink(v) {
			continue
		}
		a = append(a, v)
		if u.Plan.CDN && len(ips) > 0 && strings.HasPrefix(v, "vless://") {
			tpl, e := node.ParseCDNTemplate(v)
			if e == nil && tpl.Transport == "xhttp" && tpl.Port == 443 && knownCDN(tpl.Host) {
				for i, ip := range ips {
					extra, _ := tpl.WithIP(ip, fmt.Sprintf("%s-CDN-%d", tpl.Name, i+1))
					a = append(a, extra)
				}
			}
		}
	}
	return a
}
