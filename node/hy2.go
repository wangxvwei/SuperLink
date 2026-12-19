package node

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type HY2 struct {
	Password     string
	Host         string
	Port         int
	Insecure     int
	Peer         string
	Auth         string
	UpMbps       int
	DownMbps     int
	ALPN         []string
	Name         string
	Sni          string
	Obfs         string
	ObfsPassword string
	PinSHA256    string
}

// 开发者测试 CallHy 调用

// hy2 编码
func EncodeHY2URL(hy2 HY2) string {
	// 如果没有设置 Name，则使用 Host:Port 作为 Fragment
	host := net.JoinHostPort(hy2.Host, strconv.Itoa(hy2.Port))
	if hy2.Name == "" {
		hy2.Name = host
	}
	u := url.URL{
		Scheme:   "hy2",
		User:     url.User(hy2.Password),
		Host:     host,
		Fragment: hy2.Name,
	}
	q := u.Query()
	q.Set("insecure", strconv.Itoa(hy2.Insecure))
	q.Set("peer", hy2.Peer)
	q.Set("auth", hy2.Auth)
	q.Set("upmbps", strconv.Itoa(hy2.UpMbps))
	q.Set("downmbps", strconv.Itoa(hy2.DownMbps))
	q.Set("pinSHA256", hy2.PinSHA256)
	q.Set("sni", hy2.Sni)
	q.Set("alpn", strings.Join(hy2.ALPN, ","))
	q.Set("obfs", hy2.Obfs)
	q.Set("obfs-password", hy2.ObfsPassword)
	// 检查query是否有空值，有的话删除
	for k, v := range q {
		if v[0] == "" {
			delete(q, k)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// hy2 解码
func DecodeHY2URL(s string) (HY2, error) {
	u, err := url.Parse(s)
	if err != nil {
		return HY2{}, fmt.Errorf("HY2 URL 无效")
	}
	if u.Scheme != "hy2" && u.Scheme != "hysteria2" {
		return HY2{}, fmt.Errorf("非 HY2 协议")
	}
	password := u.User.Username()
	if tail, ok := u.User.Password(); ok {
		password += ":" + tail
	}
	server := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if server == "" || err != nil || port < 1 || port > 65535 {
		return HY2{}, fmt.Errorf("HY2 需要有效的主机和 1–65535 之间的端口")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["pinSHA256"]) > 1 {
		return HY2{}, fmt.Errorf("HY2 查询参数无效")
	}
	insecure, _ := strconv.Atoi(q.Get("insecure"))
	upMbps, _ := strconv.Atoi(q.Get("upmbps"))
	downMbps, _ := strconv.Atoi(q.Get("downmbps"))
	alpns := q.Get("alpn")
	alpn := strings.Split(alpns, ",")
	if alpns == "" {
		alpn = nil
	}
	pin := q.Get("pinSHA256")
	if pin != "" {
		pin = strings.ReplaceAll(strings.TrimSpace(pin), ":", "")
		digest, err := hex.DecodeString(pin)
		if err != nil || len(digest) != 32 {
			return HY2{}, fmt.Errorf("invalid HY2 pinSHA256: expected a SHA-256 certificate fingerprint")
		}
		pin = strings.ToLower(pin)
	}
	name := u.Fragment
	// 如果没有设置 Name，则使用 Host:Port 作为 Fragment
	if name == "" {
		name = u.Host
	}
	return HY2{
		Password:     password,
		Host:         server,
		Port:         port,
		Insecure:     insecure,
		Auth:         q.Get("auth"),
		Peer:         q.Get("peer"),
		UpMbps:       upMbps,
		DownMbps:     downMbps,
		ALPN:         alpn,
		Name:         name,
		Sni:          q.Get("sni"),
		Obfs:         q.Get("obfs"),
		ObfsPassword: q.Get("obfs-password"),
		PinSHA256:    pin,
	}, nil
}
