package node

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type VLESS struct {
	Name   string     `json:"name"`
	Uuid   string     `json:"uuid"`
	Server string     `json:"server"`
	Port   int        `json:"port"`
	Query  VLESSQuery `json:"query"`
}
type VLESSQuery struct {
	Security              string   `json:"security"`
	Alpn                  []string `json:"alpn"`
	Sni                   string   `json:"sni"`
	Fp                    string   `json:"fp"`
	Sid                   string   `json:"sid"`
	Pbk                   string   `json:"pbk"`
	Flow                  string   `json:"flow"`
	Encryption            string   `json:"encryption"`
	Type                  string   `json:"type"`
	HeaderType            string   `json:"headerType"`
	Path                  string   `json:"path"`
	Host                  string   `json:"host"`
	ServiceName           string   `json:"serviceName,omitempty"`
	Mode                  string   `json:"mode,omitempty"`
	SupportX25519MLKEM768 *bool    `json:"support-x25519mlkem768,omitempty"`
}

// vless编码
func EncodeVLESSURL(v VLESS) string {
	/*
		base64(username@host:port?encryption=none&security=auto&type=tcp)
	*/
	u := url.URL{
		Scheme: "vless",
		User:   url.User(v.Uuid),
		Host:   net.JoinHostPort(v.Server, strconv.Itoa(v.Port)),
	}
	q := u.Query()
	q.Set("security", v.Query.Security)
	q.Set("alpn", strings.Join(v.Query.Alpn, ","))
	q.Set("sni", v.Query.Sni)
	q.Set("fp", v.Query.Fp)
	q.Set("sid", v.Query.Sid)
	q.Set("pbk", v.Query.Pbk)
	q.Set("flow", v.Query.Flow)
	q.Set("encryption", v.Query.Encryption)
	q.Set("type", v.Query.Type)
	q.Set("headerType", v.Query.HeaderType)
	q.Set("path", v.Query.Path)
	q.Set("host", v.Query.Host)
	q.Set("serviceName", v.Query.ServiceName)
	q.Set("mode", v.Query.Mode)
	if v.Query.SupportX25519MLKEM768 != nil {
		q.Set("support-x25519mlkem768", strconv.FormatBool(*v.Query.SupportX25519MLKEM768))
	}
	u.Fragment = v.Name
	// 检查query是否有空值，有的话删除
	for k, v := range q {
		if v[0] == "" {
			delete(q, k)
			// fmt.Printf("k: %v, v: %v\n", k, v)
		}
	}
	u.RawQuery = q.Encode()
	// 如果没有name则用服务器加端口
	if v.Name == "" {
		u.Fragment = u.Host
	}
	return u.String()
}

// vless解码
func DecodeVLESSURL(s string) (VLESS, error) {
	/*
		base64(username@host:port?encryption=none&security=auto&type=tcp)
	*/
	// 解析base64然后重新url编码
	if !strings.HasPrefix(s, "vless://") {
		return VLESS{}, fmt.Errorf("非 VLESS 协议")
	}
	if !strings.Contains(s, "@") {
		s = "vless://" + Base64Decode(strings.TrimPrefix(s, "vless://"))
	}
	// 解析url
	u, err := url.Parse(s)
	if err != nil {
		return VLESS{}, fmt.Errorf("VLESS URL 无效")
	}
	uuid := u.User.Username()
	hostname := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || hostname == "" || uuid == "" {
		return VLESS{}, fmt.Errorf("invalid VLESS server, port or UUID")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return VLESS{}, fmt.Errorf("VLESS 查询参数无效")
	}
	var supportX25519MLKEM768 *bool
	if raw := q.Get("support-x25519mlkem768"); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return VLESS{}, fmt.Errorf("invalid VLESS support-x25519mlkem768 flag")
		}
		supportX25519MLKEM768 = &value
	}
	alpns := q.Get("alpn")
	alpn := strings.Split(alpns, ",")
	if alpns == "" {
		alpn = nil
	}
	// 如果没有设置name,则使用hostname:port
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	return VLESS{
		Name:   name,
		Uuid:   uuid,
		Server: hostname,
		Port:   port,
		Query: VLESSQuery{
			Security:              q.Get("security"),
			Alpn:                  alpn,
			Sni:                   q.Get("sni"),
			Fp:                    q.Get("fp"),
			Sid:                   q.Get("sid"),
			Pbk:                   q.Get("pbk"),
			Flow:                  q.Get("flow"),
			Encryption:            q.Get("encryption"),
			Type:                  q.Get("type"),
			HeaderType:            q.Get("headerType"),
			Path:                  q.Get("path"),
			Host:                  q.Get("host"),
			ServiceName:           q.Get("serviceName"),
			Mode:                  q.Get("mode"),
			SupportX25519MLKEM768: supportX25519MLKEM768,
		},
	}, nil
}
