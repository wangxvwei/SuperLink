package node

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
)

type Vmess struct {
	Add  string      `json:"add,omitempty"` // 服务器地址
	Aid  interface{} `json:"aid,omitempty"`
	Alpn string      `json:"alpn,omitempty"`
	Fp   string      `json:"fp,omitempty"`
	Host string      `json:"host,omitempty"`
	Id   string      `json:"id,omitempty"`
	Net  string      `json:"net,omitempty"`
	Path string      `json:"path,omitempty"`
	Port interface{} `json:"port,omitempty"`
	Ps   string      `json:"ps,omitempty"`
	Scy  string      `json:"scy,omitempty"`
	Sni  string      `json:"sni,omitempty"`
	Tls  string      `json:"tls,omitempty"`
	Type string      `json:"type,omitempty"`
	V    string      `json:"v,omitempty"`
}

// 开发者测试

// vmess 编码
func EncodeVmessURL(v Vmess) string {
	// 如果备注为空，则使用服务器地址+端口
	if v.Ps == "" {
		v.Ps = fmt.Sprintf("%s:%v", v.Add, v.Port)
	}
	// 如果版本为空，则默认为2
	if v.V == "" {
		v.V = "2"
	}
	param, _ := json.Marshal(v)
	return "vmess://" + Base64Encode(string(param))
}

// vmess 解码
func DecodeVMESSURL(s string) (Vmess, error) {
	if !strings.HasPrefix(s, "vmess://") {
		return Vmess{}, fmt.Errorf("非vmess协议:%s", s)
	}
	param := strings.TrimPrefix(s, "vmess://")
	param = Base64Decode(strings.TrimSpace(param))
	// fmt.Println(param)
	var vmess Vmess
	err := json.Unmarshal([]byte(param), &vmess)
	if err != nil {
		log.Println(err)
		return Vmess{}, fmt.Errorf("json格式化失败:%s", param)
	}
	if vmess.Scy == "" {
		vmess.Scy = "auto"
	}
	port, err := convertToInt(vmess.Port)
	if err != nil || port < 1 || port > 65535 || vmess.Add == "" || vmess.Id == "" {
		return Vmess{}, fmt.Errorf("invalid VMess server, port or UUID")
	}
	if vmess.Aid == nil {
		vmess.Aid = 0
	}
	// 如果备注为空，则使用服务器地址+端口
	if vmess.Ps == "" {
		vmess.Ps = fmt.Sprintf("%s:%d", vmess.Add, port)
	}
	if CheckEnvironment() {
		fmt.Println("服务器地址", vmess.Add)
		fmt.Println("端口", vmess.Port)
		fmt.Println("path", vmess.Path)
		fmt.Println("uuid", vmess.Id)
		fmt.Println("alterId", vmess.Aid)
		fmt.Println("cipher", vmess.Scy)
		fmt.Println("client-fingerprint", vmess.Fp)
		fmt.Println("network", vmess.Net)
		fmt.Println("tls", vmess.Tls)
		fmt.Println("备注", vmess.Ps)
	}
	return vmess, nil
}
