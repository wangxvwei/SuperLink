package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
)

const cdnRecommendationSource = "https://bestcf.pages.dev/uouin/all.txt"

type CDNNetwork struct {
	RecommendationMode string          `json:"recommendationMode,omitempty"`
	Location           string          `json:"location"`
	Province           string          `json:"province"`
	Carrier            string          `json:"carrier"`
	Source             string          `json:"source"`
	SourceUpdatedAt    *time.Time      `json:"sourceUpdatedAt"`
	Warning            string          `json:"warning"`
	Sources            []CDNFeedStatus `json:"sources,omitempty"`
	CandidateCount     int             `json:"candidateCount,omitempty"`
	HistoryWindows     int             `json:"historyWindows,omitempty"`
}

func cdnHTTP(ctx context.Context, address string) ([]byte, error) {
	dialer := net.Dialer{Timeout: 8 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 8 * time.Second}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SuperLink-CDN/"+currentVersion)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("网络请求未完成")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("服务返回 HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 262145))
	if len(data) > 262144 {
		return nil, errors.New("服务返回内容过长")
	}
	return data, err
}

func cdnCarrier(text string) string {
	text = strings.ToLower(text)
	// Do not guess a university/company's carrier from its province.
	if strings.Contains(text, "联通") || strings.Contains(text, "unicom") || strings.Contains(text, "网通") {
		return "CU"
	}
	if strings.Contains(text, "电信") || strings.Contains(text, "telecom") {
		return "CT"
	}
	if strings.Contains(text, "移动") || strings.Contains(text, "mobile") || strings.Contains(text, "铁通") {
		return "CM"
	}
	return ""
}

func lookupCDNNetwork(ctx context.Context, p *CDNProfile) error {
	// Same attribution service as subscription access logs; only the target IP
	// is sent to the provider, never the template's credentials.
	data, err := cdnHTTP(ctx, "https://whois.pconline.com.cn/ipJson.jsp?json=true&ip="+url.QueryEscape(p.SourceIP))
	if err != nil {
		return fmt.Errorf("目标 IP 归属地查询失败：%w", err)
	}
	data, err = simplifiedchinese.GBK.NewDecoder().Bytes(data)
	if err != nil {
		return errors.New("IP 归属地响应编码无效")
	}
	var info struct {
		IP       string `json:"ip"`
		Addr     string `json:"addr"`
		Province string `json:"pro"`
	}
	if err := json.Unmarshal(data, &info); err != nil || info.IP != p.SourceIP || len(info.Addr) > 512 || info.Addr == "" || len(info.Province) > 128 {
		return errors.New("IP 归属地服务返回无效结果")
	}
	p.Network = CDNNetwork{Location: strings.TrimSpace(info.Addr), Province: info.Province, Carrier: p.Carrier}
	if p.Network.Carrier == "" {
		p.Network.Carrier = cdnCarrier(info.Addr)
	}
	if p.Network.Carrier == "" {
		// Ownership names may describe a university instead of its upstream ISP.
		if data, err := cdnHTTP(ctx, "https://api.ipapi.is/?q="+url.QueryEscape(p.SourceIP)); err == nil {
			p.Network.Carrier = cdnASNCarrier(data, p.SourceIP)
		}
	}
	if p.Network.Carrier == "" {
		return errors.New("已识别地区，但无法确认电信/联通/移动；请在运营商选项中手动指定实际线路")
	}
	return nil
}

func cdnASNCarrier(data []byte, ip string) string {
	var info struct {
		IP  string `json:"ip"`
		ASN struct {
			Org  string `json:"org"`
			Name string `json:"name"`
		} `json:"asn"`
	}
	if json.Unmarshal(data, &info) != nil || info.IP != ip {
		return ""
	}
	return cdnCarrier(info.ASN.Org + " " + info.ASN.Name)
}

func cloudflareRanges(ctx context.Context) ([]netip.Prefix, error) {
	data, err := cdnHTTP(ctx, "https://api.cloudflare.com/client/v4/ips")
	if err != nil {
		return nil, fmt.Errorf("Cloudflare 官方地址段查询失败：%w", err)
	}
	var reply struct {
		Success bool `json:"success"`
		Result  struct {
			IPv4 []string `json:"ipv4_cidrs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &reply); err != nil || !reply.Success || len(reply.Result.IPv4) == 0 || len(reply.Result.IPv4) > 64 {
		return nil, errors.New("Cloudflare 官方地址段列表无效")
	}
	ranges := []netip.Prefix{}
	for _, text := range reply.Result.IPv4 {
		prefix, err := netip.ParsePrefix(text)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Bits() > 32 {
			return nil, errors.New("Cloudflare 官方地址段格式无效")
		}
		ranges = append(ranges, prefix.Masked())
	}
	return ranges, nil
}

func inCDNRanges(ip netip.Addr, ranges []netip.Prefix) bool {
	for _, prefix := range ranges {
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
