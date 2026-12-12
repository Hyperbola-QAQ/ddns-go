package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jeessy2/ddns-go/v6/config"
	"github.com/jeessy2/ddns-go/v6/util"
)

const zonesAPI = "https://api.cloudflare.com/client/v4/zones"

// Cloudflare Cloudflare实现
type Cloudflare struct {
	DNS        config.DNS
	Domains    config.Domains
	TTL        int
	httpClient *http.Client
	ctx        context.Context
}

// CloudflareZonesResp cloudflare zones返回结果
type CloudflareZonesResp struct {
	CloudflareStatus
	Result []struct {
		ID     string
		Name   string
		Status string
		Paused bool
	}
}

// CloudflareRecordsResp records
type CloudflareRecordsResp struct {
	CloudflareStatus
	Result []CloudflareRecord
}

// CloudflareRecord 记录实体
type CloudflareRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
	Comment string `json:"comment"`
}

// CloudflareStatus 公共状态
type CloudflareStatus struct {
	Success  bool
	Messages []string
}

// Init 初始化
func (cf *Cloudflare) Init(dnsConf *config.DnsConfig, ipv4cache *util.IpCache, ipv6cache *util.IpCache) {
	cf.initClient(dnsConf)
	cf.Domains = config.Domains{Ipv4Cache: ipv4cache, Ipv6Cache: ipv6cache}
	cf.Domains.GetNewIp(dnsConf)
}

func (cf *Cloudflare) initClient(dnsConf *config.DnsConfig) {
	cf.DNS = dnsConf.DNS
	if dnsConf.TTL == "" {
		// 默认1 auto ttl
		cf.TTL = 1
	} else {
		ttl, err := strconv.Atoi(dnsConf.TTL)
		if err != nil {
			cf.TTL = 1
		} else {
			cf.TTL = ttl
		}
	}
	// Attach the batch context to the request itself so Client.Timeout still
	// bounds each attempt, including while waiting for response headers.
	cf.ctx = dnsConf.RequestContext
	if cf.ctx == nil {
		cf.ctx = context.Background()
	}
	cf.httpClient = util.CreateHTTPClientWithInterface(dnsConf.HttpInterface)
}

// AddUpdateDomainRecords 添加或更新IPv4/IPv6记录
func (cf *Cloudflare) AddUpdateDomainRecords() config.Domains {
	cf.updateBatch([]config.Domains{cf.Domains})
	return cf.Domains
}

// Each cluster job has its own addresses and cache. Only the Cloudflare
// client and zone lookups are shared across a single configuration's jobs.
func (cf *Cloudflare) updateCluster(configs []config.DnsConfig) ([]config.Domains, time.Time) {
	batch := make([]config.Domains, len(configs))
	for i := range configs {
		batch[i] = config.Domains{Ipv4Cache: &util.IpCache{}, Ipv6Cache: &util.IpCache{}}
		batch[i].GetNewIp(&configs[i])
	}
	return batch, cf.updateBatch(batch)
}

type cloudflareTarget struct {
	domain         *config.Domain
	recordType, ip string
}

// One call owns one configuration, HTTP client and set of zone lookups.
// Coalesce even in-flight zone requests so an outage costs at most three
// attempts per zone, regardless of how many records depend on it.
func (cf *Cloudflare) updateBatch(batch []config.Domains) time.Time {
	zones := map[string][]cloudflareTarget{}
	var names []string
	for i := range batch {
		for _, typ := range []string{"A", "AAAA"} {
			ip, domains := batch[i].GetNewIpResult(typ)
			if ip == "" {
				continue
			}
			for _, domain := range domains {
				name := strings.ToLower(domain.DomainName)
				if _, ok := zones[name]; !ok {
					names = append(names, name)
				}
				// Pending queries (including ones canceled before dispatch) must
				// never be acknowledged as successful.
				domain.UpdateStatus = config.UpdatedFailed
				zones[name] = append(zones[name], cloudflareTarget{domain, typ, ip})
			}
		}
	}

	var queries cloudflareQueries
	for _, name := range names {
		queries.add(func() error {
			result, err := cf.getZones(zones[name][0].domain)
			if err != nil {
				return err
			}
			if !result.Success || len(result.Result) == 0 || result.Result[0].ID == "" {
				return fmt.Errorf("在DNS服务商中未找到根域名: %s", name)
			}
			zoneID := result.Result[0].ID
			for _, target := range zones[name] {
				queries.add(func() error { return cf.updateRecord(zoneID, target) })
			}
			return nil
		})
	}
	return queries.run(cf.ctx)
}

func (cf *Cloudflare) updateRecord(zoneID string, target cloudflareTarget) error {
	domain, recordType, ipAddr := target.domain, target.recordType, target.ip
	params := url.Values{}
	params.Set("type", recordType)
	// The name of DNS records in Cloudflare API expects Punycode.
	//
	// See: cloudflare/cloudflare-go#690
	params.Set("name", domain.ToASCII())
	params.Set("per_page", "50")
	// Add a comment only if it exists
	if c := domain.GetCustomParams().Get("comment"); c != "" {
		params.Set("comment", c)
	}

	var records CloudflareRecordsResp
	// getDomains 最多更新前50条
	err := cf.request(
		"GET",
		fmt.Sprintf(zonesAPI+"/%s/dns_records?%s", zoneID, params.Encode()),
		nil,
		&records,
	)

	if err != nil {
		return err
	}

	if !records.Success {
		return errors.New(strings.Join(records.Messages, ", "))
	}

	// A write may have reached Cloudflare even when its response was lost.
	// Only a fresh reconciliation may attempt another write.
	domain.UpdateStatus = config.UpdatedNothing
	if len(records.Result) > 0 {
		// 更新
		cf.modify(records, zoneID, domain, ipAddr)
	} else {
		// 新增
		cf.create(zoneID, domain, recordType, ipAddr)
	}
	return nil
}

// 创建
func (cf *Cloudflare) create(zoneID string, domain *config.Domain, recordType string, ipAddr string) {
	record := &CloudflareRecord{
		Type:    recordType,
		Name:    domain.ToASCII(),
		Content: ipAddr,
		Proxied: false,
		TTL:     cf.TTL,
		Comment: domain.GetCustomParams().Get("comment"),
	}
	record.Proxied = domain.GetCustomParams().Get("proxied") == "true"
	var status CloudflareStatus
	err := cf.request(
		"POST",
		fmt.Sprintf(zonesAPI+"/%s/dns_records", zoneID),
		record,
		&status,
	)

	if err != nil {
		util.Log("新增域名解析 %s 失败! 异常信息: %s", domain, err)
		domain.UpdateStatus = config.UpdatedFailed
		return
	}

	if status.Success {
		util.Log("新增域名解析 %s 成功! IP: %s", domain, ipAddr)
		domain.UpdateStatus = config.UpdatedSuccess
	} else {
		util.Log("新增域名解析 %s 失败! 异常信息: %s", domain, strings.Join(status.Messages, ", "))
		domain.UpdateStatus = config.UpdatedFailed
	}
}

// 修改
func (cf *Cloudflare) modify(result CloudflareRecordsResp, zoneID string, domain *config.Domain, ipAddr string) {
	customParams := domain.GetCustomParams()
	manageProxied := customParams.Has("proxied")
	desiredProxied := customParams.Get("proxied") == "true"

	for _, record := range result.Result {
		ipChanged := record.Content != ipAddr
		proxiedChanged := manageProxied && record.Proxied != desiredProxied

		// 相同不修改
		if !ipChanged && !proxiedChanged {
			util.Log("DNS 记录没有变化, 域名 %s", domain)
			continue
		}

		if proxiedChanged {
			util.Log(
				"Cloudflare 代理状态发生变化: %v -> %v! 域名 %s",
				record.Proxied,
				desiredProxied,
				domain,
			)
		}

		var status CloudflareStatus

		record.Content = ipAddr
		record.TTL = cf.TTL
		if manageProxied {
			record.Proxied = desiredProxied
		}

		err := cf.request(
			"PUT",
			fmt.Sprintf(zonesAPI+"/%s/dns_records/%s", zoneID, record.ID),
			record,
			&status,
		)

		if err != nil {
			util.Log("更新域名解析 %s 失败! 异常信息: %s", domain, err)
			domain.UpdateStatus = config.UpdatedFailed
			return
		}

		if status.Success {
			util.Log("更新域名解析 %s 成功! IP: %s", domain, ipAddr)
			domain.UpdateStatus = config.UpdatedSuccess
		} else {
			util.Log("更新域名解析 %s 失败! 异常信息: %s", domain, strings.Join(status.Messages, ", "))
			domain.UpdateStatus = config.UpdatedFailed
		}
	}
}

// 获得域名记录列表
func (cf *Cloudflare) getZones(domain *config.Domain) (result CloudflareZonesResp, err error) {
	params := url.Values{}
	params.Set("name", domain.DomainName)
	params.Set("status", "active")
	params.Set("per_page", "50")

	err = cf.request(
		"GET",
		fmt.Sprintf(zonesAPI+"?%s", params.Encode()),
		nil,
		&result,
	)

	return
}

// request 统一请求接口
func (cf *Cloudflare) request(method string, url string, data interface{}, result interface{}) (err error) {
	jsonStr := make([]byte, 0)
	if data != nil {
		jsonStr, _ = json.Marshal(data)
	}
	ctx := cf.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(
		ctx,
		method,
		url,
		bytes.NewBuffer(jsonStr),
	)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+cf.DNS.Secret)
	req.Header.Set("Content-Type", "application/json")

	client := cf.httpClient
	resp, err := client.Do(req)
	err = util.GetHTTPResponse(resp, err, result)
	if err != nil && method == http.MethodGet && ctx.Err() == nil {
		return classifyCloudflareGET(resp, err)
	}

	return
}
