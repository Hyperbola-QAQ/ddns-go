package dns

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jeessy2/ddns-go/v6/audit"
	"github.com/jeessy2/ddns-go/v6/cluster"
	"github.com/jeessy2/ddns-go/v6/config"
	"github.com/jeessy2/ddns-go/v6/util"
)

var previousUpdates = map[string]string{} // guarded by updateMu; last successful local application

func runCluster(c config.Config, d config.DnsConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	p := d.Cluster
	if err := c.ValidateCluster(); err != nil {
		return err
	}
	alive := cluster.Alive(ctx, c, p)
	lease, err := cluster.Acquire(ctx, c, alive, "dns/"+p.Group)
	if errors.Is(err, cluster.ErrBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lease.Release()
	path := util.GetConfigFilePath() + ".cluster-state.json"
	states, err := cluster.LoadState(path)
	if err != nil {
		return err
	}
	state := states[p.Group]
	if state == nil {
		state = &cluster.State{}
		states[p.Group] = state
	}
	layout := cluster.LayoutHash(c, d)
	layoutChanged := state.LayoutHash != layout
	if layoutChanged {
		oldPrefix, e := netip.ParsePrefix(state.Prefix)
		if e != nil || oldPrefix.Bits() != p.PrefixLength {
			state.Prefix = ""
			state.PrefixAt = time.Time{}
			state.Retired = nil
		}
		state.LastKey = ""
		state.Pending = nil
		state.PendingPrefix = ""
		state.Retry = nil
		state.Completed = nil
		state.RetryAfter = time.Time{}
		state.LayoutHash = layout
	}
	// Read the newest completed or pending state while holding the execution claim.
	for _, n := range alive {
		if n.ID == c.Cluster.LocalID {
			continue
		}
		var remote cluster.State
		if cluster.Call(ctx, n, c.Cluster.LocalID, "GET", "/cluster/state?group="+url.QueryEscape(p.Group), nil, &remote) == nil && remote.Version.Newer(state.Version) && remote.LayoutHash == layout {
			state = &remote
			layoutChanged = false
		}
	}
	if state.Addresses == nil {
		state.Addresses = map[string]string{}
	}
	if state.Reports == nil {
		state.Reports = map[string]string{}
	}
	saved := false
	persist := func() error {
		state.Version.Counter++
		state.Version.Node = c.Cluster.LocalID
		err := cluster.SaveGroup(path, p.Group, state)
		saved = err == nil
		return err
	}
	defer func() {
		if !saved {
			return
		}
		for _, n := range alive {
			if n.ID == c.Cluster.LocalID {
				continue
			}
			var result any
			push, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := cluster.Call(push, n, c.Cluster.LocalID, "POST", "/cluster/state", struct {
				Group  string
				Ticket string
				State  *cluster.State
			}{p.Group, lease.Claim.Ticket, state}, &result)
			cancel()
			if err != nil {
				util.Log("节点 %s 的运行状态将在下次任务时重试同步", n.ID)
			}
		}
	}()
	// Refresh host bits before constructing any work, including retries.
	// A failed or empty report leaves the last valid address available offline.
	reports := map[string]config.ResolvedIP{}
	for _, n := range alive {
		ip, e := cluster.ReadIP(ctx, c, d, n)
		if e != nil {
			continue
		}
		reports[n.ID] = ip
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now().UTC()
	prefix, err := refreshClusterAddresses(state, p, reports, now)
	if err != nil {
		return err
	}
	if now.Before(state.RetryAfter) {
		return persist()
	}
	state.RetryAfter = time.Time{}
	change := prefix != "" && (prefix != state.Prefix || layoutChanged || state.PendingPrefix != "")
	var plan []cluster.Job
	if change {
		plan, err = prefixJobs(c, d, state, prefix)
		if err != nil {
			return err
		}
	}

	// A candidate prefix is used to compute the desired addresses, but is
	// committed only after all of its AAAA targets have succeeded.
	desired := *state
	desired.Prefix = prefix
	ordinary, err := normalJobs(c, d, &desired, reports, alive)
	if err != nil {
		return err
	}
	identity := clusterPlan{layout, c.Cluster.Version, len(d.Networks) > 0}
	key := identity.key(ordinary)
	age := now.Sub(state.LastAt)
	if !change && len(state.Retry) == 0 && (len(ordinary) == 0 || (state.LastKey == key && age >= 0 && age < time.Minute)) {
		return persist()
	}
	for _, job := range ordinary {
		if change && identity.networks && job.IPv6 != "" {
			continue
		}
		plan = append(plan, job)
	}

	jobs := identity.unfinished(state, plan)
	if change {
		if state.PendingPrefix != prefix {
			audit.Record(audit.Event{Actor: "scheduler", Host: c.Cluster.LocalID, Operation: "ipv6.prefix", Config: d.DisplayName(), Before: state.Prefix, After: prefix, Result: "pending"})
		}
		state.PendingPrefix = prefix
	}
	// A temporarily unavailable source cannot complete an ordinary retry.
	// Keep it pending until we can reconstruct it with a fresh address.
	var waiting []cluster.Job
	if identity.networks {
		for _, j := range state.Retry {
			ip := reports[j.NodeID]
			if !j.CustomSuffix && ((j.IPv4 != "" && ip.IPv4 == "") || (!change && j.IPv6 != "" && ip.IPv6 == "")) {
				waiting = append(waiting, j)
			}
		}
	}
	setUnfinished(state, jobs, waiting)
	if err := persist(); err != nil {
		return err
	}
	var result clusterResult
	if len(jobs) > 0 {
		if len(state.Pending) > 0 {
			cluster.Alive(ctx, c, p)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !lease.Valid() {
			return errors.New("本机执行权已过期")
		}
		audit.Record(audit.Event{Actor: "scheduler", Host: c.Cluster.LocalID, Operation: "node.select", Config: d.DisplayName(), Node: c.Cluster.LocalID, After: c.Cluster.LocalID, Result: "local execution"})
		result, err = executeCluster(ctx, c, d, cluster.UpdateRequest{Group: p.Group, Jobs: jobs, LayoutHash: layout}, c.Cluster.LocalID)
		if err != nil {
			return err
		}
		state.RetryAfter = result.retryAfter
		setUnfinished(state, result.failed, waiting)
		if len(result.failed) > 0 || len(waiting) > 0 {
			for _, job := range result.succeeded {
				state.Completed = append(state.Completed, identity.key([]cluster.Job{job}))
			}
		}
	}
	if change && len(state.Pending) == 0 {
		state.CommitPrefix(prefix, p.CooldownSeconds, time.Now().UTC())
		state.PendingPrefix = ""
	}
	if left := len(state.Pending) + len(state.Retry); left > 0 {
		if err := persist(); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := result.providerError(); err != nil {
			return err
		}
		return fmt.Errorf("指定 IP 来源节点不可用，%d 项待重试", left)
	}
	state.Completed = nil
	state.LastKey = key
	state.LastAt = time.Now().UTC()
	return persist()
}

func refreshClusterAddresses(state *cluster.State, p config.ClusterPolicy, reports map[string]config.ResolvedIP, now time.Time) (string, error) {
	// A partially applied first batch already established one known prefix.
	candidate := *state
	if candidate.Prefix == "" {
		candidate.Prefix = state.PendingPrefix
	}
	prefix, err := candidate.CandidatePrefix(reports, p.PrefixLength, now)
	if err != nil {
		return "", err
	}
	for _, id := range p.IDs() {
		ip := reports[id]
		if ip.IPv6 == "" {
			// Keep a partially published prefix if its source is offline.
			// Fresh reports from all sources can supersede it, even on rollback.
			if state.PendingPrefix != "" && prefix == state.Prefix {
				last, _ := cluster.Prefix(state.Reports[id], p.PrefixLength)
				if last == state.PendingPrefix {
					prefix = last
				}
			}
			continue
		}
		state.Reports[id] = ip.IPv6
		network, _ := cluster.Prefix(ip.IPv6, p.PrefixLength)
		if now.Before(state.Retired[network]) && state.Addresses[id] != "" {
			// A delayed report must not roll back host bits either.
			ip.IPv6 = state.Addresses[id]
			reports[id] = ip
		} else {
			state.Addresses[id] = ip.IPv6
		}
	}
	return prefix, nil
}

func setUnfinished(state *cluster.State, jobs, waiting []cluster.Job) {
	state.Pending = nil
	state.Retry = waiting
	for _, job := range jobs {
		if job.Batch {
			state.Pending = append(state.Pending, job)
		} else {
			state.Retry = append(state.Retry, job)
		}
	}
}

type clusterPlan struct {
	layout   string
	version  config.SyncVersion
	networks bool
}

// Reconstruct jobs locally instead of replaying addresses supplied by a
// peer. Calculate per-record hashes only during recovery from a failed run.
func (p clusterPlan) unfinished(state *cluster.State, plan []cluster.Job) []cluster.Job {
	if len(state.Completed) == 0 {
		return plan
	}
	done := make(map[string]bool, len(state.Completed))
	for _, key := range state.Completed {
		done[key] = true
	}
	state.Completed = nil
	var jobs []cluster.Job
	for _, j := range plan {
		key := p.key([]cluster.Job{j})
		if done[key] {
			state.Completed = append(state.Completed, key)
		} else {
			jobs = append(jobs, j)
		}
	}
	return jobs
}

// The layout binds each node, group and domain index to a DNS target. A
// custom suffix's executor (or a legacy IP source) is not part of that target.
func (p clusterPlan) key(jobs []cluster.Job) string {
	targets := make([]cluster.Job, len(jobs))
	for i, j := range jobs {
		if j.CustomSuffix || (!p.networks && !j.Batch) {
			j.NodeID = ""
		}
		if p.networks {
			j.Batch = false
		}
		targets[i] = j
	}
	b, _ := json.Marshal(struct {
		Layout  string
		Version config.SyncVersion
		Targets []cluster.Job
	}{p.layout, p.version, targets})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func prefixJobs(c config.Config, d config.DnsConfig, s *cluster.State, prefix string) ([]cluster.Job, error) {
	var jobs []cluster.Job
	for _, id := range d.Cluster.IDs() {
		n, _ := c.Node(id)
		if len(d.Networks) > 0 {
			network, ok := d.NetworkWithSuffix(id)
			if !ok || !network.Ipv6.Enable || !hasDomains(network.Ipv6.Domains) {
				continue
			}
			ip := s.Addresses[id]
			if ip == "" && strings.TrimSpace(network.Suffixes) == "" {
				return nil, fmt.Errorf("节点 %s 尚无可用 IPv6 后缀", id)
			}
			next, err := networkJobs(network, config.ResolvedIP{IPv6: ip}, prefix, true)
			if err != nil {
				return nil, err
			}
			jobs = append(jobs, next...)
		} else {
			suffix := n.Suffix
			if suffix == "" {
				suffix = s.Addresses[id]
			}
			if strings.TrimSpace(n.IPv6Domains) == "" {
				continue
			}
			if suffix == "" {
				return nil, fmt.Errorf("节点 %s 尚无 IPv6 后缀", id)
			}
			address, err := cluster.Compose(prefix, suffix)
			if err != nil {
				return nil, err
			}
			for i := range util.SplitLines(n.IPv6Domains) {
				jobs = append(jobs, cluster.Job{NodeID: id, IPv6: address, Batch: true, IPv6Index: &i})
			}
		}
	}
	extra, err := customSuffixJobs(c, d, prefix, true)
	if err != nil {
		return nil, err
	}
	jobs = append(jobs, extra...)
	return jobs, nil
}

// Custom suffix domains are independent of every node's own domain bindings.
func customSuffixJobs(c config.Config, d config.DnsConfig, prefix string, batch bool) ([]cluster.Job, error) {
	if d.IPv6Suffix == nil || !d.IPv6Suffix.Enable {
		return nil, nil
	}
	if prefix == "" {
		return nil, errors.New("自定义后缀尚无可用 IPv6 前缀，请启用至少一个节点的 IPv6 获取")
	}
	if len(d.IPv6Suffix.Groups) == 0 {
		return nil, errors.New("自定义 IPv6 后缀组为空")
	}
	var jobs []cluster.Job
	for groupIndex, group := range d.IPv6Suffix.Groups {
		ip, err := cluster.Compose(prefix, group.Suffix)
		if err != nil {
			return nil, err
		}
		for domainIndex := range group.Domains {
			jobs = append(jobs, cluster.Job{NodeID: c.Cluster.LocalID, IPv6: ip, Batch: batch, CustomSuffix: true, SuffixGroup: groupIndex, IPv6Index: &domainIndex})
		}
	}
	return jobs, nil
}

func networkJobs(n config.NodeNetwork, ip config.ResolvedIP, prefix string, batch bool) ([]cluster.Job, error) {
	var jobs []cluster.Job
	if n.Ipv4.Enable && !batch && hasDomains(n.Ipv4.Domains) && ip.IPv4 != "" {
		for i, domain := range n.Ipv4.Domains {
			if strings.TrimSpace(domain) != "" {
				jobs = append(jobs, cluster.Job{NodeID: n.NodeID, IPv4: ip.IPv4, IPv4Index: &i})
			}
		}
	}
	if !n.Ipv6.Enable || !hasDomains(n.Ipv6.Domains) {
		return jobs, nil
	}
	suffixes := strings.Split(strings.ReplaceAll(n.Suffixes, "\r\n", "\n"), "\n")
	for i, domain := range n.Ipv6.Domains {
		if strings.TrimSpace(domain) == "" {
			continue
		}
		address := ip.IPv6
		if strings.TrimSpace(n.Suffixes) != "" && i < len(suffixes) && strings.TrimSpace(suffixes[i]) != "" {
			address = strings.TrimSpace(suffixes[i])
		}
		if address == "" {
			if batch {
				return nil, fmt.Errorf("节点 %s 尚无可用 IPv6 后缀", n.NodeID)
			}
			continue
		}
		if prefix != "" {
			var err error
			address, err = cluster.Compose(prefix, address)
			if err != nil {
				return nil, err
			}
		}
		jobs = append(jobs, cluster.Job{NodeID: n.NodeID, IPv6: address, Batch: batch, IPv6Index: &i})
	}
	return jobs, nil
}
func normalJobs(c config.Config, d config.DnsConfig, s *cluster.State, reports map[string]config.ResolvedIP, alive []config.ClusterNode) ([]cluster.Job, error) {
	if len(d.Networks) > 0 {
		var jobs []cluster.Job
		for _, raw := range d.Networks {
			n, _ := d.NetworkWithSuffix(raw.NodeID)
			ip, ok := reports[n.NodeID]
			if !ok {
				continue
			}
			next, err := networkJobs(n, ip, s.Prefix, false)
			if err != nil {
				return nil, err
			}
			jobs = append(jobs, next...)
		}
		extra, err := customSuffixJobs(c, d, s.Prefix, false)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, extra...)
		return jobs, nil
	}
	// Compatibility with previously saved source-node policies.
	var candidates []config.ClusterNode
	for _, n := range alive {
		ip, ok := reports[n.ID]
		if !ok {
			continue
		}
		if d.Ipv4.Enable && hasDomains(d.Ipv4.Domains) && ip.IPv4 == "" {
			continue
		}
		if d.Ipv6.Enable && hasDomains(d.Ipv6.Domains) && ip.IPv6 == "" {
			continue
		}
		candidates = append(candidates, n)
	}
	var source config.ClusterNode
	var err error
	if d.Cluster.Source == "auto" {
		source, err = cluster.Select(d.Cluster.Algorithm, d.Cluster.Group+"/source", candidates)
	} else {
		for _, n := range candidates {
			if n.ID == d.Cluster.SourceNode || (d.Cluster.SourceNode == "local" && n.ID == c.Cluster.LocalID) {
				source = n
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if source.ID == "" {
		return nil, errors.New("指定 IP 来源节点不可用")
	}
	ip := reports[source.ID]
	if ip.IPv6 != "" && s.Prefix != "" {
		suffix := ip.IPv6
		if d.Cluster.Source == "prefix" {
			suffix = d.Cluster.Suffix
		}
		ip.IPv6, err = cluster.Compose(s.Prefix, suffix)
		if err != nil {
			return nil, err
		}
	}
	// Some providers require the two families to be submitted together.
	if d.DNS.Name == "cloudflare" || d.DNS.Name == "callback" {
		return networkJobs(config.NodeNetwork{NodeID: source.ID, Ipv4: d.Ipv4, Ipv6: d.Ipv6}, ip, "", false)
	}
	return []cluster.Job{{NodeID: source.ID, IPv4: ip.IPv4, IPv6: ip.IPv6}}, nil
}

// ExecuteCluster uses local provider credentials and local domain bindings only.
// Every node executes locally after acquiring a short-lived peer claim.
func ExecuteCluster(c config.Config, d config.DnsConfig, r cluster.UpdateRequest, actor string) error {
	result, err := executeCluster(context.Background(), c, d, r, actor)
	if err != nil {
		return err
	}
	return result.providerError()
}

type clusterResult struct {
	succeeded, failed []cluster.Job
	retryAfter        time.Time
}

func (r clusterResult) providerError() error {
	if len(r.failed) == 0 {
		return nil
	}
	return fmt.Errorf("DNS 服务商更新失败，%d 项待重试", len(r.failed))
}

// Validate the entire plan before making the first external request.
func executeCluster(ctx context.Context, c config.Config, d config.DnsConfig, r cluster.UpdateRequest, actor string) (clusterResult, error) {
	var result clusterResult
	if !d.Cluster.Enabled || r.Group != d.Cluster.Group || actor != c.Cluster.LocalID || !cluster.IsMember(d.Cluster, actor) {
		return result, errors.New("配置组或本机执行身份不匹配")
	}
	if r.LayoutHash != cluster.LayoutHash(c, d) {
		return result, errors.New("节点配置组设置不一致，请同步组成员、域名与 IP 来源设置")
	}
	if len(r.Jobs) == 0 || len(r.Jobs) > 4096 {
		return result, errors.New("无效更新批次")
	}
	members := map[string]bool{}
	for _, id := range d.Cluster.IDs() {
		members[id] = true
	}
	configs := make([]config.DnsConfig, len(r.Jobs))
	for i, j := range r.Jobs {
		if !members[j.NodeID] {
			return result, errors.New("更新目标不属于配置组")
		}
		dc, err := jobConfig(c, d, j)
		if err != nil {
			return result, err
		}
		dc.RequestContext = ctx
		configs[i] = dc
	}

	updateMu.Lock()
	defer updateMu.Unlock()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	var batch []config.Domains
	if d.DNS.Name == "cloudflare" {
		var cf Cloudflare
		cf.initClient(&configs[0])
		batch, result.retryAfter = cf.updateCluster(configs)
	}
	for i, j := range r.Jobs {
		var domains config.Domains
		if batch != nil {
			domains = batch[i]
		} else {
			if ctx.Err() != nil {
				result.failed = append(result.failed, r.Jobs[i:]...)
				break
			}
			provider := newProvider(d.DNS.Name)
			provider.Init(&configs[i], &util.IpCache{}, &util.IpCache{})
			domains = provider.AddUpdateDomainRecords()
		}
		if recordClusterResult(c, configs[i], j, domains) {
			result.succeeded = append(result.succeeded, j)
		} else {
			result.failed = append(result.failed, j)
		}
	}
	return result, nil
}

func jobConfig(c config.Config, d config.DnsConfig, j cluster.Job) (config.DnsConfig, error) {
	dc := d.ForNode(j.NodeID)
	if err := cluster.ValidateIP(config.ResolvedIP{IPv4: j.IPv4, IPv6: j.IPv6}); err != nil {
		return dc, err
	}
	if j.Batch && (j.IPv6 == "" || j.IPv4 != "") {
		return dc, errors.New("无效 IPv6 批量任务")
	}
	if j.CustomSuffix {
		if d.IPv6Suffix == nil || !d.IPv6Suffix.Enable || j.IPv6Index == nil || j.IPv4 != "" || j.IPv6 == "" {
			return dc, errors.New("无效自定义后缀更新任务")
		}
		if j.SuffixGroup < 0 || j.SuffixGroup >= len(d.IPv6Suffix.Groups) {
			return dc, errors.New("后缀组索引无效")
		}
		dc.Ipv4 = config.IPConfig{}
		dc.Ipv6 = config.IPConfig{Enable: true, Domains: d.IPv6Suffix.Groups[j.SuffixGroup].Domains}
	} else if j.Batch && len(d.Networks) == 0 {
		n, _ := c.Node(j.NodeID)
		if !dc.Ipv6.Enable || strings.TrimSpace(n.IPv6Domains) == "" {
			return dc, errors.New("节点未配置 IPv6 域名或 IPv6 未启用")
		}
		dc.Ipv4 = config.IPConfig{}
		dc.Ipv6.Domains = util.SplitLines(n.IPv6Domains)
	}
	if len(d.Networks) > 0 || j.IPv4Index != nil || j.IPv6Index != nil {
		if j.IPv4 == "" {
			dc.Ipv4 = config.IPConfig{}
		}
		if j.IPv6 == "" {
			dc.Ipv6 = config.IPConfig{}
		}
	}
	if j.IPv4Index != nil {
		i := *j.IPv4Index
		if i < 0 || i >= len(dc.Ipv4.Domains) {
			return dc, errors.New("IPv4 域名索引无效")
		}
		dc.Ipv4.Domains = []string{dc.Ipv4.Domains[i]}
	}
	if j.IPv6Index != nil {
		i := *j.IPv6Index
		if i < 0 || i >= len(dc.Ipv6.Domains) {
			return dc, errors.New("IPv6 域名索引无效")
		}
		dc.Ipv6.Domains = []string{dc.Ipv6.Domains[i]}
	}
	if dc.Ipv4.Enable && hasDomains(dc.Ipv4.Domains) && j.IPv4 == "" {
		return dc, errors.New("缺少 IPv4 地址")
	}
	if dc.Ipv6.Enable && hasDomains(dc.Ipv6.Domains) && j.IPv6 == "" {
		return dc, errors.New("缺少 IPv6 地址")
	}
	dc.Resolved = &config.ResolvedIP{IPv4: j.IPv4, IPv6: j.IPv6}
	return dc, nil
}

// Report just the final outcome of each record, never intermediate GET errors.
func recordClusterResult(c config.Config, dc config.DnsConfig, j cluster.Job, domains config.Domains) bool {
	v4, v6 := config.ExecWebhook(&domains, &c)
	result := "ok"
	if v4 == config.UpdatedFailed || v6 == config.UpdatedFailed {
		result = "failed"
	}
	after, _ := json.Marshal(struct {
		IPv4        string
		IPv6        string
		IPv4Domains []string
		IPv6Domains []string
	}{j.IPv4, j.IPv6, dc.Ipv4.Domains, dc.Ipv6.Domains})
	n, _ := c.Node(j.NodeID)
	v4Index := -1
	if j.IPv4Index != nil {
		v4Index = *j.IPv4Index
	}
	key := fmt.Sprintf("%s/%s/%t/%t/%d/%d/%d", dc.Cluster.Group, j.NodeID, j.Batch, j.CustomSuffix, j.SuffixGroup, v4Index, j.IPv6IndexValue())
	audit.Record(audit.Event{Actor: c.Cluster.LocalID, Host: c.Cluster.LocalID, Operation: "dns.update", Config: dc.DisplayName(), Node: n.Name, Before: previousValue(key), After: string(after), Result: result})
	if result == "ok" {
		previousUpdates[key] = string(after)
	}
	return result == "ok"
}

func previousValue(key string) string {
	if s := previousUpdates[key]; s != "" {
		return s
	}
	return "unknown"
}

func hasDomains(domains []string) bool {
	for _, d := range domains {
		if strings.TrimSpace(d) != "" {
			return true
		}
	}
	return false
}
