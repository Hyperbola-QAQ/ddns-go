package dns

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeessy2/ddns-go/v6/cluster"
	"github.com/jeessy2/ddns-go/v6/config"
	"github.com/jeessy2/ddns-go/v6/util"
)

// Each executor uses its own state file. Only the peer API carries progress
// between them, just as it does when a different member wins the next claim.
type testCluster struct {
	mu        sync.Mutex
	config    config.Config
	peerState cluster.State
	peerIP    string
	fail      string
	lastErr   error
	seen      []string
}

func newTestCluster(t *testing.T) *testCluster {
	t.Helper()
	t.Setenv(util.ConfigFilePathENV, filepath.Join(t.TempDir(), "config.yaml"))
	s := &testCluster{peerIP: "2001:db8:1::11"}
	claims := cluster.NewClaims()
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.URL.Path {
		case "/ping":
			json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case "/cluster/ip":
			json.NewEncoder(w).Encode(config.ResolvedIP{IPv6: s.peerIP})
		case "/cluster/claim":
			var q cluster.Claim
			json.NewDecoder(r.Body).Decode(&q)
			json.NewEncoder(w).Encode(claims.Apply(q))
		case "/cluster/state":
			if r.Method == http.MethodPost {
				var q struct{ State cluster.State }
				json.NewDecoder(r.Body).Decode(&q)
				s.peerState = q.State
			}
			json.NewEncoder(w).Encode(s.peerState)
		case "/callback":
			name := r.URL.Query().Get("domain")
			s.seen = append(s.seen, name+"="+r.URL.Query().Get("ip"))
			if name == s.fail {
				http.Error(w, "failed", http.StatusServiceUnavailable)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(peer.Close)
	s.config = config.Config{
		Cluster: config.ClusterSettings{LocalID: "a", Token: strings.Repeat("a", 32), Nodes: []config.ClusterNode{
			{ID: "a", URL: peer.URL, Token: strings.Repeat("a", 32)},
			{ID: "b", URL: peer.URL, Token: strings.Repeat("b", 32)},
		}},
		DnsConf: []config.DnsConfig{{
			ID: "home", DNS: config.DNS{Name: "callback", ID: peer.URL + "/callback?domain=#{domain}&ip=#{ip}"},
			Cluster: config.ClusterPolicy{Enabled: true},
			Networks: []config.NodeNetwork{
				{NodeID: "a", Ipv6: config.IPConfig{Enable: true, GetType: "cmd", Cmd: "printf '2001:db8:1::a'", Domains: []string{"a.example.com"}}},
				{NodeID: "b", Ipv6: config.IPConfig{Enable: true, GetType: "cmd", Cmd: "printf '2001:db8:1::11'", Domains: []string{"b.example.com"}}},
			},
			IPv6Suffix: &config.SuffixConfig{Enable: true, Groups: []config.SuffixGroup{
				{Suffix: "::ff", Domains: []string{"one.example.com", "two.example.com"}},
			}},
		}},
	}
	s.config.ClusterDefaults()
	return s
}

func (s *testCluster) run(t *testing.T, wantErr bool) []string {
	t.Helper()
	s.lastErr = runCluster(s.config, s.config.DnsConf[0])
	if (s.lastErr != nil) != wantErr {
		t.Fatalf("runCluster error = %v, want error = %v", s.lastErr, wantErr)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := s.seen
	s.seen = nil
	return seen
}

func (s *testCluster) switchExecutor(t *testing.T) {
	t.Helper()
	t.Setenv(util.ConfigFilePathENV, filepath.Join(t.TempDir(), "config.yaml"))
	s.config.Cluster.LocalID = "b"
	s.peerIP = "2001:db8:1::a"
}

func TestClusterLatestHostBits(t *testing.T) {
	s := newTestCluster(t)
	s.run(t, false)
	s.peerIP = "2001:db8:1::22"
	s.run(t, false)
	s.peerIP = ""
	s.config.DnsConf[0].Networks[0].Ipv6.Cmd = "printf '2001:db8:2::a'"
	got := s.run(t, false)
	if !slices.Contains(got, "b.example.com=2001:db8:2::22") {
		t.Fatalf("offline target lost most recent host bits: %v", got)
	}
	s.peerIP = "2001:db8:3::33"
	if got := s.run(t, false); !slices.Contains(got, "b.example.com=2001:db8:3::33") {
		t.Fatalf("simultaneous prefix and host change: %v", got)
	}
}

func TestClusterExecutorIndependentDedup(t *testing.T) {
	s := newTestCluster(t)
	if got := s.run(t, false); len(got) != 4 {
		t.Fatal(got)
	}
	s.switchExecutor(t)
	if got := s.run(t, false); len(got) != 0 {
		t.Fatalf("executor change replayed %v", got)
	}
	s.config.Cluster.Version.Counter++
	if got := s.run(t, false); len(got) != 4 {
		t.Fatalf("config change was skipped: %v", got)
	}
	s.peerIP = "2001:db8:1::b"
	if got := s.run(t, false); !slices.Contains(got, "a.example.com=2001:db8:1::b") {
		t.Fatalf("IP change was skipped: %v", got)
	}
}

func TestClusterResumesOnlyFailedRecords(t *testing.T) {
	for _, prefix := range []bool{true, false} {
		t.Run(map[bool]string{true: "prefix", false: "ordinary"}[prefix], func(t *testing.T) {
			s := newTestCluster(t)
			if !prefix {
				s.run(t, false)
				s.config.Cluster.Version.Counter++
			}
			s.fail = "one.example.com"
			got := s.run(t, true)
			if !strings.Contains(s.lastErr.Error(), "DNS 服务商更新失败，1 项待重试") {
				t.Fatalf("missing provider failure classification: %v", s.lastErr)
			}
			if !slices.Contains(got, "two.example.com=2001:db8:1::ff") {
				t.Fatalf("later record blocked: %v", got)
			}
			if prefix && (s.peerState.Prefix != "" || len(s.peerState.Pending) != 1) {
				t.Fatalf("prefix %q, pending %v", s.peerState.Prefix, s.peerState.Pending)
			}
			s.fail = ""
			s.switchExecutor(t)
			if got := s.run(t, false); !slices.Equal(got, []string{"one.example.com=2001:db8:1::ff"}) {
				t.Fatalf("resumed wrong jobs: %v", got)
			}
			if len(s.peerState.Pending) != 0 || s.peerState.Prefix != "2001:db8:1::/64" || time.Since(s.peerState.LastAt) > time.Minute {
				t.Fatal("completed work was not committed")
			}
			if got := s.run(t, false); len(got) != 0 {
				t.Fatalf("successful retry replayed: %v", got)
			}
		})
	}
}

func TestClusterPendingNeverReplaysStaleAddress(t *testing.T) {
	s := newTestCluster(t)
	s.fail = "b.example.com"
	s.run(t, true)
	s.fail = ""
	s.peerIP = "2001:db8:2::33"
	got := s.run(t, false)
	if !slices.Contains(got, "b.example.com=2001:db8:2::33") || slices.Contains(got, "b.example.com=2001:db8:1::11") {
		t.Fatalf("stale work after prefix change: %v", got)
	}
}

func TestClusterIPv4FailureIsolation(t *testing.T) {
	s := newTestCluster(t)
	s.config.DnsConf[0].Networks[0].Ipv4 = config.IPConfig{Enable: true, GetType: "cmd", Cmd: "printf '192.0.2.1'", Domains: []string{"first.example.com", "last.example.com"}}
	s.fail = "first.example.com"
	got := s.run(t, true)
	if !slices.Contains(got, "last.example.com=192.0.2.1") || s.peerState.Prefix == "" {
		t.Fatalf("unrelated records or prefix blocked: %v", got)
	}
	s.fail = ""
	if got := s.run(t, false); !slices.Equal(got, []string{"first.example.com=192.0.2.1"}) {
		t.Fatalf("resumed wrong IPv4 jobs: %v", got)
	}
}

func TestClusterRetryWaitsForFreshReport(t *testing.T) {
	s := newTestCluster(t)
	s.run(t, false)
	s.peerIP = "2001:db8:1::22"
	s.fail = "b.example.com"
	s.run(t, true)
	s.fail = ""
	s.peerIP = ""
	if got := s.run(t, true); len(got) != 0 || len(s.peerState.Retry) != 1 {
		t.Fatalf("missing source must keep unfinished work without replaying it: %v", got)
	}
	if !strings.Contains(s.lastErr.Error(), "指定 IP 来源节点不可用") || strings.Contains(s.lastErr.Error(), "DNS 服务商更新失败") {
		t.Fatalf("wrong classification for unavailable source: %v", s.lastErr)
	}
	s.peerIP = "2001:db8:1::33"
	if got := s.run(t, false); !slices.Equal(got, []string{"b.example.com=2001:db8:1::33"}) {
		t.Fatalf("unexpected work after source recovery: %v", got)
	}
}

func TestClusterRetiredReportCannotReplaceHostBits(t *testing.T) {
	s := newTestCluster(t)
	s.run(t, false)
	s.peerIP = "2001:db8:2::22"
	s.run(t, false)
	s.peerIP = "2001:db8:1::11"
	if got := s.run(t, false); len(got) != 0 || s.peerState.Addresses["b"] != "2001:db8:2::22" {
		t.Fatalf("delayed report rolled back host bits: %v", got)
	}
}

func TestClusterSupersedesUnfinishedPrefixOnReturn(t *testing.T) {
	s := newTestCluster(t)
	s.run(t, false)
	s.peerIP = "2001:db8:2::22"
	s.fail = "one.example.com"
	s.run(t, true)
	s.peerIP = "2001:db8:1::33"
	s.fail = ""
	got := s.run(t, false)
	if s.peerState.Prefix != "2001:db8:1::/64" || !slices.Contains(got, "b.example.com=2001:db8:1::33") {
		t.Fatalf("pending prefix replaced the latest unanimous report: %v", got)
	}
}

func TestClusterExecutorHonorsRetryAfterAndDedupExpiry(t *testing.T) {
	s := newTestCluster(t)
	s.run(t, false)
	s.switchExecutor(t)
	s.peerState.LastAt = time.Now().Add(-2 * time.Minute)
	s.peerState.RetryAfter = time.Now().Add(time.Minute)
	if got := s.run(t, false); len(got) != 0 || s.peerState.RetryAfter.IsZero() {
		t.Fatalf("rate limit discarded during handoff: %v", got)
	}
	s.peerState.Version.Counter++
	s.peerState.RetryAfter = time.Now().Add(-time.Second)
	if got := s.run(t, false); len(got) != 4 || !s.peerState.RetryAfter.IsZero() {
		t.Fatalf("expired limits suppressed reconciliation: %v", got)
	}
}

func TestClusterValidatesAllIndexesBeforeDispatch(t *testing.T) {
	s := newTestCluster(t)
	d := s.config.DnsConf[0]
	r := cluster.UpdateRequest{Group: d.Cluster.Group, LayoutHash: cluster.LayoutHash(s.config, d), Jobs: []cluster.Job{
		{NodeID: "a", IPv6: "2001:db8::1"},
		{NodeID: "b", IPv6: "2001:db8::2", IPv6Index: new(12)},
	}}
	if err := ExecuteCluster(s.config, d, r, "a"); err == nil || len(s.seen) > 0 {
		t.Fatalf("partially applied malformed plan: %v", s.seen)
	}
}
