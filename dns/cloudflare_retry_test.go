package dns

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeessy2/ddns-go/v6/cluster"
	"github.com/jeessy2/ddns-go/v6/config"
	"github.com/jeessy2/ddns-go/v6/util"
)

const cfZoneOK = `{"success":true,"result":[{"id":"z"}]}`
const cfRecordOK = `{"success":true,"result":[{"id":"r","content":"2001:db8::1"}]}`

func cfResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestCloudflareClusterBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := config.Config{Cluster: config.ClusterSettings{LocalID: "self"}}
		d := config.DnsConfig{DNS: config.DNS{Name: "cloudflare", Secret: "dummy"}, Cluster: config.ClusterPolicy{Enabled: true, NodeIDs: "self,b,c"}}
		reports := map[string]config.ResolvedIP{}
		for _, id := range d.Cluster.IDs() {
			d.Networks = append(d.Networks, config.NodeNetwork{NodeID: id, Ipv6: config.IPConfig{Enable: true, Domains: []string{id + ".example.com"}}})
			reports[id] = config.ResolvedIP{IPv6: "2001:db8::1"}
		}
		group := config.SuffixGroup{Suffix: "::1"}
		for i := range 17 {
			group.Domains = append(group.Domains, fmt.Sprintf("alias%d.example.com", i))
		}
		d.IPv6Suffix = &config.SuffixConfig{Enable: true, Groups: []config.SuffixGroup{group}}
		jobs, err := normalJobs(c, d, &cluster.State{Prefix: "2001:db8::/64"}, reports, nil)
		if err != nil || len(jobs) != 20 {
			t.Fatalf("plan: %d jobs, error %v", len(jobs), err)
		}
		var configs []config.DnsConfig
		for _, job := range jobs {
			dc, err := jobConfig(c, d, job)
			if err != nil {
				t.Fatal(err)
			}
			configs = append(configs, dc)
		}
		for _, outage := range []bool{false, true} {
			zoneCalls := 0
			var records []string
			cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" {
					t.Fatalf("unexpected write %s", r.Method)
				}
				if strings.HasSuffix(r.URL.Path, "/zones") {
					zoneCalls++
					if outage && zoneCalls == 1 {
						return nil, syscall.ECONNRESET
					}
					return cfResponse(200, cfZoneOK), nil
				}
				name := r.URL.Query().Get("name")
				records = append(records, name)
				if outage && name == "b.example.com" {
					return cfResponse(503, ""), nil
				}
				return cfResponse(200, cfRecordOK), nil
			})
			batch, _ := cf.updateCluster(configs)
			for i, domains := range batch {
				if (domains.Ipv6Domains[0].UpdateStatus == config.UpdatedFailed) != (outage && i == 1) {
					t.Fatalf("unexpected result at %d", i)
				}
			}
			if !outage && (zoneCalls != 1 || len(records) != 20) {
				t.Fatalf("expected 1+20, got %d+%d", zoneCalls, len(records))
			}
			if outage && (zoneCalls != 2 || len(records) != 22 || records[19] != "alias16.example.com" || records[20] != "b.example.com" || records[21] != "b.example.com") {
				t.Fatalf("unbounded or out-of-order retries: %d, %v", zoneCalls, records)
			}
		}
	})
}

func cfMock(ctx context.Context, transport roundTripFunc, names ...string) *Cloudflare {
	d := config.DnsConfig{DNS: config.DNS{Name: "cloudflare", Secret: "dummy"}, RequestContext: ctx,
		Ipv6: config.IPConfig{Enable: true, Domains: names}, Resolved: &config.ResolvedIP{IPv6: "2001:db8::1"}}
	cf := &Cloudflare{}
	cf.Init(&d, &util.IpCache{}, &util.IpCache{})
	cf.httpClient = &http.Client{Transport: transport}
	return cf
}

func TestCloudflareBatchZoneLookup(t *testing.T) {
	var names []string
	for i := range 20 {
		names = append(names, fmt.Sprintf("node%d.example.com", i))
	}
	var zones, records int
	mock := func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/client/v4/zones":
			zones++
			return cfResponse(200, cfZoneOK), nil
		case "/client/v4/zones/z/dns_records":
			records++
			return cfResponse(200, cfRecordOK), nil
		default:
			t.Fatalf("unexpected request %s", r.URL)
		}
		return nil, nil
	}
	for round := 1; round <= 2; round++ {
		cfMock(t.Context(), mock, names...).AddUpdateDomainRecords()
		if zones != round || records != 20*round {
			t.Fatalf("round %d, zones=%d, records=%d", round, zones, records)
		}
	}
	cfMock(t.Context(), mock, "a.example.com", "b.example.org").AddUpdateDomainRecords()
	if zones != 4 || records != 42 {
		t.Fatalf("distinct zones: %d %d", zones, records)
	}
}

func TestCloudflareGETRetries(t *testing.T) {
	for _, endpoint := range []string{"zones", "dns_records"} {
		for _, tc := range []struct {
			name       string
			status     int
			err        error
			failures   int
			attempts   int
			retryAfter string
		}{
			{"reset", 0, syscall.ECONNRESET, 1, 2, ""},
			{"timeout", 0, context.DeadlineExceeded, 2, 3, ""},
			{"short body", 0, io.ErrUnexpectedEOF, 1, 2, ""},
			{"temporary outage", 503, nil, 1, 2, ""},
			{"rate limited", 429, nil, 1, 2, "2"},
			{"unavailable", 502, nil, 9, 3, ""},
			{"invalid parameter", 400, nil, 1, 1, ""},
			{"unauthorized", 401, nil, 1, 1, ""},
			{"forbidden", 403, nil, 1, 1, ""},
			{"not found", 404, nil, 1, 1, ""},
			{"canceled", 0, context.Canceled, 1, 1, ""},
		} {
			t.Run(endpoint+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var tries, zoneCalls int
					start := time.Now()
					cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
						if r.Method != "GET" {
							t.Fatalf("unexpected %s", r.Method)
						}
						if strings.HasSuffix(r.URL.Path, "/zones") {
							zoneCalls++
						}
						if strings.HasSuffix(r.URL.Path, "/"+endpoint) {
							tries++
							if tries <= tc.failures {
								if tc.err != nil {
									return nil, tc.err
								}
								resp := cfResponse(tc.status, `{"success":false}`)
								resp.Header.Set("Retry-After", tc.retryAfter)
								return resp, nil
							}
						}
						if strings.HasSuffix(r.URL.Path, "/zones") {
							return cfResponse(200, cfZoneOK), nil
						}
						return cfResponse(200, cfRecordOK), nil
					}, "one.example.com")
					got := cf.AddUpdateDomainRecords().Ipv6Domains[0]
					if tries != tc.attempts || (got.UpdateStatus == config.UpdatedFailed) != (tc.attempts <= tc.failures) {
						t.Fatalf("%d attempts, status=%q", tries, got.UpdateStatus)
					}
					if endpoint == "dns_records" && zoneCalls != 1 {
						t.Fatalf("repeated zone lookup: %d", zoneCalls)
					}
					if tries > 1 && time.Since(start) <= 0 || tc.retryAfter != "" && time.Since(start) < 2*time.Second {
						t.Fatalf("backoff ignored: %v", time.Since(start))
					}
				})
			})
		}
	}
}

func TestCloudflareGETRetryAfterOtherDomains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var order []string
		cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/zones") {
				return cfResponse(200, cfZoneOK), nil
			}
			order = append(order, r.URL.Query().Get("name"))
			if len(order) == 1 {
				return nil, syscall.ECONNRESET
			}
			return cfResponse(200, cfRecordOK), nil
		}, "one.example.com", "two.example.com")
		results := cf.AddUpdateDomainRecords()
		if !slices.Equal(order, []string{"one.example.com", "two.example.com", "one.example.com"}) || results.Ipv6Domains[0].UpdateStatus == config.UpdatedFailed {
			t.Fatalf("retry order %v", order)
		}
	})
}

func TestCloudflareNeverRetriesWrites(t *testing.T) {
	for _, method := range []string{"POST", "PUT"} {
		t.Run(method, func(t *testing.T) {
			var writes, gets int
			cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
				if r.Method != "GET" {
					if r.Method != method {
						t.Fatalf("wrong method %s", r.Method)
					}
					writes++
					return nil, syscall.ECONNRESET
				}
				gets++
				if strings.HasSuffix(r.URL.Path, "/zones") {
					return cfResponse(200, cfZoneOK), nil
				}
				if method == "POST" {
					return cfResponse(200, `{"success":true,"result":[]}`), nil
				}
				return cfResponse(200, strings.ReplaceAll(cfRecordOK, "::1", "::2")), nil
			}, "one.example.com")
			got := cf.AddUpdateDomainRecords().Ipv6Domains[0]
			if writes != 1 || gets != 2 || got.UpdateStatus != config.UpdatedFailed {
				t.Fatalf("writes=%d gets=%d status=%q", writes, gets, got.UpdateStatus)
			}
		})
	}
}

func TestCloudflareGETCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		time.AfterFunc(20*time.Millisecond, cancel)
		tries := 0
		cf := cfMock(ctx, func(r *http.Request) (*http.Response, error) {
			tries++
			resp := cfResponse(429, "")
			resp.Header.Set("Retry-After", start.Add(5*time.Second).UTC().Format(http.TimeFormat))
			return resp, nil
		}, "one.example.com")
		got := cf.AddUpdateDomainRecords().Ipv6Domains[0]
		if tries != 1 || got.UpdateStatus != config.UpdatedFailed || ctx.Err() == nil || time.Since(start) > time.Second {
			t.Fatalf("tries=%d elapsed=%v canceled=%v", tries, time.Since(start), ctx.Err())
		}
	})
}

func TestCloudflareLongRetryAfter(t *testing.T) {
	for _, status := range []int{429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				resume := start.Add(2 * time.Minute)
				calls := 0
				cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
					calls++
					resp := cfResponse(status, "")
					resp.Header.Set("Retry-After", resume.UTC().Format(http.TimeFormat))
					return resp, nil
				}, "one.example.com", "two.example.com")
				at := cf.updateBatch([]config.Domains{cf.Domains})
				if !at.Equal(resume) || calls != 1 || time.Since(start) != 0 {
					t.Fatalf("resume=%v calls=%d waited=%v", at, calls, time.Since(start))
				}
				for _, domain := range cf.Domains.Ipv6Domains {
					if domain.UpdateStatus != config.UpdatedFailed {
						t.Fatal("deferred domain marked successful")
					}
				}
			})
		})
	}
}

func TestCloudflareClientTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			if calls == 2 {
				return cfResponse(200, cfZoneOK), nil
			}
			return cfResponse(200, cfRecordOK), nil
		}, "one.example.com")
		cf.httpClient.Timeout = 100 * time.Millisecond
		got := cf.AddUpdateDomainRecords().Ipv6Domains[0]
		if calls != 3 || got.UpdateStatus == config.UpdatedFailed {
			t.Fatalf("client timeout recovery failed: %d calls", calls)
		}
	})
}

func TestCloudflareFailedZoneDoesNotPoisonOtherLookups(t *testing.T) {
	var zones, records int
	cf := cfMock(t.Context(), func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/zones") {
			zones++
			if zones == 1 {
				return cfResponse(200, `{"success":false,"result":[{"id":"bad"}]}`), nil
			}
			return cfResponse(200, cfZoneOK), nil
		}
		if r.URL.Path != "/client/v4/zones/z/dns_records" {
			t.Fatalf("invalid zone reused: %s", r.URL.Path)
		}
		records++
		return cfResponse(200, cfRecordOK), nil
	}, "a.example.com", "b.example.org")
	got := cf.AddUpdateDomainRecords()
	if zones != 2 || records != 1 || got.Ipv6Domains[0].UpdateStatus != config.UpdatedFailed || got.Ipv6Domains[1].UpdateStatus == config.UpdatedFailed {
		t.Fatalf("zones=%d records=%d", zones, records)
	}
	cf.Domains.Ipv6Cache = &util.IpCache{}
	got = cf.AddUpdateDomainRecords()
	if zones != 4 || records != 3 || got.Ipv6Domains[0].UpdateStatus == config.UpdatedFailed {
		t.Fatal("failure cached across batches")
	}
}
