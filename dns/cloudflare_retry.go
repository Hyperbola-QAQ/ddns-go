package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jeessy2/ddns-go/v6/util"
)

const (
	cloudflareMaxAttempts = 3
	cloudflareMaxWait     = 10 * time.Second
)

type cloudflareTransient struct {
	error
	after   time.Time
	limited bool
}

func classifyCloudflareGET(resp *http.Response, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	if resp != nil && resp.StatusCode >= 300 {
		switch resp.StatusCode {
		case 408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524:
			return &cloudflareTransient{err, cloudflareRetryAfter(resp.Header.Get("Retry-After")), resp.StatusCode == 429}
		}
		return err
	}
	var network net.Error
	if (errors.As(err, &network) && network.Timeout()) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNREFUSED) {
		return &cloudflareTransient{error: err}
	}
	return err
}

func cloudflareRetryAfter(value string) time.Time {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Now().Add(time.Duration(seconds) * time.Second)
	}
	at, _ := http.ParseTime(value)
	return at
}

type cloudflareQuery struct {
	run     func() error
	attempt int
	ready   time.Time
}

type cloudflareQueries []cloudflareQuery

func (q *cloudflareQueries) add(run func() error) {
	*q = append(*q, cloudflareQuery{run: run})
}

// Drain all ready queries (including records unlocked by a successful zone
// lookup) before retrying. The HTTP layer never retries a request itself.
func (q *cloudflareQueries) run(ctx context.Context) time.Time {
	if ctx == nil {
		ctx = context.Background()
	}
	var limitedUntil, deferredUntil time.Time
	remaining := func() time.Time {
		if limitedUntil.After(deferredUntil) {
			deferredUntil = limitedUntil
		}
		if deferredUntil.After(time.Now()) {
			return deferredUntil
		}
		return time.Time{}
	}
	for len(*q) > 0 {
		var retries cloudflareQueries
		for i := 0; i < len(*q); i++ {
			item := (*q)[i]
			ready := item.ready
			if limitedUntil.After(ready) {
				ready = limitedUntil
			}
			if wait := time.Until(ready); wait > 0 {
				deadline, ok := ctx.Deadline()
				if wait > cloudflareMaxWait || (ok && !ready.Before(deadline)) {
					// Leave the affected records unfinished for the next run.
					if ready.After(deferredUntil) {
						deferredUntil = ready
					}
					if limitedUntil.After(time.Now()) {
						return remaining()
					}
					continue
				}
				select {
				case <-ctx.Done():
					return remaining()
				case <-time.After(wait):
				}
			}
			if ctx.Err() != nil {
				return remaining()
			}
			err := item.run()
			if err == nil {
				continue
			}
			var transient *cloudflareTransient
			item.attempt++
			if errors.As(err, &transient) {
				item.ready = time.Now().Add(500 * time.Millisecond << (item.attempt - 1))
				if transient.after.After(item.ready) {
					item.ready = transient.after
				}
				// A 429 applies to the shared credential, including other queries.
				if transient.limited {
					limitedUntil = item.ready
				}
				if item.attempt < cloudflareMaxAttempts {
					retries = append(retries, item)
					continue
				}
				if transient.after.After(deferredUntil) {
					deferredUntil = transient.after
				}
			}
			util.Log("查询域名信息发生异常! %s", err)
		}
		slices.SortStableFunc(retries, func(a, b cloudflareQuery) int { return a.ready.Compare(b.ready) })
		*q = retries
	}
	return remaining()
}
