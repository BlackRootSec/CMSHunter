// Package domain scans domain-level assets: DNS resolution, CMS detection and
// result persistence. It keeps domain/IP relationships intact so findings are
// never attributed to co-hosted sites by default.
package domain

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"cmshunter/internal/cms"
	"cmshunter/internal/http"
	"cmshunter/internal/model"
	"cmshunter/internal/output"
)

// resolver is the subset of *dns.Resolver that Scanner needs. It exists so
// the scanner can be tested without touching the network.
type resolver interface {
	ResolveHosts(ctx context.Context, hosts []string) (map[string][]string, error)
	HostIPs(ctx context.Context, host string) ([]string, error)
}

// Scanner resolves hosts, detects CMS per host, and saves results instantly
// through the output writer. threads bounds the number of hosts scanned
// concurrently.
type Scanner struct {
	resolver resolver
	http     *http.Client
	cms      *cms.Detector
	threads  int
	out      *output.Writer
}

// New builds a domain scanner. resolver is normally a *dns.Resolver; tests can
// inject a stub.
func New(resolver resolver, httpClient *http.Client, cmsDetector *cms.Detector, threads int, out *output.Writer) *Scanner {
	if threads <= 0 {
		threads = 1
	}
	return &Scanner{resolver: resolver, http: httpClient, cms: cmsDetector, threads: threads, out: out}
}

// Scan resolves each host lazily (one DNS lookup per host, just before it is
// scanned) and runs CMS detection against http:// and https://. Hosts are
// scanned concurrently, bounded by Scanner.threads — DNS resolution and HTTP
// probing happen together in the same worker pool, so 371k targets never
// resolve all at once or spawn 371k goroutines. Results are returned in input
// order. Results are saved instantly via the output writer.
// endpoints is the total number of HTTP endpoints actually attempted.
func (s *Scanner) Scan(ctx context.Context, hosts []string) ([]model.Domain, int, error) {
	if len(hosts) == 0 {
		return nil, 0, nil
	}

	out := make([]model.Domain, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed atomic.Bool
	var endpoints int64
	var completed atomic.Int64
	total := int64(len(hosts))

	jobs := make(chan int, len(hosts))
	for i := range hosts {
		jobs <- i
	}
	close(jobs)

	// Progress reporter: prints a live counter so long scans don't look stuck.
	progressDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-progressDone:
				return
			case <-ticker.C:
				n := completed.Load()
				fmt.Printf("\r  scanning... %d/%d (%.0f%%)", n, total, float64(n)/float64(total)*100)
			}
		}
	}()

	for w := 0; w < s.threads; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				host := hosts[i]

				// Resolve this host just before scanning it — bounded, lazy DNS.
				ips, err := s.resolver.HostIPs(ctx, host)
				if err != nil {
					ips = nil
				}

				d, fs, ep := s.scanOne(ctx, host, ips)
				mu.Lock()
				out[i] = d
				endpoints += int64(ep)
				if fs {
					failed.Store(true)
				}
				mu.Unlock()
				completed.Add(1)
			}
		}()
	}

	wg.Wait()
	close(progressDone)
	fmt.Printf("\r  scanning... %d/%d (100%%)\n", total, total)

	if ctx.Err() != nil {
		return out, int(endpoints), ctx.Err()
	}
	return out, int(endpoints), nil
}

func (s *Scanner) scanOne(ctx context.Context, host string, ips []string) (model.Domain, bool, int) {
	domain := model.Domain{Host: host, IPs: ips, ResolvedAt: time.Now()}

	// Save every discovered IP immediately.
	for _, ip := range ips {
		s.out.RecordIP(host, ip)
	}

	urls := buildURLs(host)
	endpoints := len(urls)
	cmsResults, err := s.cms.Detect(ctx, host, urls)
	if err != nil && ctx.Err() != nil {
		return domain, true, endpoints
	}

	failed := false
	if len(cmsResults) == 0 {
		// No CMS detected: track as unknown target.
		s.out.RecordUnknown(host)
		failed = true
	} else {
		cmsModels := toModelCMS(cmsResults)
		domain.CMS = cmsModels
		for _, c := range cmsModels {
			s.out.RecordCMS(host, ips, c)
		}
	}

	return domain, failed, endpoints
}

// toModelCMS converts cms.Result values into the shared model.CMSResult type.
func toModelCMS(in []cms.Result) []model.CMSResult {
	out := make([]model.CMSResult, len(in))
	for i, r := range in {
		out[i] = model.CMSResult{
			Name:       r.Name,
			Version:    r.Version,
			Vendor:     r.Vendor,
			Category:   r.Category,
			URLs:       r.URLs,
			Signals:    r.Signals,
			Confidence: r.Confidence,
			Status:     r.Status,
			Timestamp:  time.Now(),
			Conflict:   r.Conflict,
		}
	}
	return out
}

func buildURLs(host string) []string {
	return []string{"http://" + host, "https://" + host}
}

var _ = fmt.Sprintf
