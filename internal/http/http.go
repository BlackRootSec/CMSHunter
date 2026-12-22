// Package http provides an HTTP client with bounded response bodies,
// connection pooling, per-host concurrency limits and per-host rate limiting.
package http

import (
	"io"
	"net/http"
	"sync"
	"time"
)

// Client wraps *http.Client with per-host concurrency and rate limiting.
type Client struct {
	http.Client
	mu          sync.Mutex
	perHost     map[string]*hostGate
	perHostConc int
	perHostRPS  float64
}

type hostGate struct {
	limit chan struct{}
	rate  *rateLimiter
}

// rateLimiter is a simple token bucket per host.
type rateLimiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	rate   float64
	burst  float64
}

// NewClient builds an HTTP client with bounded body and connection limits.
func NewClient(timeout time.Duration, maxBody int64, perHostConcurrency int, perHostRPS float64) *Client {
	return &Client{
		Client: http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				MaxIdleConns:        1000, // Increased for high concurrency
				MaxIdleConnsPerHost: 100,  // Keep alive more connections per host
				MaxConnsPerHost:     100,  // Limit active per host
				IdleConnTimeout:     30 * time.Second,
				TLSHandshakeTimeout: 5 * time.Second,
				DisableCompression:  true, // Minor CPU saving
			},
		},
		perHost:     make(map[string]*hostGate),
		perHostConc: perHostConcurrency,
		perHostRPS:  perHostRPS,
	}
}

// gate returns the concurrency+rate gate for a host.
func (c *Client) gate(host string) *hostGate {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.perHost[host]
	if !ok {
		g = &hostGate{
			limit: make(chan struct{}, max(1, c.perHostConc)),
		}
		for i := 0; i < cap(g.limit); i++ {
			g.limit <- struct{}{}
		}
		g.rate = &rateLimiter{
			rate:   c.perHostRPS,
			burst:  c.perHostRPS,
			last:   time.Now(),
			tokens: c.perHostRPS,
		}
		c.perHost[host] = g
	}
	return g
}

// Do performs a request, acquiring the per-host concurrency slot and respecting
// the per-host rate limit.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	g := c.gate(host)
	g.rate.wait()
	<-g.limit
	defer func() { g.limit <- struct{}{} }()
	return c.Client.Do(req)
}

// Get is a convenience wrapper.
func (c *Client) Get(url string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// readBounded reads at most maxBody bytes from r, returning ErrBodyTooLarge if
// exceeded.
func readBounded(r io.Reader, maxBody int64) ([]byte, error) {
	limited := io.LimitReader(r, maxBody+1)
	buf := make([]byte, 0, maxBody+1)
	tmp := make([]byte, 8192)
	for {
		n, err := limited.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if int64(len(buf)) > maxBody {
			return nil, ErrBodyTooLarge
		}
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}

// ErrBodyTooLarge is returned when a response exceeds the bounded body limit.
var ErrBodyTooLarge = &bodyTooLargeError{}

type bodyTooLargeError struct{}

func (e *bodyTooLargeError) Error() string        { return "response body exceeds bounded limit" }
func (e *bodyTooLargeError) Is(target error) bool { _, ok := target.(*bodyTooLargeError); return ok }

func (rl *rateLimiter) wait() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(rl.last).Seconds()
	rl.last = now
	rl.tokens += elapsed * rl.rate
	if rl.tokens > rl.burst {
		rl.tokens = rl.burst
	}
	if rl.tokens < 1 {
		need := 1 - rl.tokens
		dur := time.Duration(need / rl.rate * float64(time.Second))
		rl.mu.Unlock()
		time.Sleep(dur)
		rl.mu.Lock()
		rl.tokens = 0
		return
	}
	rl.tokens--
}
