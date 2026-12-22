// Package dns resolves domain names to IPv4 and IPv6 addresses. It caches
// results in memory so repeated lookups of the same name do not re-query the
// network, and validates addresses before returning them.
package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Resolver caches DNS results keyed by host name.
type Resolver struct {
	mu    sync.RWMutex
	cache map[string]*lookup
	net   *net.Resolver
}

// lookup holds one cached resolution result.
type lookup struct {
	ipv4 []netip.Addr
	ipv6 []netip.Addr
	err  error
	at   time.Time
}

// NewResolver builds a resolver with default Go resolution behaviour and a
// 15-minute cache TTL.
func NewResolver() *Resolver {
	return &Resolver{
		cache: make(map[string]*lookup),
		net:   net.DefaultResolver,
	}
}

// Resolve returns the IPv4 and IPv6 addresses for a host.
func (r *Resolver) Resolve(ctx context.Context, host string) (ipv4, ipv6 []netip.Addr, err error) {
	r.mu.RLock()
	c, ok := r.cache[host]
	r.mu.RUnlock()
	if ok && time.Since(c.at) < 15*time.Minute {
		return c.ipv4, c.ipv6, c.err
	}

	r.mu.Lock()
	if c, ok = r.cache[host]; ok && time.Since(c.at) < 15*time.Minute {
		r.mu.Unlock()
		return c.ipv4, c.ipv6, c.err
	}
	r.mu.Unlock()

	ips, err := r.net.LookupIP(ctx, "ip", host)
	if err != nil {
		c := &lookup{ipv4: nil, ipv6: nil, err: err, at: time.Now()}
		r.mu.Lock()
		r.cache[host] = c
		r.mu.Unlock()
		return nil, nil, err
	}

	for _, ip := range ips {
		parsed, err := netip.ParseAddr(ip.String())
		if err != nil {
			continue
		}
		if parsed.Is4() {
			ipv4 = append(ipv4, parsed)
		} else if parsed.Is6() {
			ipv6 = append(ipv6, parsed)
		}
	}

	c = &lookup{ipv4: ipv4, ipv6: ipv6, err: nil, at: time.Now()}
	r.mu.Lock()
	r.cache[host] = c
	r.mu.Unlock()
	return ipv4, ipv6, nil
}

// HostIPs returns all addresses (v4+v6) for host as strings.
func (r *Resolver) HostIPs(ctx context.Context, host string) ([]string, error) {
	ipv4, ipv6, err := r.Resolve(ctx, host)
	out := make([]string, 0, len(ipv4)+len(ipv6))
	if err != nil {
		return nil, err
	}
	for _, ip := range append(ipv4, ipv6...) {
		out = append(out, ip.String())
	}
	return out, nil
}

// ResolveHosts resolves every host and de-duplicates the IP strings across hosts.
func (r *Resolver) ResolveHosts(ctx context.Context, hosts []string) (map[string][]string, error) {
	out := make(map[string][]string, len(hosts))
	for _, h := range hosts {
		ips, err := r.HostIPs(ctx, h)
		if err != nil {
			out[h] = nil
			continue
		}
		seen := make(map[string]bool)
		uniq := make([]string, 0, len(ips))
		for _, ip := range ips {
			if !seen[ip] {
				seen[ip] = true
				uniq = append(uniq, ip)
			}
		}
		out[h] = uniq
	}
	return out, nil
}

// IsValidIP reports whether s parses as a valid IPv4 or IPv6 address.
func IsValidIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// IsPrivate reports whether the IP address is in a private/reserved range.
func IsPrivate(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified()
}
