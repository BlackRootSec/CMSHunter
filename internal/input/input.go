// Package input parses and normalizes scan target files. It reads a TXT file
// with one target per line, supports domains and IP addresses (IPv4/IPv6),
// strips schemes and comments, deduplicates entries, and separates domain
// targets from direct IP targets.
package input

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

// Target is a normalized scan target.
type Target struct {
	Value string // normalized host or IP
	IsIP  bool   // true if Value is an IP address
}

// ParseFile reads path and returns normalized domain targets and IP targets,
// in order of first appearance with duplicates removed.
func ParseFile(path string) (domains []Target, ips []Target, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		norm := normalize(line)
		if norm == "" {
			continue
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true

		t := Target{Value: norm}
		if isIP(norm) {
			t.IsIP = true
			ips = append(ips, t)
		} else {
			domains = append(domains, t)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return domains, ips, nil
}

// normalize strips protocol prefixes, trailing slashes, and any path
// component, returning the host (possibly with port) or IP.
func normalize(s string) string {
	s = strings.TrimSpace(s)
	// Strip protocol prefixes case-insensitively.
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") {
		s = s[7:]
	} else if strings.HasPrefix(lower, "https://") {
		s = s[8:]
	}
	s = strings.TrimSuffix(s, "/")
	if idx := strings.Index(s, "/"); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(s)
}

// hostPart returns the hostname/IP portion of s, stripping any trailing port.
// Bare IPv6 addresses are returned as-is since SplitHostPort handles bracketed
// forms (e.g. "[::1]:8080") and falls back to s for unbracketed values.
func hostPart(s string) string {
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

// isIP reports whether s is a valid IPv4 or IPv6 address, ignoring any port.
func isIP(s string) bool {
	_, err := netip.ParseAddr(hostPart(s))
	return err == nil
}

// ValidateIPv4 reports whether s is a valid IPv4 address.
func ValidateIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4()
}

// ValidateIPv6 reports whether s is a valid IPv6 address.
func ValidateIPv6(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is6()
}

// IsValidDomain reports whether s looks like a valid domain name.
func IsValidDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.Contains(s, " ") {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	parts := strings.Split(s, ".")
	for _, p := range parts {
		if p == "" || len(p) > 63 {
			return false
		}
		for _, c := range p {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

var _ = fmt.Sprintf // keep fmt imported for potential error formatting
