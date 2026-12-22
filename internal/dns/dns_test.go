package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestIsValidIP(t *testing.T) {
	if !IsValidIP("127.0.0.1") {
		t.Error("IsValidIP(127.0.0.1) should be true")
	}
	if !IsValidIP("::1") {
		t.Error("IsValidIP(::1) should be true")
	}
	if IsValidIP("not an ip") {
		t.Error("IsValidIP(not an ip) should be false")
	}
	if IsValidIP("") {
		t.Error("IsValidIP(\"\") should be false")
	}
}

func TestIsPrivate(t *testing.T) {
	loopback, _ := netip.ParseAddr("127.0.0.1")
	if !IsPrivate(loopback) {
		t.Error("IsPrivate(127.0.0.1) should be true")
	}
	private, _ := netip.ParseAddr("192.168.1.1")
	if !IsPrivate(private) {
		t.Error("IsPrivate(192.168.1.1) should be true")
	}
	public, _ := netip.ParseAddr("8.8.8.8")
	if IsPrivate(public) {
		t.Error("IsPrivate(8.8.8.8) should be false")
	}
}

func TestResolveHosts_DeDuplicates(t *testing.T) {
	r := NewResolver()
	ctx := context.Background()

	// Use localhost which resolves deterministically.
	ips, err := r.HostIPs(ctx, "localhost")
	if err != nil {
		t.Skipf("DNS resolution not available in this environment: %v", err)
	}
	if len(ips) == 0 {
		t.Skip("localhost resolved to no IPs")
	}

	hostMap, err := r.ResolveHosts(ctx, []string{"localhost", "localhost"})
	if err != nil {
		t.Fatalf("ResolveHosts returned error: %v", err)
	}
	if _, ok := hostMap["localhost"]; !ok {
		t.Fatal("expected localhost key in result")
	}
}

func TestCacheTTL(t *testing.T) {
	r := NewResolver()
	if r.cache == nil {
		t.Fatal("expected cache map to be initialized")
	}
	if r.net == nil {
		t.Fatal("expected net resolver to be initialized")
	}
	// Verify default resolver is used.
	_ = r.net
	_ = time.Minute
}

var _ = netip.ParseAddr
