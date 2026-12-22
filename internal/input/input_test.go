package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFile_DomainsAndIPs(t *testing.T) {
	content := `example.com
127.0.0.1
# comment line

https://example.org/path/
http://192.168.1.1:8080
example.com
::1
`
	path := writeTempFile(t, content)
	domains, ips, err := ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}

	// Expect 3 domains: example.com, example.org, 192.168.1.1:8080 is an IP
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d: %v", len(domains), domains)
	}
	if domains[0].Value != "example.com" || domains[1].Value != "example.org" {
		t.Fatalf("unexpected domains: %v", domains)
	}

	if len(ips) != 3 {
		t.Fatalf("expected 3 IPs, got %d: %v", len(ips), ips)
	}
	if ips[0].Value != "127.0.0.1" || !ips[0].IsIP {
		t.Fatalf("unexpected ip[0]: %+v", ips[0])
	}
	if ips[1].Value != "192.168.1.1:8080" || !ips[1].IsIP {
		t.Fatalf("unexpected ip[1]: %+v", ips[1])
	}
	if ips[2].Value != "::1" || !ips[2].IsIP {
		t.Fatalf("unexpected ip[2]: %+v", ips[2])
	}
}

func TestParseFile_Deduplicates(t *testing.T) {
	content := `example.com
example.com
127.0.0.1
127.0.0.1
example.org
`
	path := writeTempFile(t, content)
	domains, ips, err := ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains after dedup, got %d", len(domains))
	}
	if len(ips) != 1 {
		t.Fatalf("expected 1 IP after dedup, got %d", len(ips))
	}
}

func TestParseFile_EmptyAndCommentsIgnored(t *testing.T) {
	content := `

# only comments and blank lines

# another comment
`
	path := writeTempFile(t, content)
	domains, ips, err := ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}
	if len(domains) != 0 || len(ips) != 0 {
		t.Fatalf("expected no targets from comments/blanks, got %d domains %d ips", len(domains), len(ips))
	}
}

func TestParseFile_FileNotFound(t *testing.T) {
	_, _, err := ParseFile("/nonexistent/path/to/file.txt")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestNormalize_StripsSchemeAndPath(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"https://example.com/", "example.com"},
		{"http://example.com/path/to/page", "example.com"},
		{"example.com", "example.com"},
		{"127.0.0.1:8888", "127.0.0.1:8888"},
		{"http://127.0.0.1:8888/", "127.0.0.1:8888"},
		{"[::1]:8080", "[::1]:8080"},
		{"HTTPS://Example.COM/", "example.com"},
		{"HTTPS://example.com/", "example.com"},
		{"  spaced  ", "spaced"},
	}
	for _, c := range cases {
		if got := normalize(c.in); got != c.want {
			t.Errorf("normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHostPart_StripsPort(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"127.0.0.1:8888", "127.0.0.1"},
		{"example.com:443", "example.com"},
		{"[::1]:8080", "::1"},
		{"example.com", "example.com"},
	}
	for _, c := range cases {
		if got := hostPart(c.in); got != c.want {
			t.Errorf("hostPart(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsIP_PortPreserved(t *testing.T) {
	if !isIP("127.0.0.1:8888") {
		t.Error("isIP(127.0.0.1:8888) should be true")
	}
	if !isIP("192.168.1.1") {
		t.Error("isIP(192.168.1.1) should be true")
	}
	if !isIP("::1") {
		t.Error("isIP(::1) should be true")
	}
	if isIP("example.com") {
		t.Error("isIP(example.com) should be false")
	}
	if isIP("not.an.ip.address") {
		t.Error("isIP(not.an.ip.address) should be false")
	}
}

func TestValidateIPv4(t *testing.T) {
	if !ValidateIPv4("127.0.0.1") {
		t.Error("ValidateIPv4(127.0.0.1) should be true")
	}
	if ValidateIPv4("256.0.0.1") {
		t.Error("ValidateIPv4(256.0.0.1) should be false")
	}
	if ValidateIPv4("::1") {
		t.Error("ValidateIPv4(::1) should be false")
	}
	if ValidateIPv4("example.com") {
		t.Error("ValidateIPv4(example.com) should be false")
	}
}

func TestValidateIPv6(t *testing.T) {
	if !ValidateIPv6("::1") {
		t.Error("ValidateIPv6(::1) should be true")
	}
	if ValidateIPv6("127.0.0.1") {
		t.Error("ValidateIPv6(127.0.0.1) should be false")
	}
	if ValidateIPv6("example.com") {
		t.Error("ValidateIPv6(example.com) should be false")
	}
}

func TestIsValidDomain(t *testing.T) {
	if !IsValidDomain("example.com") {
		t.Error("IsValidDomain(example.com) should be true")
	}
	if !IsValidDomain("sub.domain.example.com") {
		t.Error("IsValidDomain(sub.domain.example.com) should be true")
	}
	if IsValidDomain("") {
		t.Error("IsValidDomain(\"\") should be false")
	}
	if IsValidDomain("example.com ") {
		t.Error("IsValidDomain with space should be false")
	}
	if IsValidDomain(".example.com") {
		t.Error("IsValidDomain leading dot should be false")
	}
	if IsValidDomain("example.com.") {
		t.Error("IsValidDomain trailing dot should be false")
	}
	if IsValidDomain("ex..ample.com") {
		t.Error("IsValidDomain empty label should be false")
	}
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writeTempFile: %v", err)
	}
	return path
}

var _ = strings.TrimSpace
