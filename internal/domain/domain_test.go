package domain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cmshunter/internal/cms"
	httpint "cmshunter/internal/http"
	"cmshunter/internal/model"
	"cmshunter/internal/output"
)

// fakeResolver returns a fixed IP for any hostname, so the domain scanner can
// run without real DNS.
type fakeResolver struct{ ips map[string][]string }

func (f *fakeResolver) ResolveHosts(ctx context.Context, hosts []string) (map[string][]string, error) {
	out := make(map[string][]string, len(hosts))
	for _, h := range hosts {
		out[h] = f.ips[h]
	}
	return out, nil
}

func (f *fakeResolver) HostIPs(ctx context.Context, host string) ([]string, error) {
	return f.ips[host], nil
}

func TestBuildURLs(t *testing.T) {
	got := buildURLs("example.com")
	if len(got) != 2 {
		t.Fatalf("expected 2 URLs, got %d", len(got))
	}
	if got[0] != "http://example.com" {
		t.Errorf("got[0] = %q, want http://example.com", got[0])
	}
	if got[1] != "https://example.com" {
		t.Errorf("got[1] = %q, want https://example.com", got[1])
	}
}

func TestToModelCMS(t *testing.T) {
	in := []cms.Result{{
		Name:       "WordPress",
		Version:    "6.4",
		Vendor:     "WordPress.org",
		Category:   "blog",
		URLs:       []string{"http://example.com/"},
		Signals:    []string{"generator:WordPress"},
		Confidence: 0.92,
		Status:     "confirmed",
	}}
	out := toModelCMS(in)
	if len(out) != 1 {
		t.Fatalf("expected 1 result, got %d", len(out))
	}
	if out[0].Name != "WordPress" {
		t.Errorf("Name = %q, want WordPress", out[0].Name)
	}
	if out[0].Confidence != 0.92 {
		t.Errorf("Confidence = %v, want 0.92", out[0].Confidence)
	}
	if out[0].Status != "confirmed" {
		t.Errorf("Status = %q, want confirmed", out[0].Status)
	}
}

func TestOutputIntegration_CMSAndUnknown(t *testing.T) {
	outDir := t.TempDir()
	w, err := output.New(outDir)
	if err != nil {
		t.Fatalf("output.New: %v", err)
	}

	cmsResult := model.CMSResult{
		Name:       "WordPress",
		Confidence: 0.9,
		Status:     "confirmed",
		Signals:    []string{"generator:WordPress"},
		URLs:       []string{"http://example.com/"},
	}
	w.RecordCMS("example.com", []string{"127.0.0.1"}, cmsResult)
	w.RecordUnknown("nosite.example")
	w.RecordIP("example.com", "127.0.0.1")

	stats := model.ScanStats{PerCMSDomainCounts: map[string]int{}}
	if err := w.Close(stats); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(w.Dir(), "wordpress.txt")); err != nil {
		t.Errorf("wordpress.txt missing after recording: %v", err)
	}
}

// startWordPressServer starts a local httptest server returning a WordPress
// page and returns its base URL.
func startWordPressServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><head>
<meta name="generator" content="WordPress 6.4">
</head><body>
<link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css">
</body></html>`))
	}))
}

func TestScanner_WordPressDetection_Integration(t *testing.T) {
	srv := startWordPressServer(t)
	defer srv.Close()

	outDir := t.TempDir()
	w, err := output.New(outDir)
	if err != nil {
		t.Fatalf("output.New: %v", err)
	}

	cli := httpint.NewClient(5*time.Second, 1<<20, 10, 10)
	detector := cms.New(cli)

	host := strings.TrimPrefix(srv.URL, "http://")
	scanner := New(&fakeResolver{ips: map[string][]string{host: {}}}, cli, detector, 10, w)

	hosts := []string{host}
	_, _, err = scanner.Scan(context.Background(), hosts)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if err := w.Close(model.ScanStats{PerCMSDomainCounts: map[string]int{}}); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(w.Dir(), "wordpress.txt")); err != nil {
		t.Errorf("wordpress.txt missing after WordPress detection: %v", err)
	}
}
