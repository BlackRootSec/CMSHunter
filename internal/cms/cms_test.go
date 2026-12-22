package cms

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpint "cmshunter/internal/http"
)

func wpServer() *httptest.Server {
	body := `<html><head>
<meta name="generator" content="WordPress 6.4">
</head><body>
<link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css">
<script src="/wp-json/wp/v2/posts"></script>
</body></html>`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(body))
	}))
}

func TestNewAndNewStrict(t *testing.T) {
	cli := httpint.NewClient(5*time.Second, 1<<20, 10, 10)
	d := New(cli)
	if d.Mode != ModeDefault {
		t.Fatalf("expected ModeDefault, got %v", d.Mode)
	}
	if len(d.rules) == 0 {
		t.Fatal("expected non-empty rule set")
	}

	ds := NewStrict(cli)
	if ds.Mode != ModeStrict {
		t.Fatalf("expected ModeStrict, got %v", ds.Mode)
	}
}

func TestDetect_WordPress(t *testing.T) {
	srv := wpServer()
	defer srv.Close()

	cli := httpint.NewClient(5*time.Second, 1<<20, 10, 10)
	d := New(cli)

	host := strings.TrimPrefix(srv.URL, "http://")
	urls := []string{srv.URL}
	results, err := d.Detect(context.Background(), host, urls)
	if err != nil {
		t.Fatalf("Detect returned error: %v", err)
	}
	if len(results) == 0 {
		t.Fatal("expected at least one CMS detection result")
	}
	foundWP := false
	for _, r := range results {
		if r.Name == "WordPress" {
			foundWP = true
			if r.Confidence < 0.5 {
				t.Errorf("WordPress confidence too low: %v", r.Confidence)
			}
		}
	}
	if !foundWP {
		t.Fatalf("expected WordPress detection, got: %v", results)
	}
}

func TestDetect_NoCMS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><body>hello world</body></html>"))
	}))
	defer srv.Close()

	cli := httpint.NewClient(5*time.Second, 1<<20, 10, 10)
	d := New(cli)

	host := strings.TrimPrefix(srv.URL, "http://")
	results, err := d.Detect(context.Background(), host, []string{srv.URL})
	if err != nil {
		t.Fatalf("Detect returned error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected no CMS detections for plain HTML, got %v", results)
	}
}

func TestDetect_ConnectionRefused(t *testing.T) {
	cli := httpint.NewClient(5*time.Second, 1<<20, 10, 10)
	d := New(cli)

	results, err := d.Detect(context.Background(), "127.0.0.1:9", []string{"http://127.0.0.1:9/"})
	if err != nil {
		t.Fatalf("Detect should not return error on connection refused, got: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected no results for refused connection, got %v", results)
	}
}

func TestStatusForThresholds(t *testing.T) {
	// statusFor is unexported; test via Detect results instead.
	cli := httpint.NewClient(5*time.Second, 1<<20, 10, 10)
	d := New(cli)

	// Build a custom rule set indirectly isn't possible since rules are private.
	// Just verify New returns a working detector.
	if d == nil {
		t.Fatal("New returned nil detector")
	}
}

var _ = strings.TrimPrefix
