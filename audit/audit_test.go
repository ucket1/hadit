package audit

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditScoresPresentHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	result, err := Audit(server.Client(), server.URL, DefaultHeaders)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if result.Score != 3 {
		t.Fatalf("score = %d, want 3", result.Score)
	}
	if result.MaxScore != 8 {
		t.Fatalf("max score = %d, want 8", result.MaxScore)
	}
	if len(result.Findings) != len(DefaultHeaders) {
		t.Fatalf("findings = %d, want %d", len(result.Findings), len(DefaultHeaders))
	}
}

func TestAuditWithoutHeadersScoresZero(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	result, err := Audit(server.Client(), server.URL, DefaultHeaders)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if result.Score != 0 {
		t.Fatalf("score = %d, want 0", result.Score)
	}
	if result.Pass(1) {
		t.Fatal("zero score should not pass a minimum of 1")
	}
}

func TestLoadURLsSkipsBlanksAndComments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "urls.txt")
	body := "# audit targets\n\nhttps://one.test\n  https://two.test  \n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	urls, err := LoadURLs(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(urls) != 2 {
		t.Fatalf("urls = %d, want 2", len(urls))
	}
	if urls[0] != "https://one.test" || urls[1] != "https://two.test" {
		t.Fatalf("unexpected urls: %v", urls)
	}
}

func TestSummarizeVerdict(t *testing.T) {
	result := Result{URL: "https://one.test", Score: 4, MaxScore: 8}
	if got := Summarize(result, 3); got != "pass 4/8 https://one.test" {
		t.Fatalf("summary = %q", got)
	}
	if got := Summarize(result, 5); got != "fail 4/8 https://one.test" {
		t.Fatalf("summary = %q", got)
	}
}
