package httpx

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vasops/vulnwatch/internal/config"
)

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.example.com/v1/cves?apiKey=s3cret&page=2": "https://api.example.com/v1/cves?apiKey=xxxxx&page=xxxxx",
		"https://user:s3cret@pg.example.com:9091/metrics":      "https://user:xxxxx@pg.example.com:9091/metrics",
		"https://s3cret@github.com/org/repo":                   "https://xxxxx@github.com/org/repo",
		"https://example.com/feed.xml#token=s3cret":            "https://example.com/feed.xml",
		"https://example.com/feed.xml?flag":                    "https://example.com/feed.xml?flag",
		"https://example.com/plain":                            "https://example.com/plain",
		"http://[::1%zz/x?k=s3cret":                            "<invalid URL>",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactText(t *testing.T) {
	in := `Get "https://u:s3cret@h.example/x?token=s3cret": dial tcp: refused; parse https://h.example/feed?key=s3cret: EOF`
	got := RedactText(in)
	if strings.Contains(got, "s3cret") {
		t.Fatalf("secret left: %s", got)
	}
	want := `Get "https://u:xxxxx@h.example/x?token=xxxxx": dial tcp: refused; parse https://h.example/feed?key=xxxxx: EOF`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if s := "no url here"; RedactText(s) != s {
		t.Fatal("text without URLs must stay")
	}
}

func TestRedactError(t *testing.T) {
	base := context.DeadlineExceeded
	err := RedactError(errors.Join(errors.New("GET https://h.example/?apiKey=s3cret"), base))
	if strings.Contains(err.Error(), "s3cret") || !errors.Is(err, base) {
		t.Fatalf("got %v (is deadline: %v)", err, errors.Is(err, base))
	}
	if RedactError(nil) != nil || RedactError(base) != base { //nolint:errorlint // the same error, not wrapped
		t.Fatal("errors without URLs must pass through")
	}
}

// Transport errors, StatusError and the retry log must not carry the query
// token or the password.
func TestNoCredentialsInErrorsAndLogs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := New(config.HTTP{Timeout: config.Duration(5 * time.Second), Retries: 2, RetryBackoff: config.Duration(time.Millisecond)}, "t", logger)

	withCreds := strings.Replace(srv.URL, "://", "://user:pw-s3cret@", 1) + "/x?token=q-s3cret#frag-s3cret"
	var out any
	_, err := c.GetJSON(context.Background(), withCreds, nil, &out)
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("want StatusError, got %v", err)
	}

	// A refused connection: the transport error quotes the URL.
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := strings.Replace(closed.URL, "://", "://user:pw-s3cret@", 1) + "/x?token=q-s3cret"
	closed.Close()
	_, err2 := c.GetJSON(context.Background(), closedURL, nil, &out)
	if err2 == nil {
		t.Fatal("want a connection error")
	}

	for name, s := range map[string]string{"status error": err.Error(), "transport error": err2.Error(), "logs": logs.String()} {
		if strings.Contains(s, "s3cret") {
			t.Errorf("%s leaks a credential: %s", name, s)
		}
	}
	if !strings.Contains(logs.String(), "token=xxxxx") {
		t.Errorf("retry log should name the redacted URL: %s", logs.String())
	}
}

func TestRedactSecretURL(t *testing.T) {
	for in, want := range map[string]string{
		// The path is the credential: Slack and Discord incoming webhooks.
		"https://hooks.slack.com/services/T000/B000/s3cret": "https://hooks.slack.com/xxxxx",
		"https://discord.com/api/webhooks/123/s3cret":       "https://discord.com/xxxxx",
		// A bare "/" path carries nothing, so only the query is redacted.
		"https://hook.example.com/?sig=s3cret":   "https://hook.example.com/?xxxxx",
		"https://user:s3cret@hook.example.com/p": "https://xxxxx@hook.example.com/xxxxx",
		"https://hook.example.com":               "https://hook.example.com",
		"https://hook.example.com/":              "https://hook.example.com/",
		"https://hook.example.com/p#s3cret":      "https://hook.example.com/xxxxx",
		"http://[::1%zz/x":                       "<invalid URL>",
	} {
		if got := RedactSecretURL(in); got != want {
			t.Errorf("RedactSecretURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// The host stays so an operator can still see where a post went; nothing
// after it does.
func TestRedactSecretURLKeepsTheHost(t *testing.T) {
	got := RedactSecretURL("https://hooks.slack.com/services/T000/B000/s3cret")
	if !strings.Contains(got, "hooks.slack.com") {
		t.Errorf("%q dropped the host", got)
	}
	if strings.Contains(got, "s3cret") || strings.Contains(got, "T000") {
		t.Errorf("%q still carries the path", got)
	}
}

func TestRedactSecretText(t *testing.T) {
	in := `POST https://hooks.slack.com/services/T000/B000/s3cret: HTTP 500`
	got := RedactSecretText(in)
	if strings.Contains(got, "s3cret") || strings.Contains(got, "B000") {
		t.Errorf("RedactSecretText left the path: %q", got)
	}
	if !strings.Contains(got, "hooks.slack.com") || !strings.Contains(got, "HTTP 500") {
		t.Errorf("RedactSecretText lost the host or the status: %q", got)
	}
}

// A client built with WithSecretURLs redacts the path everywhere it reports
// a URL: the status error, and the retry logger the retrying client drives.
func TestWithSecretURLsRedactsErrorsAndRetryLogs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	var logged bytes.Buffer
	c := New(config.HTTP{Retries: 1, RetryBackoff: config.Duration(time.Millisecond), Timeout: config.Duration(5 * time.Second)},
		"test", slog.New(slog.NewTextHandler(&logged, nil))).WithSecretURLs()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/services/T000/B000/s3cret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.Do(req); err == nil {
		t.Fatal("want an error from the failing endpoint")
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("the error carries the secret path: %v", err)
	}
	if strings.Contains(logged.String(), "s3cret") {
		t.Errorf("the retry log carries the secret path:\n%s", logged.String())
	}
}

// A transport error (refused connection, DNS, TLS) carries the URL it
// dialled, and never reaches the status path that StatusError redacts. For a
// client whose URL is its credential that is the likeliest leak of all,
// because an unreachable endpoint fails this way on every run.
func TestWithSecretURLsRedactsTransportErrors(t *testing.T) {
	// A listener that is closed straight away gives a refused connection on
	// a port nothing else holds.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	dead := srv.URL
	srv.Close()

	var logged bytes.Buffer
	c := New(config.HTTP{Retries: 0, RetryBackoff: config.Duration(time.Millisecond), Timeout: config.Duration(2 * time.Second)},
		"test", slog.New(slog.NewTextHandler(&logged, nil))).WithSecretURLs()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, dead+"/services/T000/B000/s3cret", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Do(req)
	if err == nil {
		t.Fatal("want a transport error from the closed port")
	}
	if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "B000") {
		t.Errorf("the transport error carries the secret path: %v", err)
	}
	if strings.Contains(logged.String(), "s3cret") {
		t.Errorf("the log carries the secret path:\n%s", logged.String())
	}
}

// Download reads cfg.Timeout as its ResponseHeaderTimeout, so a client
// narrowed with WithTimeout must apply the new budget there too; otherwise a
// slow endpoint keeps the old, longer one.
func TestWithTimeoutRebuildsTheDownloadClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second) // far longer than the narrowed budget
		w.Write([]byte("late"))
	}))
	defer srv.Close()

	wide := New(config.HTTP{Retries: 0, RetryBackoff: config.Duration(time.Millisecond), Timeout: config.Duration(30 * time.Second)}, "test", nil)
	narrow := wide.WithTimeout(50 * time.Millisecond)

	var buf bytes.Buffer
	_, err := narrow.Download(context.Background(), srv.URL, &buf, 1<<20)
	if err == nil {
		t.Fatal("want a timeout: the download client kept the old 30s budget")
	}
}
