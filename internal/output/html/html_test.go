package html

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vasops/vulnwatch/internal/report"
	"github.com/vasops/vulnwatch/internal/report/reporttest"
)

var update = flag.Bool("update", false, "update golden files")

func TestGolden(t *testing.T) {
	cases := map[string]report.Report{"report.golden.html": reporttest.Sample(), "empty.golden.html": reporttest.Empty()}
	for name, rep := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Bytes(rep)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", name)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("%s mismatch (run go test -update)", name)
			}
		})
	}
}

func TestSelfContainedAndEscaped(t *testing.T) {
	b, err := Bytes(reporttest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// The only <link> is the inline (data:) favicon.
	inline := strings.ReplaceAll(s, `<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,`, "")
	for _, bad := range []string{"<script", "<link ", "@import", "src=", "http-equiv"} {
		if strings.Contains(inline, bad) {
			t.Errorf("external/active content %q in HTML", bad)
		}
	}
	if strings.Contains(s, "<redirect_uri>") || !strings.Contains(s, "&lt;redirect_uri&gt;") || !strings.Contains(s, "prefers-color-scheme") {
		t.Error("escaping or dark mode missing")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "r.html")
	if err := New(path).Render(context.Background(), reporttest.Sample()); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != s {
		t.Errorf("the written file is %d bytes, the rendered report %d", len(written), len(s))
	}
	// The report names internal hosts and carries triage summaries.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode %o, want 600", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("a temp file survived the atomic write: %v", entries)
	}
}
