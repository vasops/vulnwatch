package logx

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestAuditLevel(t *testing.T) {
	var buf bytes.Buffer
	lvl, err := ParseLevel("audit")
	if err != nil {
		t.Fatal(err)
	}
	log, err := New(&buf, "json", lvl)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("progress")
	Audit(context.Background(), log, "finding reported", "id", "CVE-1")
	log.Warn("source failed")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit level keeps audit and warn, not info:\n%s", buf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil || rec["level"] != "AUDIT" || rec["id"] != "CVE-1" {
		t.Fatalf("audit record: %v %v", rec, err)
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Fatal("unknown level must fail")
	}
	if _, err := New(&buf, "xml", lvl); err == nil {
		t.Fatal("unknown format must fail")
	}
}

// Every documented level name parses, including the aliases and the empty
// string that --log-level leaves when it is not set: a silent default to
// info on a typo would hide every message the operator asked for.
func TestParseLevel(t *testing.T) {
	tests := []struct {
		in   string
		want slog.Level
		err  bool
	}{
		{"debug", slog.LevelDebug, false},
		{"DEBUG", slog.LevelDebug, false},
		{" info ", slog.LevelInfo, false},
		{"", slog.LevelInfo, false},
		{"audit", LevelAudit, false},
		{"warn", slog.LevelWarn, false},
		{"warning", slog.LevelWarn, false},
		{"error", slog.LevelError, false},
		{"verbose", 0, true},
		{"trace", 0, true},
		{"info,debug", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseLevel(tt.in)
			if tt.err {
				if err == nil {
					t.Fatalf("want an error, got %v", got)
				}
				for _, l := range Levels {
					if !strings.Contains(err.Error(), l) {
						t.Errorf("the error must list %q: %v", l, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %v want %v", got, tt.want)
			}
		})
	}
}
