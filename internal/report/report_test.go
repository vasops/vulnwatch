package report_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vasops/vulnwatch/internal/report"
	"github.com/vasops/vulnwatch/internal/report/reporttest"
)

func TestBuild(t *testing.T) {
	r := reporttest.Sample()
	if r.NotRelevant != 1 || r.Total() != 2 || r.Empty() {
		t.Fatalf("counts: not_relevant=%d total=%d", r.NotRelevant, r.Total())
	}
	if len(r.Groups) != 2 || r.Groups[0].Priority != "P1" || r.Groups[1].Priority != "P3" {
		t.Fatalf("groups: %+v", r.Groups)
	}
	items := r.Items()
	if items[0].Change != "new" || items[1].Change == "new" || items[1].Triaged {
		t.Fatalf("items: %+v", items)
	}
	if !reporttest.Empty().Empty() {
		t.Fatal("empty report not empty")
	}
}

func TestFailedSources(t *testing.T) {
	r := report.Report{Warnings: []string{"osv/keycloak: timeout", "nvd/keycloak: HTTP 503", "osv/argocd: timeout", "kev (enrichment): refused"}}
	if got := strings.Join(r.FailedSources(), ","); got != "kev,nvd,osv" {
		t.Fatal(got)
	}
	if got := (report.Report{}).FailedSources(); got != nil {
		t.Fatal(got)
	}
}

func TestCurrentOpenCounts(t *testing.T) {
	// Sample: new P1 + updated P3 listed, P1 + P3 still open.
	got := map[string]int{}
	for _, c := range reporttest.Sample().CurrentOpenCounts() {
		got[c.Priority] = c.Count
	}
	if got["P1"] != 2 || got["P2"] != 0 || got["P3"] != 2 || got["P4"] != 0 {
		t.Fatalf("counts: %v", got)
	}
}

// Every channel tells the operator the same thing about an open finding, so
// the wording is pinned once here rather than per sink.
func TestAction(t *testing.T) {
	tests := []struct {
		name string
		in   report.OpenItem
		want string
	}{
		{"triaged: Claude's action wins", report.OpenItem{Action: "Patch now.", Fixed: []string{"1.2.3"}}, "Patch now."},
		{"untriaged: from the fixed versions", report.OpenItem{Fixed: []string{"1.2.3", "1.1.9"}}, "Upgrade to a fixed version: 1.2.3, 1.1.9."},
		{"no action and no fix", report.OpenItem{}, "No fix released yet: check the advisory for mitigations."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := report.Action(tt.in); got != tt.want {
				t.Errorf("got %q want %q", got, tt.want)
			}
		})
	}
}

// Exploitation sorts the alarming findings to the top, within one priority.
// Pinned per field because the comparator takes its arguments in an order
// that is easy to transpose, and a transposed one buries exactly the
// findings the report exists to surface.
func TestBoolFirstPutsTrueFirst(t *testing.T) {
	if got := report.BoolFirst(true, false); got >= 0 {
		t.Errorf("BoolFirst(true, false) = %d, want a negative number (true sorts first)", got)
	}
	if got := report.BoolFirst(false, true); got <= 0 {
		t.Errorf("BoolFirst(false, true) = %d, want a positive number", got)
	}
	if got := report.BoolFirst(true, true); got != 0 {
		t.Errorf("BoolFirst(true, true) = %d, want 0", got)
	}
}

// The same ordering, asserted through Build on items built for it: within
// one priority, KEV outranks a public exploit, which outranks neither.
// Built here rather than read off the sample report, which happens to hold
// no same-priority pair that differs in these fields — such a check passes
// whichever way the comparator is wired.
func TestOpenFindingsSortExploitedFirst(t *testing.T) {
	item := func(id string, kev, exploit bool) report.OpenItem {
		return report.OpenItem{ID: id, Priority: "P2", Product: "p", KEV: kev, PublicExploit: exploit}
	}
	plain, exploited, kev := item("CVE-2026-0003", false, false), item("CVE-2026-0002", false, true), item("CVE-2026-0001", true, false)
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	r := report.Build(report.Meta{
		GeneratedAt: now, Since: now, Until: now,
		Open: []report.OpenItem{plain, exploited, kev},
	}, nil)
	var got []string
	for _, it := range r.Open {
		got = append(got, it.ID)
	}
	want := []string{kev.ID, exploited.ID, plain.ID}
	if !slices.Equal(got, want) {
		t.Errorf("open order = %v, want %v (KEV first, then a public exploit)", got, want)
	}
}
