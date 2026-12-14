package imageref

import (
	"strings"
	"testing"
)

// Image references come from every pod in the cluster.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"quay.io/keycloak/keycloak:26.7.0", "docker.io/library/redis:8@sha256:abc", "localhost:5000/x", "registry/x:RELEASE.2024-10-02T17-50-41Z", "x:v1.17.8-ubuntu20.04", "", ":", "@", "a//b:"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r := Parse(s)
		_ = r.Version()
		_ = r.Matches(Parse("quay.io/keycloak/keycloak"))
		// A parsed reference is always fully qualified, and re-parsing its
		// own String() must land on the same reference: Repository() is
		// what the catalog, the ignore list and the state key compare.
		if r.Registry == "" {
			t.Fatalf("Parse(%q) left the registry empty", s)
		}
		if strings.Contains(r.Path, " ") != strings.Contains(strings.TrimSpace(s), " ") {
			t.Fatalf("Parse(%q) invented or lost whitespace in path %q", s, r.Path)
		}
		again := Parse(r.String())
		if again.Registry != r.Registry || again.Path != r.Path || again.Tag != r.Tag {
			t.Fatalf("Parse(%q) = %+v, re-parsing its String() %q gives %+v", s, r, r.String(), again)
		}
		// Matching is reflexive: an image is always an image of its own
		// repository, whatever the input looked like.
		if !r.Matches(Parse(r.Repository())) {
			t.Fatalf("Parse(%q) = %+v does not match its own repository %q", s, r, r.Repository())
		}
	})
}
