package discover

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/vasops/vulnwatch/internal/httpx"
	"github.com/vasops/vulnwatch/internal/match"
)

// KernelLookup finds the source package that built a node's running kernel
// and its exact version, which uname -r doesn't hold on every distribution:
// Debian 12 shows only the ABI (6.1.0-28-amd64), Debian 13 no revision
// (6.12.48+deb13-amd64), Ubuntu no upload (6.8.0-71-generic). The package
// is empty for the distribution's default (linux).
type KernelLookup interface {
	Kernel(ctx context.Context, release, uname string) (pkg, version string, err error)
}

// KernelLookups are the lookups per distribution (sources.os.kernel_lookup);
// an empty URL turns one off.
func KernelLookups(urls map[string]string, client *httpx.Client) map[string]KernelLookup {
	out := map[string]KernelLookup{}
	for name, u := range urls {
		if u == "" {
			continue
		}
		base := strings.TrimRight(u, "/")
		switch name {
		case "debian":
			out[name] = &debianSnapshot{baseURL: base, client: client}
		case "ubuntu":
			out[name] = &launchpad{baseURL: base, client: client}
		}
	}
	return out
}

// debianSnapshot looks kernels up in snapshot.debian.org, which keeps every
// package ever published, so old kernels still resolve.
type debianSnapshot struct {
	baseURL string
	client  *httpx.Client
}

func (d *debianSnapshot) Kernel(ctx context.Context, _, uname string) (string, string, error) {
	var resp struct {
		Result []struct {
			Source        string `json:"source"`
			BinaryVersion string `json:"binary_version"`
		} `json:"result"`
	}
	if _, err := d.client.GetJSON(ctx, d.baseURL+"/mr/binary/"+url.PathEscape("linux-image-"+uname)+"/", nil, &resp); err != nil {
		return "", "", err
	}
	var versions []string
	for _, r := range resp.Result {
		if r.Source == "linux" || strings.HasPrefix(r.Source, "linux-signed-") {
			versions = append(versions, r.BinaryVersion)
		}
	}
	if len(versions) == 0 {
		return "", "", fmt.Errorf("linux-image-%s: not built from the linux package", uname)
	}
	return "", lowest(versions), nil
}

// launchpad looks kernels up in Launchpad's Ubuntu archive. One kernel
// (6.8.0-1020-aws) is built by different packages per release, e.g.
// linux-aws on 24.04 and linux-aws-6.8 (HWE) on 22.04.
type launchpad struct {
	baseURL string
	client  *httpx.Client
	series  map[string]string // 24.04 -> noble
}

func (l *launchpad) Kernel(ctx context.Context, release, uname string) (string, string, error) {
	if l.series == nil {
		var resp struct {
			Entries []struct {
				Version string `json:"version"`
				Name    string `json:"name"`
			} `json:"entries"`
		}
		if _, err := l.client.GetJSON(ctx, l.baseURL+"/ubuntu/series", nil, &resp); err != nil {
			return "", "", err
		}
		l.series = map[string]string{}
		for _, e := range resp.Entries {
			l.series[e.Version] = e.Name
		}
	}
	codename, ok := l.series[release]
	if !ok {
		return "", "", fmt.Errorf("ubuntu %s: no such release in Launchpad", release)
	}
	q := url.Values{"ws.op": {"getPublishedBinaries"}, "binary_name": {"linux-image-" + uname}, "exact_match": {"true"}, "ws.size": {"300"}}
	var resp struct {
		Entries []struct {
			Series  string `json:"distro_arch_series_link"`
			Source  string `json:"source_package_name"`
			Version string `json:"binary_package_version"`
			Pocket  string `json:"pocket"`
		} `json:"entries"`
	}
	if _, err := l.client.GetJSON(ctx, l.baseURL+"/ubuntu/+archive/primary?"+q.Encode(), nil, &resp); err != nil {
		return "", "", err
	}
	byPkg := map[string][]string{}
	for _, e := range resp.Entries {
		if e.Pocket == "Proposed" || !strings.Contains(e.Series, "/ubuntu/"+codename+"/") {
			continue
		}
		pkg := strings.Replace(e.Source, "linux-signed", "linux", 1)
		byPkg[pkg] = append(byPkg[pkg], e.Version)
	}
	if len(byPkg) != 1 {
		return "", "", fmt.Errorf("linux-image-%s: %d source packages in ubuntu %s, want 1", uname, len(byPkg), codename)
	}
	for pkg, versions := range byPkg {
		if pkg == "linux" {
			pkg = ""
		}
		return pkg, lowest(versions), nil
	}
	return "", "", nil
}

// lowest is the oldest of the versions: when one kernel was published as
// several packages, the oldest has the most open fixes.
func lowest(versions []string) string {
	out := versions[0]
	for _, v := range versions[1:] {
		va, ea := match.ParseVersion(v)
		vb, eb := match.ParseVersion(out)
		if (ea == nil && eb == nil && va.LessThan(vb)) || ((ea != nil || eb != nil) && v < out) {
			out = v
		}
	}
	return out
}
