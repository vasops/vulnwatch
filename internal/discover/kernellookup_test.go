package discover

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vasops/vulnwatch/internal/config"
	"github.com/vasops/vulnwatch/internal/httpx"
)

func testClient() *httpx.Client {
	return httpx.New(config.HTTP{Timeout: config.Duration(5 * time.Second), MaxResponseBytes: 1 << 20}, "test", nil)
}

func TestDebianSnapshot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mr/binary/linux-image-6.1.0-28-amd64/":
			_, _ = w.Write([]byte(`{"result":[{"binary_version":"6.1.119-1","source":"linux-signed-amd64","version":"6.1.119+1"}]}`))
		case "/mr/binary/linux-image-6.12.48+deb13-cloud-amd64/":
			_, _ = w.Write([]byte(`{"result":[{"binary_version":"6.12.48-2","source":"linux"},{"binary_version":"6.12.48-1","source":"linux"}]}`))
		case "/mr/binary/linux-image-6.1.0-9-custom/":
			_, _ = w.Write([]byte(`{"result":[{"binary_version":"1.0","source":"my-kernel"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := KernelLookups(map[string]string{"debian": srv.URL + "/"}, testClient())["debian"]
	ctx := context.Background()
	for uname, want := range map[string]string{"6.1.0-28-amd64": "6.1.119-1", "6.12.48+deb13-cloud-amd64": "6.12.48-1"} {
		if pkg, v, err := d.Kernel(ctx, "12", uname); err != nil || pkg != "" || v != want {
			t.Errorf("%s: got %q %q, %v, want %q", uname, pkg, v, err, want)
		}
	}
	for _, uname := range []string{"6.1.0-9-custom", "6.1.0-99-amd64"} {
		if _, v, err := d.Kernel(ctx, "12", uname); err == nil {
			t.Errorf("%s: got %q, want an error", uname, v)
		}
	}
}

func TestLaunchpad(t *testing.T) {
	entry := func(series, source, version, pocket string) string {
		return `{"distro_arch_series_link":"https://api.launchpad.net/1.0/ubuntu/` + series + `/amd64","source_package_name":"` + source + `","binary_package_version":"` + version + `","pocket":"` + pocket + `"}`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/1.0/ubuntu/series" {
			_, _ = w.Write([]byte(`{"entries":[{"version":"24.04","name":"noble"},{"version":"22.04","name":"jammy"}]}`))
			return
		}
		if r.URL.Path != "/1.0/ubuntu/+archive/primary" || r.URL.Query().Get("ws.op") != "getPublishedBinaries" {
			http.NotFound(w, r)
			return
		}
		var es []string
		switch r.URL.Query().Get("binary_name") {
		case "linux-image-6.8.0-71-generic":
			es = []string{entry("noble", "linux-signed", "6.8.0-71.71", "Security"), entry("noble", "linux", "6.8.0-71.71", "Updates"), entry("noble", "linux-signed", "6.8.0-71.70", "Proposed")}
		case "linux-image-6.8.0-1020-aws":
			es = []string{entry("noble", "linux-signed-aws", "6.8.0-1020.22", "Security"), entry("jammy", "linux-signed-aws-6.8", "6.8.0-1020.22~22.04.1", "Security")}
		}
		_, _ = w.Write([]byte(`{"entries":[` + strings.Join(es, ",") + `]}`))
	}))
	defer srv.Close()
	l := KernelLookups(map[string]string{"ubuntu": srv.URL + "/1.0"}, testClient())["ubuntu"]
	ctx := context.Background()
	for _, c := range []struct{ release, uname, pkg, version string }{
		{"24.04", "6.8.0-71-generic", "", "6.8.0-71.71"},
		{"24.04", "6.8.0-1020-aws", "linux-aws", "6.8.0-1020.22"},
		{"22.04", "6.8.0-1020-aws", "linux-aws-6.8", "6.8.0-1020.22~22.04.1"},
	} {
		if pkg, v, err := l.Kernel(ctx, c.release, c.uname); err != nil || pkg != c.pkg || v != c.version {
			t.Errorf("%s %s: got %q %q, %v, want %q %q", c.release, c.uname, pkg, v, err, c.pkg, c.version)
		}
	}
	for _, c := range [][2]string{{"22.04", "6.8.0-71-generic"}, {"20.10", "5.8.0-63-generic"}} {
		if _, v, err := l.Kernel(ctx, c[0], c[1]); err == nil {
			t.Errorf("%v: got %q, want an error", c, v)
		}
	}
}

type fakeLookup map[string][2]string

func (f fakeLookup) Kernel(_ context.Context, release, uname string) (string, string, error) {
	if r, ok := f[release+" "+uname]; ok {
		return r[0], r[1], nil
	}
	return "", "", errors.New("404 Not Found")
}

func TestNodeOSKernelLookup(t *testing.T) {
	lookups := map[string]KernelLookup{
		"debian": fakeLookup{"12 6.1.0-28-amd64": {"", "6.1.119-1"}, "12 6.1.0-21-amd64": {"", "6.1.90-1"}, "13 6.12.48+deb13-amd64": {"", "6.12.48-1"}},
		"ubuntu": fakeLookup{"22.04 6.8.0-1020-aws": {"linux-aws-6.8", "6.8.0-1020.22~22.04.1"}},
	}
	node := func(name, image, kernel string) Node { return Node{Name: name, OSImage: image, Kernel: kernel} }
	const bookworm, trixie, jammy = "Debian GNU/Linux 12 (bookworm)", "Debian GNU/Linux 13 (trixie)", "Ubuntu 22.04.5 LTS"
	cases := []struct {
		nodes []Node
		want  string
		notes []string
	}{
		{[]Node{node("a", bookworm, "6.1.0-28-amd64"), node("b", bookworm, "6.1.0-21-amd64"), node("c", bookworm, "6.1.0-28-amd64"), node("d", bookworm, "6.1.0-99-amd64")},
			"debian 12 6.1.90-1 || 6.1.119-1 linux", []string{"6.1.0-99-amd64: package version unknown (404 Not Found)"}},
		{[]Node{node("a", trixie, "6.12.48+deb13-amd64"), node("b", trixie, "6.12.62+deb13-amd64")},
			"debian 13 6.12.48-1 || 6.12.62 linux", []string{"6.12.62+deb13-amd64: 6.12.62 from uname -r, inexact"}},
		{[]Node{node("a", jammy, "6.8.0-1020-aws")}, "ubuntu 22.04 6.8.0-1020.22~22.04.1 linux-aws-6.8", nil},
		{[]Node{node("a", bookworm, "6.1.0-99-amd64")}, "debian 12  linux", []string{"package version unknown"}},
	}
	for i, c := range cases {
		o, notes := nodeOS(context.Background(), c.nodes, lookups)
		got := ""
		if o != nil {
			got = o.Name + " " + o.Release + " " + o.Kernel + " " + map[bool]string{true: "linux", false: o.KernelPackage}[o.KernelPackage == ""]
		}
		if got != c.want || len(notes) != len(c.notes) {
			t.Errorf("case %d: got %q notes %v, want %q with %d notes", i, got, notes, c.want, len(c.notes))
			continue
		}
		for j, n := range c.notes {
			if !strings.Contains(notes[j].What, n) {
				t.Errorf("case %d: note %q lacks %q", i, notes[j].What, n)
			}
		}
	}

	res := &Result{Observed: map[string][]string{}}
	addOS(context.Background(), res, []Node{node("a", bookworm, "6.1.0-99-amd64")}, lookups)
	if res.OS != nil || res.OSNoKernel == nil || res.OSNoKernel.Release != "12" {
		t.Fatalf("os = %+v, without kernel = %+v", res.OS, res.OSNoKernel)
	}
	var b strings.Builder
	WriteNotes(&b, res)
	for _, want := range []string{"# The nodes run debian 12, but their kernel version is unknown", "#     release: \"12\"\n#     kernel: \"\"\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("notes lack %q:\n%s", want, b.String())
		}
	}
}
