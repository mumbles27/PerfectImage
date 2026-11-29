package setup

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.2.0", "v1.2.0", 0},
		{"v1.10.0", "v1.9.9", 1},
		{"v1.2.0", "v1.2.0-rc.1", 1},
		{"v0.9.0-rc.10", "v0.9.0-rc.9", 1},
		{"v0.9.0-rc2", "v0.9.0-rc10", -1},
		{"v0.9.0-beta.1", "v0.9.0-rc.1", -1},
		{"1.0.0", "v1.0.0", 0},
		{"dev", "v0.1.0", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// archive builds a release archive for this platform holding the binaries,
// plus an entry that tries to escape the target directory.
func archive(t *testing.T, tag string) []byte {
	t.Helper()
	files := map[string]string{"../../evil": "x"}
	for _, b := range binaryNames {
		files[fmt.Sprintf("perfectimage-%s/%s", tag, b)] = "binary " + b
	}
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		zw := zip.NewWriter(&buf)
		for name, body := range files {
			w, _ := zw.Create(name)
			w.Write([]byte(body))
		}
		zw.Close()
	} else {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for name, body := range files {
			tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
			tw.Write([]byte(body))
		}
		tw.Close()
		gz.Close()
	}
	return buf.Bytes()
}

func fakeGitHub(t *testing.T, badHash bool) *httptest.Server {
	t.Helper()
	assets := map[string][]byte{}
	type asset struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	}
	type release struct {
		Tag        string  `json:"tag_name"`
		Draft      bool    `json:"draft"`
		Prerelease bool    `json:"prerelease"`
		Assets     []asset `json:"assets"`
	}
	var srv *httptest.Server
	mk := func(tag string, pre, draft, withAssets bool) release {
		r := release{Tag: tag, Prerelease: pre, Draft: draft}
		if !withAssets {
			return r
		}
		name := archiveFor(tag)
		data := archive(t, tag)
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])
		if badHash {
			h = strings.Repeat("0", 64)
		}
		assets["/dl/"+tag+"/"+name] = data
		assets["/dl/"+tag+"/SHA256SUMS"] = []byte(h + "  " + name + "\n")
		r.Assets = []asset{
			{Name: name, URL: srv.URL + "/dl/" + tag + "/" + name, Size: int64(len(data))},
			{Name: "SHA256SUMS", URL: srv.URL + "/dl/" + tag + "/SHA256SUMS"},
		}
		return r
	}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/owner/pi/releases" {
			rels := []release{
				mk("v0.9.0-rc.1", true, false, true),
				mk("v1.0.0", false, false, true),
				mk("v1.1.0-rc.1", true, false, true),
				mk("v2.0.0", false, true, true),   // draft: skipped
				mk("v0.8.0", false, false, false), // no assets: skipped
			}
			json.NewEncoder(w).Encode(rels)
			return
		}
		if b, ok := assets[r.URL.Path]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	old := githubAPI
	githubAPI = srv.URL
	t.Cleanup(func() { githubAPI = old })
	return srv
}

func TestReleasesListPickDownload(t *testing.T) {
	fakeGitHub(t, false)
	ctx := context.Background()
	rels, err := ListReleases(ctx, "owner/pi")
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, r := range rels {
		tags = append(tags, r.Tag)
	}
	if strings.Join(tags, ",") != "v1.1.0-rc.1,v1.0.0,v0.9.0-rc.1" {
		t.Fatalf("tags = %v", tags)
	}
	latest, err := PickRelease(rels, "latest")
	if err != nil || latest.Tag != "v1.0.0" {
		t.Fatalf("latest = %v, %v", latest.Tag, err)
	}
	if r, err := PickRelease(rels, "0.9.0-rc.1"); err != nil || r.Tag != "v0.9.0-rc.1" {
		t.Errorf("by tag without v: %v %v", r.Tag, err)
	}
	if _, err := PickRelease(rels, "v3"); err == nil || !strings.Contains(err.Error(), "available: v1.1.0-rc.1") {
		t.Errorf("missing tag: %v", err)
	}

	dir := t.TempDir()
	var calls int
	bin, err := Download(ctx, latest, dir, func(done, total int64) { calls++ })
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range binaryNames {
		got, err := os.ReadFile(filepath.Join(bin, b))
		if err != nil || string(got) != "binary "+b {
			t.Errorf("%s: %q %v", b, got, err)
		}
	}
	if calls == 0 {
		t.Error("no progress reported")
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "evil")); err == nil {
		t.Error("archive entry escaped the target directory")
	}
}

func TestReleaseDownloadRejectsBadHash(t *testing.T) {
	fakeGitHub(t, true)
	rels, err := ListReleases(context.Background(), "owner/pi")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Download(context.Background(), rels[0], t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "does not match SHA256SUMS") {
		t.Errorf("err = %v", err)
	}
}

// Console setup with --release downloads into a temporary source dir.
func TestFetchRelease(t *testing.T) {
	fakeGitHub(t, false)
	var out bytes.Buffer
	s := &installer{env: Env{Out: &out}, o: Options{Repo: "owner/pi"}}
	dir, cleanup, err := s.fetchRelease(context.Background(), "latest")
	if err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(dir, binaryNames[0])) {
		t.Errorf("binary missing in %s", dir)
	}
	cleanup()
	if fileExists(filepath.Join(dir, binaryNames[0])) {
		t.Error("cleanup left the download")
	}
	if !strings.Contains(out.String(), "verified against SHA256SUMS") {
		t.Errorf("output:\n%s", out.String())
	}
}
