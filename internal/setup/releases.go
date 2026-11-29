package setup

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultRepo is the GitHub repository setup lists and downloads releases
// from.
const DefaultRepo = "mumbles27/PerfectImage"

// githubAPI is the GitHub REST endpoint (tests point it at a fake).
var githubAPI = "https://api.github.com"

// maxArchive caps a downloaded release archive.
const maxArchive = 512 << 20

// Release is a published PerfectImage release with an archive for this
// platform.
type Release struct {
	Tag        string
	Name       string
	Prerelease bool
	Published  time.Time

	archiveName, archiveURL, sumsURL string
	size                             int64
}

// Label is how the version list shows the release.
func (r Release) Label() string {
	l := r.Tag
	if r.Prerelease {
		l += " (pre-release)"
	}
	if !r.Published.IsZero() {
		l += ", " + r.Published.Format("2006-01-02")
	}
	return l
}

// archiveFor is the release archive name for this platform.
func archiveFor(tag string) string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("perfectimage-%s-windows-%s.zip", tag, runtime.GOARCH)
	}
	return fmt.Sprintf("perfectimage-%s-%s-%s.tar.gz", tag, runtime.GOOS, runtime.GOARCH)
}

var httpClient = &http.Client{Timeout: 30 * time.Minute}

func githubGet(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PerfectImage-Setup")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return resp, nil
}

// ListReleases returns the repository's releases that have an archive and a
// SHA256SUMS file for this platform, newest version first.
func ListReleases(ctx context.Context, repo string) ([]Release, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := githubGet(ctx, fmt.Sprintf("%s/repos/%s/releases?per_page=30", githubAPI, repo))
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	defer resp.Body.Close()
	var raw []struct {
		Tag        string    `json:"tag_name"`
		Name       string    `json:"name"`
		Draft      bool      `json:"draft"`
		Prerelease bool      `json:"prerelease"`
		Published  time.Time `json:"published_at"`
		Assets     []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	var out []Release
	for _, r := range raw {
		if r.Draft {
			continue
		}
		rel := Release{Tag: r.Tag, Name: r.Name, Prerelease: r.Prerelease, Published: r.Published, archiveName: archiveFor(r.Tag)}
		for _, a := range r.Assets {
			switch a.Name {
			case rel.archiveName:
				rel.archiveURL, rel.size = a.URL, a.Size
			case "SHA256SUMS":
				rel.sumsURL = a.URL
			}
		}
		if rel.archiveURL != "" && rel.sumsURL != "" {
			out = append(out, rel)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return CompareVersions(out[i].Tag, out[j].Tag) > 0 })
	return out, nil
}

// PickRelease returns the release for want: "latest" is the newest stable
// release (the newest pre-release when there is no stable one), otherwise
// the release whose tag is want.
func PickRelease(rels []Release, want string) (Release, error) {
	if len(rels) == 0 {
		return Release{}, errors.New("no releases with a download for this platform were found")
	}
	if want == "latest" {
		for _, r := range rels {
			if !r.Prerelease {
				return r, nil
			}
		}
		return rels[0], nil
	}
	for _, r := range rels {
		if r.Tag == want || r.Tag == "v"+want {
			return r, nil
		}
	}
	tags := make([]string, 0, len(rels))
	for _, r := range rels {
		tags = append(tags, r.Tag)
	}
	return Release{}, fmt.Errorf("release %q not found (available: %s)", want, strings.Join(tags, ", "))
}

// Download fetches the release archive into dir, checks it against the
// release's SHA256SUMS and extracts the PerfectImage binaries into
// dir/bin, which it returns. progress, if set, is called as bytes arrive.
func Download(ctx context.Context, rel Release, dir string, progress func(done, total int64)) (string, error) {
	sums, err := githubGet(ctx, rel.sumsURL)
	if err != nil {
		return "", fmt.Errorf("download SHA256SUMS: %w", err)
	}
	want := ""
	sc := bufio.NewScanner(io.LimitReader(sums.Body, 1<<20))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == rel.archiveName {
			want = strings.ToLower(f[0])
		}
	}
	sums.Body.Close()
	if len(want) != 64 {
		return "", fmt.Errorf("SHA256SUMS of %s does not list %s", rel.Tag, rel.archiveName)
	}

	resp, err := githubGet(ctx, rel.archiveURL)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", rel.archiveName, err)
	}
	defer resp.Body.Close()
	total := resp.ContentLength
	if total <= 0 {
		total = rel.size
	}
	if total > maxArchive {
		return "", fmt.Errorf("%s is larger than %d MB", rel.archiveName, maxArchive>>20)
	}
	archive := filepath.Join(dir, rel.archiveName)
	f, err := os.Create(archive)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	pw := &progressWriter{total: total, fn: progress}
	_, err = io.Copy(io.MultiWriter(f, h, pw), io.LimitReader(resp.Body, maxArchive+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("download %s: %w", rel.archiveName, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("%s: SHA-256 %s does not match SHA256SUMS (%s)", rel.archiveName, got, want)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return "", err
	}
	if strings.HasSuffix(archive, ".zip") {
		err = extractZip(archive, bin)
	} else {
		err = extractTarGz(archive, bin)
	}
	if err != nil {
		return "", fmt.Errorf("extract %s: %w", rel.archiveName, err)
	}
	if !fileExists(filepath.Join(bin, binaryNames[0])) {
		return "", fmt.Errorf("%s does not contain %s", rel.archiveName, binaryNames[0])
	}
	return bin, nil
}

type progressWriter struct {
	done, total int64
	fn          func(done, total int64)
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.fn != nil {
		p.fn(p.done, p.total)
	}
	return len(b), nil
}

// binaryNames are the files taken from a release archive (only these, by
// base name, so archive paths cannot escape the target directory).
var binaryNames = func() []string {
	if runtime.GOOS == "windows" {
		return []string{"perfectimage.exe", "perfectimage-tray.exe"}
	}
	return []string{"perfectimage"}
}()

func wanted(name string) (string, bool) {
	base := path.Base(strings.ReplaceAll(name, `\`, "/"))
	for _, b := range binaryNames {
		if base == b {
			return b, true
		}
	}
	return "", false
}

func extractZip(archive, dir string) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, zf := range zr.File {
		name, ok := wanted(zf.Name)
		if !ok || zf.FileInfo().IsDir() {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		err = writeFrom(filepath.Join(dir, name), rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func extractTarGz(archive, dir string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if name, ok := wanted(hdr.Name); ok {
			if err := writeFrom(filepath.Join(dir, name), tr); err != nil {
				return err
			}
		}
	}
}

func writeFrom(dst string, r io.Reader) error {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, io.LimitReader(r, maxArchive)); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// fetchRelease downloads a release for the console setup.
func (s *installer) fetchRelease(ctx context.Context, want string) (string, func(), error) {
	s.printf("Looking up %s release %s...\n", s.o.Repo, want)
	rels, err := ListReleases(ctx, s.o.Repo)
	if err != nil {
		return "", nil, err
	}
	rel, err := PickRelease(rels, want)
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "perfectimage-release-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	last := -1
	bin, err := Download(ctx, rel, dir, func(done, total int64) {
		if total > 0 {
			if pct := int(done * 100 / total); pct/10 != last {
				last = pct / 10
				s.printf("  downloading %s: %d%%\n", rel.Tag, pct)
			}
		}
	})
	if err != nil {
		cleanup()
		return "", nil, err
	}
	s.printf("  %s downloaded and verified against SHA256SUMS\n", rel.archiveName)
	return bin, cleanup, nil
}

// CompareVersions compares release tags such as v1.2.0 and v1.2.0-rc2
// (semantic-version order; a pre-release sorts before its release). It
// returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	pa, preA := splitVersion(a)
	pb, preB := splitVersion(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	}
	return comparePre(preA, preB)
}

func splitVersion(v string) ([3]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "+")
	core, pre, _ := strings.Cut(v, "-")
	var n [3]int
	for i, p := range strings.SplitN(core, ".", 3) {
		n[i], _ = strconv.Atoi(p)
	}
	return n, pre
}

// comparePre compares dot-separated pre-release identifiers; numeric runs
// compare as numbers, so rc10 > rc9.
func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := compareIdent(as[i], bs[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

func compareIdent(a, b string) int {
	ta, na := splitDigits(a)
	tb, nb := splitDigits(b)
	if ta != tb {
		return strings.Compare(ta, tb)
	}
	switch {
	case na < nb:
		return -1
	case na > nb:
		return 1
	}
	return 0
}

func splitDigits(s string) (string, int) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	n, _ := strconv.Atoi(s[i:])
	return s[:i], n
}
