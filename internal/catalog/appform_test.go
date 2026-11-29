package catalog

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Every built-in app survives the form: form -> app -> YAML -> parse gives
// a valid definition with the same methods.
func TestAppFormRoundTrip(t *testing.T) {
	c, err := Load(context.Background(), Layer{Origin: OriginEmbedded, FS: EmbeddedFS()})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range c.AppList() {
		f, ok := AppFormFor(a)
		if !ok {
			continue
		}
		n++
		text, err := AppYAML(f.App())
		if err != nil {
			t.Fatal(err)
		}
		b, _, probs := ParseApp(text, a.ID+".yaml")
		if len(probs) > 0 {
			t.Errorf("%s: %v\n%s", a.ID, probs, text)
			continue
		}
		for _, os := range []OSFamily{Windows, Linux} {
			want, got := a.Install.For(os), b.Install.For(os)
			if len(want) != len(got) {
				t.Errorf("%s/%s: %d methods, want %d", a.ID, os, len(got), len(want))
				continue
			}
			for i := range want {
				w, g := want[i], got[i]
				if !reflect.DeepEqual(w, g) {
					t.Errorf("%s/%s method %d:\n got %+v\nwant %+v", a.ID, os, i, g, w)
				}
			}
		}
		if a.Name != b.Name || a.Category != b.Category || a.RebootRequired != b.RebootRequired ||
			strings.Join(a.DependsOn, ",") != strings.Join(b.DependsOn, ",") {
			t.Errorf("%s: header changed: %+v", a.ID, b)
		}
	}
	if n < 20 {
		t.Errorf("only %d apps fit the form", n)
	}
}

func formValues(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	return v
}

// Creating an app from the form, with a Windows repository method and a
// Linux file share fallback, writes the expected YAML.
func TestAppFormCreate(t *testing.T) {
	SetShareLister(func() []ShareInfo { return []ShareInfo{{Name: "software", UNC: `\\fs01\software`}} })
	t.Cleanup(func() { SetShareLister(nil) })
	ts, _, rec, dir := newWebEnv(t)

	code, body := do(t, ts, "GET", "/catalog/apps/new", "Builder", nil)
	if code != 200 || !strings.Contains(body, `software (\\fs01\software)`) {
		t.Fatalf("form: %d, share not listed", code)
	}
	v := formValues("mode", ModeCreate, "action", "save",
		"id", "corp-tool", "name", "Corp tool", "category", "utility", "depends_on", "git",
		"windows.0.kind", "winget", "windows.0.winget_id", "Corp.Tool", "windows.0.verify", "exit 0",
		"windows.1.kind", "smb", "windows.1.share", "software", "windows.1.share_path", `tools\corp tool.msi`,
		"windows.1.share_type", "msi", "windows.1.verify", "exit 0",
		"linux.0.kind", "smb", "linux.0.share", "software", "linux.0.share_path", "tools/corp-tool.sh",
		"linux.0.share_type", "sh", "linux.0.args", "--quiet", "linux.0.debian", "1", "linux.0.verify", "command -v corp-tool",
	)
	code, body = do(t, ts, "POST", "/catalog/apps/form", "Builder", v)
	if code != 200 && code != 303 {
		t.Fatalf("save: %d\n%s", code, body)
	}
	b, err := os.ReadFile(filepath.Join(dir, "apps", "corp-tool.yaml"))
	if err != nil {
		t.Fatalf("not saved: %v\n%s", err, body)
	}
	for _, want := range []string{"id: corp-tool", "depends_on:\n  - git", "winget:\n        id: Corp.Tool",
		"smb:\n        share: software\n        path: tools/corp tool.msi\n        type: msi",
		"type: sh", "args: --quiet", "distros:\n        - debian"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("YAML lacks %q:\n%s", want, b)
		}
	}
	if !strings.Contains(strings.Join(rec.actions(), " "), "catalog.app.create:success") {
		t.Errorf("audit = %v", rec.actions())
	}

	// Validation problems come back in the form, nothing is written.
	bad := formValues("mode", ModeCreate, "action", "save", "id", "bad-tool", "name", "Bad", "category", "utility",
		"windows.0.kind", "smb", "windows.0.share", "software", "windows.0.share_path", "../secret.msi", "windows.0.share_type", "msi", "windows.0.verify", "exit 0")
	code, body = do(t, ts, "POST", "/catalog/apps/form", "Builder", bad)
	if code != 422 || !strings.Contains(body, "smb.path must be a relative path") {
		t.Errorf("bad save: %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "apps", "bad-tool.yaml")); err == nil {
		t.Error("invalid app written")
	}
}

func TestBundleFormCreate(t *testing.T) {
	ts, _, _, dir := newWebEnv(t)
	v := formValues("mode", ModeCreate, "id", "web-stack", "name", "Web stack", "apps", "git", "apps", "curl")
	if code, body := do(t, ts, "POST", "/catalog/bundles/form", "Builder", v); code != 200 && code != 303 {
		t.Fatalf("save: %d\n%s", code, body)
	}
	b, err := os.ReadFile(filepath.Join(dir, "bundles", "web-stack.yaml"))
	if err != nil || !strings.Contains(string(b), "apps:\n  - git\n  - curl") {
		t.Errorf("bundle: %v\n%s", err, b)
	}
}

func TestAppFormSlotsLimit(t *testing.T) {
	a := &App{ID: "many", Name: "Many", Category: "utility"}
	for i := 0; i <= MaxFormMethods; i++ {
		a.Install.Windows = append(a.Install.Windows, Method{Choco: &Choco{Package: "p" + strconv.Itoa(i)}, Verify: "exit 0"})
	}
	if _, ok := AppFormFor(a); ok {
		t.Error("too many methods accepted by the form")
	}
}
