package catalog

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxFormMethods is the number of install method slots per OS family in the
// app form. Apps with more methods are edited as YAML.
const MaxFormMethods = 4

// Sources group the method kinds in the app form's Source picker.
type kindOption struct{ Kind, Label string }

type sourceGroup struct {
	Label string
	Kinds []kindOption
}

var formSources = map[OSFamily][]sourceGroup{
	Windows: {
		{"Package repository", []kindOption{{"winget", "winget"}, {"choco", "Chocolatey"}}},
		{"File share (SMB)", []kindOption{{"smb", "Installer on a file share"}}},
		{"Download", []kindOption{{"msi", "MSI from a URL"}, {"exe", "EXE from a URL"}}},
		{"Script", []kindOption{{"powershell", "PowerShell script"}}},
	},
	Linux: {
		{"Package repository", []kindOption{{"apt", "apt (Debian, Ubuntu)"}, {"dnf", "dnf (Rocky, RHEL, Alma)"}, {"snap", "snap"}, {"flatpak", "flatpak"}}},
		{"File share (SMB)", []kindOption{{"smb", "Package or script on a file share"}}},
		{"Download", []kindOption{{"tarball", "Archive from a URL"}}},
		{"Script", []kindOption{{"shell", "Bash script"}}},
	},
}

// methodForm is one install method slot of the app form.
type methodForm struct {
	Kind   string
	Verify string

	WingetID, WingetSource, WingetScope, Version string
	ChocoPackage                                 string
	Packages                                     string
	RepoName, RepoURL, RepoKeyURL                string
	RepoSuite, RepoComponents                    string
	SnapName, SnapChannel                        string
	SnapClassic                                  bool
	FlatpakID, FlatpakRemote                     string
	Share, SharePath, ShareType                  string
	URL, SHA256, Args                            string
	TarDest, TarBin                              string
	TarStrip                                     int
	Script                                       string
	Debian, RHEL                                 bool // distros (Linux snap, flatpak, tarball, shell, smb sh)
}

// AppForm is the app form's state.
type AppForm struct {
	ID, Name, Category, Description, Homepage string
	DependsOn                                 []string
	Reboot                                    bool
	Windows                                   [MaxFormMethods]methodForm
	Linux                                     [MaxFormMethods]methodForm
}

// AppFormFor fills the form from an app. ok is false when the app has more
// methods than the form holds.
func AppFormFor(a *App) (AppForm, bool) {
	f := AppForm{ID: a.ID, Name: a.Name, Category: a.Category, Description: a.Description,
		Homepage: a.Homepage, DependsOn: slices.Clone(a.DependsOn), Reboot: a.RebootRequired}
	if len(a.Install.Windows) > MaxFormMethods || len(a.Install.Linux) > MaxFormMethods {
		return f, false
	}
	for i, m := range a.Install.Windows {
		f.Windows[i] = methodFormFor(m)
	}
	for i, m := range a.Install.Linux {
		f.Linux[i] = methodFormFor(m)
	}
	return f, true
}

func methodFormFor(m Method) methodForm {
	f := methodForm{Kind: m.Kind(), Verify: m.Verify,
		Debian: slices.Contains(m.Distros, DistroDebian), RHEL: slices.Contains(m.Distros, DistroRHEL)}
	pkg := func(p *Package) {
		f.Packages = strings.Join(p.Packages, " ")
		if r := p.Repo; r != nil {
			f.RepoName, f.RepoURL, f.RepoKeyURL, f.RepoSuite, f.RepoComponents = r.Name, r.URL, r.KeyURL, r.Suite, r.Components
		}
	}
	switch {
	case m.Winget != nil:
		f.WingetID, f.WingetSource, f.WingetScope, f.Version = m.Winget.ID, m.Winget.Source, m.Winget.Scope, m.Winget.Version
	case m.Choco != nil:
		f.ChocoPackage, f.Version = m.Choco.Package, m.Choco.Version
	case m.MSI != nil:
		f.URL, f.SHA256, f.Args = m.MSI.URL, m.MSI.SHA256, m.MSI.Args
	case m.EXE != nil:
		f.URL, f.SHA256, f.Args = m.EXE.URL, m.EXE.SHA256, m.EXE.Args
	case m.PowerShell != nil:
		f.Script = m.PowerShell.Script
	case m.Shell != nil:
		f.Script = m.Shell.Script
	case m.SMB != nil:
		f.Share, f.SharePath, f.ShareType, f.Args, f.SHA256 = m.SMB.Share, m.SMB.Path, m.SMB.Type, m.SMB.Args, m.SMB.SHA256
	case m.Apt != nil:
		pkg(m.Apt)
	case m.Dnf != nil:
		pkg(m.Dnf)
	case m.Snap != nil:
		f.SnapName, f.SnapChannel, f.SnapClassic = m.Snap.Name, m.Snap.Channel, m.Snap.Classic
	case m.Flatpak != nil:
		f.FlatpakID, f.FlatpakRemote = m.Flatpak.ID, m.Flatpak.Remote
	case m.Tarball != nil:
		f.URL, f.SHA256, f.TarDest, f.TarStrip = m.Tarball.URL, m.Tarball.SHA256, m.Tarball.Dest, m.Tarball.StripComponents
		f.TarBin = strings.Join(m.Tarball.Bin, " ")
	}
	return f
}

// AppFormFrom reads the form from posted values.
func AppFormFrom(v url.Values) AppForm {
	g := func(k string) string { return strings.TrimSpace(v.Get(k)) }
	f := AppForm{ID: g("id"), Name: g("name"), Category: g("category"), Description: g("description"),
		Homepage: g("homepage"), Reboot: v.Get("reboot_required") == "1"}
	for _, d := range v["depends_on"] {
		if d = strings.TrimSpace(d); d != "" && !slices.Contains(f.DependsOn, d) {
			f.DependsOn = append(f.DependsOn, d)
		}
	}
	for _, os := range []string{"windows", "linux"} {
		for i := 0; i < MaxFormMethods; i++ {
			p := os + "." + strconv.Itoa(i) + "."
			m := methodForm{
				Kind: g(p + "kind"), Verify: strings.ReplaceAll(v.Get(p+"verify"), "\r\n", "\n"),
				WingetID: g(p + "winget_id"), WingetSource: g(p + "winget_source"), WingetScope: g(p + "winget_scope"),
				Version: g(p + "version"), ChocoPackage: g(p + "choco_package"), Packages: g(p + "packages"),
				RepoName: g(p + "repo_name"), RepoURL: g(p + "repo_url"), RepoKeyURL: g(p + "repo_key_url"),
				RepoSuite: g(p + "repo_suite"), RepoComponents: g(p + "repo_components"),
				SnapName: g(p + "snap_name"), SnapChannel: g(p + "snap_channel"), SnapClassic: v.Get(p+"snap_classic") == "1",
				FlatpakID: g(p + "flatpak_id"), FlatpakRemote: g(p + "flatpak_remote"),
				Share: g(p + "share"), SharePath: strings.ReplaceAll(g(p+"share_path"), `\`, "/"), ShareType: g(p + "share_type"),
				URL: g(p + "url"), SHA256: g(p + "sha256"), Args: g(p + "args"),
				TarDest: g(p + "tar_dest"), TarBin: g(p + "tar_bin"),
				Script: strings.ReplaceAll(v.Get(p+"script"), "\r\n", "\n"),
				Debian: v.Get(p+"debian") == "1", RHEL: v.Get(p+"rhel") == "1",
			}
			m.SharePath = strings.TrimLeft(m.SharePath, "/")
			m.TarStrip, _ = strconv.Atoi(g(p + "tar_strip"))
			if os == "windows" {
				f.Windows[i] = m
			} else {
				f.Linux[i] = m
			}
		}
	}
	return f
}

// App builds the app definition (slots without a kind are skipped).
func (f AppForm) App() *App {
	a := &App{ID: f.ID, Name: f.Name, Category: f.Category, Description: f.Description, Homepage: f.Homepage,
		DependsOn: f.DependsOn, RebootRequired: f.Reboot}
	for _, m := range f.Windows {
		if m.Kind != "" {
			a.Install.Windows = append(a.Install.Windows, m.method(Windows))
		}
	}
	for _, m := range f.Linux {
		if m.Kind != "" {
			a.Install.Linux = append(a.Install.Linux, m.method(Linux))
		}
	}
	return a
}

func (m methodForm) method(os OSFamily) Method {
	out := Method{Verify: strings.TrimSpace(m.Verify)}
	pkg := func() *Package {
		p := &Package{Packages: strings.Fields(strings.ReplaceAll(m.Packages, ",", " "))}
		if m.RepoName != "" || m.RepoURL != "" || m.RepoKeyURL != "" {
			p.Repo = &Repo{Name: m.RepoName, URL: m.RepoURL, KeyURL: m.RepoKeyURL, Suite: m.RepoSuite, Components: m.RepoComponents}
		}
		return p
	}
	distros := true
	switch m.Kind {
	case "winget":
		out.Winget = &Winget{ID: m.WingetID, Source: m.WingetSource, Scope: m.WingetScope, Version: m.Version}
	case "choco":
		out.Choco = &Choco{Package: m.ChocoPackage, Version: m.Version}
	case "msi":
		out.MSI = &Installer{URL: m.URL, SHA256: m.SHA256, Args: m.Args}
	case "exe":
		out.EXE = &Installer{URL: m.URL, SHA256: m.SHA256, Args: m.Args}
	case "powershell":
		out.PowerShell = &Script{Script: m.Script}
	case "shell":
		out.Shell = &Script{Script: m.Script}
	case "smb":
		out.SMB = &SMB{Share: m.Share, Path: m.SharePath, Type: m.ShareType, Args: m.Args, SHA256: m.SHA256}
		distros = m.ShareType == SMBSh
	case "apt":
		out.Apt, distros = pkg(), false
	case "dnf":
		out.Dnf, distros = pkg(), false
	case "snap":
		out.Snap = &Snap{Name: m.SnapName, Channel: m.SnapChannel, Classic: m.SnapClassic}
	case "flatpak":
		out.Flatpak = &Flatpak{ID: m.FlatpakID, Remote: m.FlatpakRemote}
	case "tarball":
		out.Tarball = &Tarball{URL: m.URL, SHA256: m.SHA256, Dest: m.TarDest, StripComponents: m.TarStrip,
			Bin: strings.Fields(m.TarBin)}
	default:
		// An unknown kind: leave the method empty so validation names it.
	}
	if os == Linux && distros && m.Debian != m.RHEL { // both or neither: every distro
		if m.Debian {
			out.Distros = []string{DistroDebian}
		} else {
			out.Distros = []string{DistroRHEL}
		}
	}
	return out
}

// appDoc is App with empty fields left out, in the documented order.
type appDoc struct {
	ID             string   `yaml:"id"`
	Name           string   `yaml:"name"`
	Category       string   `yaml:"category"`
	Description    string   `yaml:"description,omitempty"`
	Homepage       string   `yaml:"homepage,omitempty"`
	DependsOn      []string `yaml:"depends_on,omitempty"`
	RebootRequired bool     `yaml:"reboot_required,omitempty"`
	Install        struct {
		Windows []Method `yaml:"windows,omitempty"`
		Linux   []Method `yaml:"linux,omitempty"`
	} `yaml:"install"`
}

// AppYAML renders an app definition as YAML.
func AppYAML(a *App) ([]byte, error) {
	y := appDoc{ID: a.ID, Name: a.Name, Category: a.Category, Description: a.Description, Homepage: a.Homepage,
		DependsOn: a.DependsOn, RebootRequired: a.RebootRequired}
	y.Install.Windows, y.Install.Linux = a.Install.Windows, a.Install.Linux
	return marshalYAML(y)
}

// BundleYAML renders a bundle definition as YAML.
func BundleYAML(b *Bundle) ([]byte, error) {
	return marshalYAML(struct {
		ID          string   `yaml:"id"`
		Name        string   `yaml:"name"`
		Description string   `yaml:"description,omitempty"`
		Apps        []string `yaml:"apps"`
	}{b.ID, b.Name, b.Description, b.Apps})
}

func marshalYAML(v any) ([]byte, error) {
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}
