package catalog

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/mumbles27/PerfectImage/internal/audit"
)

// slotView is one install method slot as the template renders it.
type slotView struct {
	OS      string // "windows" or "linux"
	Prefix  string // form field prefix, e.g. "windows.0."
	N       int    // 1-based
	M       methodForm
	Sources []sourceGroup
	Types   []string
	Shares  []ShareInfo
	// ShareMissing: the method names a share that is not configured.
	ShareMissing bool
}

type appFormData struct {
	Form       AppForm
	Mode       string
	OriginalID string
	Categories []string
	Apps       []*App
	DependsSel map[string]bool
	Shares     []ShareInfo
	WinSlots   []slotView
	LinSlots   []slotView
	Problems   []Problem
	Validated  bool
	YAML       string
	WriteDir   string
}

func (m *module) appFormData(f AppForm, mode, orig string) appFormData {
	d := appFormData{Form: f, Mode: mode, OriginalID: orig, Categories: Categories, Shares: listShares(), WriteDir: m.store.WriteDir(),
		DependsSel: map[string]bool{}}
	for _, id := range f.DependsOn {
		d.DependsSel[id] = true
	}
	missing := func(name string) bool {
		if name == "" {
			return false
		}
		for _, s := range d.Shares {
			if s.Name == name {
				return false
			}
		}
		return true
	}
	for _, a := range m.store.Catalog().AppList() {
		if a.ID != orig && a.ID != f.ID {
			d.Apps = append(d.Apps, a)
		}
	}
	for i := 0; i < MaxFormMethods; i++ {
		d.WinSlots = append(d.WinSlots, slotView{OS: "windows", Prefix: "windows." + strconv.Itoa(i) + ".", N: i + 1,
			M: f.Windows[i], Sources: formSources[Windows], Types: SMBTypes[Windows], Shares: d.Shares,
			ShareMissing: f.Windows[i].Kind == "smb" && missing(f.Windows[i].Share)})
		d.LinSlots = append(d.LinSlots, slotView{OS: "linux", Prefix: "linux." + strconv.Itoa(i) + ".", N: i + 1,
			M: f.Linux[i], Sources: formSources[Linux], Types: SMBTypes[Linux], Shares: d.Shares,
			ShareMissing: f.Linux[i].Kind == "smb" && missing(f.Linux[i].Share)})
	}
	return d
}

// newAppForm is the starting point of a new app: Windows from winget and
// Linux from apt/dnf, the most common sources.
func newAppForm() AppForm {
	var f AppForm
	f.Category = "utility"
	f.Windows[0].Kind = "winget"
	f.Linux[0].Kind = "apt"
	f.Linux[1].Kind = "dnf"
	return f
}

func (m *module) appForm(mode string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var f AppForm
		orig := ""
		switch mode {
		case ModeCreate:
			f = newAppForm()
		default:
			id := r.PathValue("id")
			a, ok := m.store.Catalog().Apps[id]
			if !ok {
				m.srv.Error(w, r, http.StatusNotFound, "App not found.")
				return
			}
			var fits bool
			if f, fits = AppFormFor(a); !fits {
				// More methods than the form holds: use the YAML editor.
				target := "/catalog/apps/" + id + "/yaml"
				if mode == ModeClone {
					target = "/catalog/apps/" + id + "/clone/yaml"
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			if mode == ModeEdit {
				orig = id
			} else {
				f.ID = id + "-copy"
			}
		}
		m.srv.Render(w, r, http.StatusOK, "catalog/appform.html", editTitle(KindApp, mode), m.appFormData(f, mode, orig))
	}
}

func (m *module) saveAppForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxDefinitionBytes+64<<10)
	if err := r.ParseForm(); err != nil {
		m.srv.Error(w, r, http.StatusBadRequest, "Invalid form.")
		return
	}
	mode, orig := r.PostForm.Get("mode"), r.PostForm.Get("original_id")
	f := AppFormFrom(r.PostForm)
	text, err := AppYAML(f.App())
	if err != nil {
		m.srv.Error(w, r, http.StatusBadRequest, "Could not build the definition.")
		return
	}
	d := m.appFormData(f, mode, orig)
	d.YAML = string(text)
	if r.PostForm.Get("action") == "validate" {
		d.Problems = m.store.Check(KindApp, text, mode, orig).Problems
		d.Validated = len(d.Problems) == 0
		if r.Header.Get("HX-Request") != "" {
			m.srv.RenderPartial(w, r, "catalog/appform.html", "form-problems", d)
			return
		}
		m.srv.Render(w, r, http.StatusOK, "catalog/appform.html", editTitle(KindApp, mode), d)
		return
	}
	if probs, ok := m.persist(w, r, KindApp, text, mode, orig); !ok && probs != nil {
		d.Problems = probs
		m.srv.Render(w, r, http.StatusUnprocessableEntity, "catalog/appform.html", editTitle(KindApp, mode), d)
	}
}

type bundleFormData struct {
	ID, Name, Description string
	Selected              map[string]bool
	Apps                  []*App
	Mode, OriginalID      string
	Problems              []Problem
	WriteDir              string
}

func (m *module) bundleFormData(b *Bundle, mode, orig string) bundleFormData {
	d := bundleFormData{ID: b.ID, Name: b.Name, Description: b.Description, Selected: map[string]bool{},
		Apps: m.store.Catalog().AppList(), Mode: mode, OriginalID: orig, WriteDir: m.store.WriteDir()}
	for _, a := range b.Apps {
		d.Selected[a] = true
	}
	return d
}

func (m *module) bundleForm(mode string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b := &Bundle{}
		orig := ""
		if mode != ModeCreate {
			id := r.PathValue("id")
			cur, ok := m.store.Catalog().Bundles[id]
			if !ok {
				m.srv.Error(w, r, http.StatusNotFound, "Bundle not found.")
				return
			}
			cp := *cur
			b = &cp
			if mode == ModeEdit {
				orig = id
			} else {
				b.ID = id + "-copy"
			}
		}
		m.srv.Render(w, r, http.StatusOK, "catalog/bundleform.html", editTitle(KindBundle, mode), m.bundleFormData(b, mode, orig))
	}
}

func (m *module) saveBundleForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxDefinitionBytes)
	if err := r.ParseForm(); err != nil {
		m.srv.Error(w, r, http.StatusBadRequest, "Invalid form.")
		return
	}
	mode, orig := r.PostForm.Get("mode"), r.PostForm.Get("original_id")
	b := &Bundle{ID: strings.TrimSpace(r.PostForm.Get("id")), Name: strings.TrimSpace(r.PostForm.Get("name")),
		Description: strings.TrimSpace(r.PostForm.Get("description")), Apps: r.PostForm["apps"]}
	text, err := BundleYAML(b)
	if err != nil {
		m.srv.Error(w, r, http.StatusBadRequest, "Could not build the definition.")
		return
	}
	if probs, ok := m.persist(w, r, KindBundle, text, mode, orig); !ok && probs != nil {
		d := m.bundleFormData(b, mode, orig)
		d.Problems = probs
		m.srv.Render(w, r, http.StatusUnprocessableEntity, "catalog/bundleform.html", editTitle(KindBundle, mode), d)
	}
}

// persist saves a definition, audits it and redirects to the item. On
// validation problems it returns them (and false) for the caller to render;
// other errors are answered here (nil problems, false).
func (m *module) persist(w http.ResponseWriter, r *http.Request, kind Kind, text []byte, mode, orig string) ([]Problem, bool) {
	res, err := m.store.Save(r.Context(), kind, text, mode, orig)
	verb := map[string]string{ModeCreate: "create", ModeEdit: "update", ModeClone: "clone"}[mode]
	if verb == "" {
		verb = "save"
	}
	action := "catalog." + string(kind) + "." + verb
	target := string(kind) + ":" + res.ID
	details := map[string]any{"path": res.Path, "mode": mode, "editor": "form"}
	if orig != "" {
		details["original_id"] = orig
	}
	switch {
	case errors.Is(err, ErrInvalid):
		details["problems"] = len(res.Problems)
		_ = m.audit.Record(r.Context(), m.event(r, action, target, audit.OutcomeFailure, "validation failed", details))
		return res.Problems, false
	case errors.Is(err, ErrNoWriteDir):
		m.srv.Error(w, r, http.StatusConflict, "No catalog override directory is configured (catalog.dirs).")
		return nil, false
	case err != nil:
		m.srv.Logger().Error("catalog save", "kind", kind, "id", res.ID, "err", err)
		_ = m.audit.Record(r.Context(), m.event(r, action, target, audit.OutcomeFailure, "internal error", details))
		m.srv.Error(w, r, http.StatusInternalServerError, "Could not save the definition.")
		return nil, false
	}
	details["overrode"] = res.Overrode
	_ = m.audit.Record(r.Context(), m.event(r, action, target, audit.OutcomeSuccess, "", details))
	http.Redirect(w, r, "/catalog/"+kind.dir()+"/"+res.ID, http.StatusSeeOther)
	return nil, true
}
