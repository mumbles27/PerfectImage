package shares

import (
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mumbles27/PerfectImage/internal/audit"
	"github.com/mumbles27/PerfectImage/internal/auth"
	"github.com/mumbles27/PerfectImage/internal/catalog"
	"github.com/mumbles27/PerfectImage/internal/rbac"
	"github.com/mumbles27/PerfectImage/internal/web"
)

type module struct {
	st    *Store
	cat   *catalog.Store
	audit audit.Recorder
	log   *slog.Logger
	rt    *web.Router
}

func newModule(st *Store, cat *catalog.Store, rec audit.Recorder, log *slog.Logger) *module {
	if rec == nil {
		rec = audit.NopRecorder{}
	}
	return &module{st: st, cat: cat, audit: rec, log: log.With("component", "shares.web")}
}

func (m *module) Name() string { return "shares" }

func (m *module) Templates() fs.FS {
	sub, _ := fs.Sub(templatesFS, "templates")
	return sub
}

func (m *module) Nav() []web.NavItem {
	return []web.NavItem{{Label: "File shares", Path: "/settings/shares", Permission: rbac.CatalogManage, Order: 76}}
}

func (m *module) Routes(rt *web.Router) {
	m.rt = rt
	rt.HandleFunc("GET /settings/shares", rbac.CatalogManage, m.list)
	rt.HandleFunc("POST /settings/shares", rbac.CatalogManage, m.create)
	rt.HandleFunc("GET /settings/shares/{id}", rbac.CatalogManage, m.edit)
	rt.HandleFunc("POST /settings/shares/{id}", rbac.CatalogManage, m.update)
	rt.HandleFunc("POST /settings/shares/{id}/delete", rbac.CatalogManage, m.remove)
}

// shareRow is a share with the apps that install from it.
type shareRow struct {
	*Share
	Apps []string
}

type formView struct {
	ID          int64
	In          Input
	HasPassword bool
	Error       string
	Apps        []string
}

type listView struct {
	Shares []shareRow
	Form   formView
	Notice string
}

// usedBy maps share names to the ids of apps with smb methods on them.
func (m *module) usedBy() map[string][]string {
	out := map[string][]string{}
	if m.cat == nil {
		return out
	}
	for _, a := range m.cat.Catalog().AppList() {
		for _, ms := range [][]catalog.Method{a.Install.Windows, a.Install.Linux} {
			for _, meth := range ms {
				if meth.SMB != nil && !slices.Contains(out[meth.SMB.Share], a.ID) {
					out[meth.SMB.Share] = append(out[meth.SMB.Share], a.ID)
				}
			}
		}
	}
	return out
}

func (m *module) list(w http.ResponseWriter, r *http.Request) {
	m.renderList(w, r, http.StatusOK, formView{}, r.URL.Query().Get("notice"))
}

func (m *module) renderList(w http.ResponseWriter, r *http.Request, status int, f formView, notice string) {
	ss, err := m.st.List(r.Context())
	if err != nil {
		m.log.Error("list shares", "err", err)
		m.rt.Server().Error(w, r, http.StatusInternalServerError, "Could not load file shares.")
		return
	}
	used := m.usedBy()
	rows := make([]shareRow, len(ss))
	for i, s := range ss {
		rows[i] = shareRow{Share: s, Apps: used[s.Name]}
	}
	m.rt.Server().Render(w, r, status, "shares/shares.html", "File shares", listView{Shares: rows, Form: f, Notice: notice})
}

func formInput(r *http.Request) Input {
	return Input{
		Name:          r.PostFormValue("name"),
		UNC:           r.PostFormValue("unc"),
		Username:      r.PostFormValue("username"),
		Password:      r.PostFormValue("password"),
		Description:   r.PostFormValue("description"),
		ClearPassword: r.PostFormValue("clear_password") == "1",
	}
}

func redacted(in Input) Input { in.Password = ""; return in }

func (m *module) create(w http.ResponseWriter, r *http.Request) {
	in := formInput(r)
	s, err := m.st.Create(r.Context(), in)
	if err != nil {
		m.record(r, "shares.share.create", "share:"+strings.TrimSpace(in.Name), err, nil)
		m.renderList(w, r, http.StatusUnprocessableEntity, formView{In: redacted(in), Error: err.Error()}, "")
		return
	}
	m.record(r, "shares.share.create", "share:"+s.Name, nil, details(s))
	http.Redirect(w, r, "/settings/shares?notice="+url.QueryEscape("File share "+s.Name+" added"), http.StatusSeeOther)
}

func (m *module) share(w http.ResponseWriter, r *http.Request) (*Share, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		var s *Share
		if s, err = m.st.Get(r.Context(), id); err == nil {
			return s, true
		}
	}
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, strconv.ErrSyntax) {
		m.log.Error("get share", "err", err)
	}
	m.rt.Server().Error(w, r, http.StatusNotFound, "File share not found.")
	return nil, false
}

func (m *module) edit(w http.ResponseWriter, r *http.Request) {
	s, ok := m.share(w, r)
	if !ok {
		return
	}
	f := formView{ID: s.ID, HasPassword: s.HasPassword, Apps: m.usedBy()[s.Name],
		In: Input{Name: s.Name, UNC: s.UNC, Username: s.Username, Description: s.Description}}
	m.rt.Server().Render(w, r, http.StatusOK, "shares/share_edit.html", "Edit file share", f)
}

func (m *module) update(w http.ResponseWriter, r *http.Request) {
	s, ok := m.share(w, r)
	if !ok {
		return
	}
	in := formInput(r)
	in.Name = s.Name
	ns, err := m.st.Update(r.Context(), s.ID, in)
	if err != nil {
		m.record(r, "shares.share.update", "share:"+s.Name, err, nil)
		f := formView{ID: s.ID, HasPassword: s.HasPassword, In: redacted(in), Error: err.Error(), Apps: m.usedBy()[s.Name]}
		m.rt.Server().Render(w, r, http.StatusUnprocessableEntity, "shares/share_edit.html", "Edit file share", f)
		return
	}
	d := details(ns)
	d["password_changed"] = in.Password != "" || in.ClearPassword
	m.record(r, "shares.share.update", "share:"+ns.Name, nil, d)
	http.Redirect(w, r, "/settings/shares?notice="+url.QueryEscape("File share "+ns.Name+" saved"), http.StatusSeeOther)
}

func (m *module) remove(w http.ResponseWriter, r *http.Request) {
	s, ok := m.share(w, r)
	if !ok {
		return
	}
	if apps := m.usedBy()[s.Name]; len(apps) > 0 {
		f := formView{ID: s.ID, HasPassword: s.HasPassword, Apps: apps,
			In:    Input{Name: s.Name, UNC: s.UNC, Username: s.Username, Description: s.Description},
			Error: "This share is used by " + strings.Join(apps, ", ") + ". Change those apps first."}
		m.rt.Server().Render(w, r, http.StatusConflict, "shares/share_edit.html", "Edit file share", f)
		return
	}
	err := m.st.Delete(r.Context(), s.ID)
	m.record(r, "shares.share.delete", "share:"+s.Name, err, nil)
	if err != nil {
		m.rt.Server().Error(w, r, http.StatusInternalServerError, "Could not delete the share.")
		return
	}
	http.Redirect(w, r, "/settings/shares?notice="+url.QueryEscape("File share "+s.Name+" deleted"), http.StatusSeeOther)
}

func details(s *Share) map[string]any {
	return map[string]any{"unc": s.UNC, "username": s.Username, "has_password": s.HasPassword}
}

func (m *module) record(r *http.Request, action, target string, err error, d map[string]any) {
	p := auth.PrincipalFrom(r.Context())
	host, _, splitErr := net.SplitHostPort(r.RemoteAddr)
	if splitErr != nil {
		host = r.RemoteAddr
	}
	ev := audit.Event{Action: action, Target: target, Outcome: audit.OutcomeSuccess,
		SourceIP: host, UserAgent: r.UserAgent(), RequestID: web.RequestIDFrom(r.Context()), Details: d}
	if p != nil {
		ev.ActorID, ev.Actor = p.ID, p.Username
	}
	if err != nil {
		msg := err.Error()
		if len(msg) > 300 {
			msg = msg[:300]
		}
		ev.Outcome, ev.Reason = audit.OutcomeFailure, msg
	}
	if rerr := m.audit.Record(r.Context(), ev); rerr != nil {
		m.log.Warn("audit record failed", "action", action, "err", rerr)
	}
}
