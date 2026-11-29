package shares

import (
	"context"
	"embed"
	"io/fs"
	"time"

	"github.com/mumbles27/PerfectImage/internal/app"
	"github.com/mumbles27/PerfectImage/internal/catalog"
	"github.com/mumbles27/PerfectImage/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

//go:embed templates/*.html
var templatesFS embed.FS

func init() {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		panic(err)
	}
	store.RegisterMigrations("shares", sub) // tables: shares_*
	app.RegisterPlugin(plugin{})
}

type plugin struct{}

func (plugin) Name() string { return "shares" }

// Init serves Settings > File shares and gives the catalog its share
// lookup, so apps with smb methods resolve to the share's path and
// credentials.
func (plugin) Init(_ context.Context, d *app.Deps) error {
	st := NewStore(d.DB, d.Sealer)
	catalog.SetShareResolver(st.Resolver())
	catalog.SetShareLister(func() []catalog.ShareInfo {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ss, err := st.List(ctx)
		if err != nil {
			d.Logger.Warn("shares: list for the app form", "err", err)
			return nil
		}
		out := make([]catalog.ShareInfo, len(ss))
		for i, s := range ss {
			out[i] = catalog.ShareInfo{Name: s.Name, UNC: s.UNC}
		}
		return out
	})
	cat := catalog.Shared(d.Config.Catalog.Dirs, d.Logger.With("component", "catalog"))
	d.Web.AddModule(newModule(st, cat, d.Audit, d.Logger))
	return nil
}
