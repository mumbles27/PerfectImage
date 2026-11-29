package shares

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mumbles27/PerfectImage/internal/catalog"
	"github.com/mumbles27/PerfectImage/internal/secrets"
	"github.com/mumbles27/PerfectImage/internal/store"
)

func testStore(t *testing.T) (*Store, *store.DB) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "pi.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	sealer, err := secrets.NewAESGCM(bytes.Repeat([]byte{5}, secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return NewStore(db, sealer), db
}

func TestShareLifecycle(t *testing.T) {
	ctx := context.Background()
	st, db := testStore(t)
	s, err := st.Create(ctx, Input{Name: "software", UNC: `\\fs01\software\`, Username: `CORP\svc-pi`, Password: "Pa55-word!", Description: "Installers"})
	if err != nil {
		t.Fatal(err)
	}
	if s.UNC != `\\fs01\software` || !s.HasPassword {
		t.Errorf("share = %+v", s)
	}
	// Sealed at rest.
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT password FROM shares_shares WHERE id = ?`, s.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == "" || strings.Contains(raw, "Pa55-word!") {
		t.Errorf("password not sealed: %q", raw)
	}
	acc, err := st.Resolver()("software")
	if err != nil || acc.Password != "Pa55-word!" || acc.Username != `CORP\svc-pi` || acc.UNC != `\\fs01\software` {
		t.Errorf("access = %+v, %v", acc, err)
	}
	if _, err := st.Create(ctx, Input{Name: "software", UNC: `\\x\y`}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate: %v", err)
	}

	// An empty password keeps the stored one; the name cannot change.
	s2, err := st.Update(ctx, s.ID, Input{Name: "renamed", UNC: `\\fs02\software`, Username: `CORP\svc-pi`})
	if err != nil || s2.Name != "software" || s2.UNC != `\\fs02\software` || !s2.HasPassword {
		t.Fatalf("update = %+v, %v", s2, err)
	}
	if acc, _ := st.Access(ctx, "software"); acc.Password != "Pa55-word!" {
		t.Error("password lost on update")
	}
	s3, err := st.Update(ctx, s.ID, Input{UNC: `\\fs02\software`, Username: `CORP\svc-pi`, ClearPassword: true})
	if err != nil || s3.HasPassword {
		t.Errorf("clear = %+v, %v", s3, err)
	}

	if _, err := st.Resolver()("missing"); !errors.Is(err, catalog.ErrUnknownShare) {
		t.Errorf("missing share: %v", err)
	}
	if err := st.Delete(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, s.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
}

func TestShareValidation(t *testing.T) {
	cases := map[string]Input{
		"Name:":     {Name: "Bad Name", UNC: `\\fs\s`},
		"Path:":     {Name: "ok", UNC: `C:\temp`},
		"Account:":  {Name: "ok", UNC: `\\fs\s`, Username: "bad;user"},
		"Password:": {Name: "ok", UNC: `\\fs\s`, Password: "no-user"},
	}
	for want, in := range cases {
		if err := in.Normalize(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", in, err, want)
		}
	}
	in := Input{Name: "ok", UNC: "//fs01/share/folder", Username: "svc@corp.example"}
	if err := in.Normalize(); err != nil || in.UNC != `\\fs01\share\folder` {
		t.Errorf("forward slashes: %q %v", in.UNC, err)
	}
	pw := Input{Name: "ok", UNC: `\\fs\s`, Username: "u", Password: "a\nb"}
	if err := pw.Normalize(); err == nil {
		t.Error("line break in password accepted")
	}
}
