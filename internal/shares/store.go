// Package shares manages the SMB file shares that catalog apps install from
// (Settings > File shares). A share has a name, a UNC path and optionally
// an account; the password is sealed at rest. Catalog app definitions name
// a share (method "smb") instead of holding credentials, and the share's
// credentials reach build and deploy guests only through environment
// variables.
package shares

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mumbles27/PerfectImage/internal/catalog"
	"github.com/mumbles27/PerfectImage/internal/secrets"
	"github.com/mumbles27/PerfectImage/internal/store"
)

// ErrNotFound is returned when no share has the given name or ID.
var ErrNotFound = errors.New("shares: share not found")

var (
	// \\server\share or \\server\share\folder\..., server a host name or IPv4.
	uncRE  = regexp.MustCompile(`^\\\\[A-Za-z0-9][A-Za-z0-9.-]{0,252}\\[^\\/:*?"<>|\x00-\x1f]{1,80}(\\[^\\/:*?"<>|\x00-\x1f]{1,255})*$`)
	userRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}(\\[A-Za-z0-9][A-Za-z0-9 ._@$-]{0,63})?$`)
)

// Share is a stored share. The password is never loaded into it.
type Share struct {
	ID          int64
	Name        string
	UNC         string
	Username    string
	HasPassword bool
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time

	sealed string
}

// Input creates or updates a share.
type Input struct {
	Name        string
	UNC         string
	Username    string
	Password    string // on update, empty keeps the stored password
	Description string
	// ClearPassword removes the stored password (and account) on update.
	ClearPassword bool
}

// Normalize trims and validates the input.
func (in *Input) Normalize() error {
	in.Name = strings.TrimSpace(in.Name)
	in.UNC = strings.TrimRight(strings.TrimSpace(strings.ReplaceAll(in.UNC, "/", `\`)), `\`)
	in.Username = strings.TrimSpace(in.Username)
	in.Description = strings.TrimSpace(in.Description)
	var probs []string
	if !catalog.ShareNameRE.MatchString(in.Name) {
		probs = append(probs, "Name: lowercase letters, digits and dashes, starting with a letter or digit (max 40)")
	}
	if !uncRE.MatchString(in.UNC) {
		probs = append(probs, `Path: a UNC path such as \\fileserver\software or \\10.0.0.5\share\folder`)
	}
	if in.Username != "" && !userRE.MatchString(in.Username) {
		probs = append(probs, `Account: user, DOMAIN\user or user@domain`)
	}
	if strings.ContainsAny(in.Password, "\r\n\x00") || utf8.RuneCountInString(in.Password) > 256 {
		probs = append(probs, "Password: at most 256 characters and no line breaks")
	}
	if in.Password != "" && in.Username == "" {
		probs = append(probs, "Password: set the account too")
	}
	if utf8.RuneCountInString(in.Description) > 200 {
		probs = append(probs, "Description: at most 200 characters")
	}
	if len(probs) > 0 {
		return errors.New(strings.Join(probs, "; "))
	}
	return nil
}

// Store persists shares.
type Store struct {
	db     *store.DB
	sealer secrets.Sealer
	now    func() time.Time
}

// NewStore returns a share store.
func NewStore(db *store.DB, sealer secrets.Sealer) *Store {
	return &Store{db: db, sealer: sealer, now: time.Now}
}

func aad(name string) string { return "shares:" + name + ":password" }

const cols = `id, name, unc, username, password, description, created_at, updated_at`

func scan(row interface{ Scan(...any) error }) (*Share, error) {
	var s Share
	var created, updated int64
	if err := row.Scan(&s.ID, &s.Name, &s.UNC, &s.Username, &s.sealed, &s.Description, &created, &updated); err != nil {
		return nil, err
	}
	s.HasPassword = s.sealed != ""
	s.CreatedAt, s.UpdatedAt = time.UnixMilli(created).UTC(), time.UnixMilli(updated).UTC()
	return &s, nil
}

// List returns all shares by name.
func (s *Store) List(ctx context.Context) ([]*Share, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cols+` FROM shares_shares ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Share
	for rows.Next() {
		sh, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

// Get returns a share by ID.
func (s *Store) Get(ctx context.Context, id int64) (*Share, error) {
	sh, err := scan(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM shares_shares WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sh, err
}

// ByName returns a share by name.
func (s *Store) ByName(ctx context.Context, name string) (*Share, error) {
	sh, err := scan(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM shares_shares WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sh, err
}

// Create adds a share.
func (s *Store) Create(ctx context.Context, in Input) (*Share, error) {
	if err := in.Normalize(); err != nil {
		return nil, err
	}
	sealed, err := s.seal(in.Name, in.Password)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().UnixMilli()
	res, err := s.db.ExecContext(ctx, `INSERT INTO shares_shares (name, unc, username, password, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, in.Name, in.UNC, in.Username, sealed, in.Description, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("a share named %q already exists", in.Name)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.Get(ctx, id)
}

// Update changes a share. The name cannot change: app definitions refer to
// it. An empty password keeps the stored one unless ClearPassword is set.
func (s *Store) Update(ctx context.Context, id int64, in Input) (*Share, error) {
	old, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	in.Name = old.Name
	if in.ClearPassword {
		in.Password = ""
	}
	if err := in.Normalize(); err != nil {
		return nil, err
	}
	sealed := old.sealed
	switch {
	case in.ClearPassword || in.Username == "":
		sealed = ""
	case in.Password != "":
		if sealed, err = s.seal(in.Name, in.Password); err != nil {
			return nil, err
		}
	}
	_, err = s.db.ExecContext(ctx, `UPDATE shares_shares SET unc = ?, username = ?, password = ?, description = ?, updated_at = ? WHERE id = ?`,
		in.UNC, in.Username, sealed, in.Description, s.now().UTC().UnixMilli(), id)
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// Delete removes a share.
func (s *Store) Delete(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM shares_shares WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) seal(name, password string) (string, error) {
	if password == "" {
		return "", nil
	}
	sealed, err := secrets.EncryptString(s.sealer, password, aad(name))
	if err != nil {
		return "", fmt.Errorf("shares: seal password: %w", err)
	}
	return sealed, nil
}

// Access returns a share with its unsealed password, for install scripts.
func (s *Store) Access(ctx context.Context, name string) (catalog.ShareAccess, error) {
	sh, err := s.ByName(ctx, name)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return catalog.ShareAccess{}, fmt.Errorf("%w %q: add it in Settings > File shares", catalog.ErrUnknownShare, name)
		}
		return catalog.ShareAccess{}, err
	}
	acc := catalog.ShareAccess{Name: sh.Name, UNC: sh.UNC, Username: sh.Username}
	if sh.sealed != "" {
		if acc.Password, err = secrets.DecryptString(s.sealer, sh.sealed, aad(sh.Name)); err != nil {
			return catalog.ShareAccess{}, fmt.Errorf("shares: unseal password of %q: %w", name, err)
		}
	}
	return acc, nil
}

// Resolver adapts the store to catalog.SetShareResolver.
func (s *Store) Resolver() catalog.ShareResolver {
	return func(name string) (catalog.ShareAccess, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.Access(ctx, name)
	}
}
