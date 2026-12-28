// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

// Package store is a hand-written database/sql layer over SQLite. It owns the
// versioned schema (applied at startup), separate read/write connection pools,
// and every query the API and CLI need.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps separate SQLite write (single-connection) and read (multi-connection
// read-only) pools.
type Store struct {
	writeDB *sql.DB
	readDB  *sql.DB
}

// User is a row of the `user` table. Nullable columns are coalesced to "".
type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	Email         string
	LastLogin     int64
	LastActivity  int64
	LastIP        string
	LoginAttempts int64
	Created       int64
	CreatedBy     string
	ResetHash     string
	CanReset      int64
}

// AuthCode is a row of the `authcodes` table.
type AuthCode struct {
	ID          int64
	UserID      int64
	Username    string
	AuthHash    string
	Description string
	LastUsed    int64
	Created     int64
	CreatedBy   string
}

// LoginSession is the resolved session metadata from the `logincodes` table.
type LoginSession struct {
	ID        int64
	UserID    int64
	LastLogin int64
}

// Link is a row of the `links` table.
type Link struct {
	ID               int64
	LinkID           string
	UserID           int64
	LastVisit        int64
	LastCommentTime  int64
	LastCommentCount int64
	FirstVisit       int64
	LastCall         string
	Developers       string
}

// App is a row of the `apps` table.
type App struct {
	Name        string
	Description string
	Link        string
	Platform    string
}

// LinkUpdate is one parsed link update from an API `update` call.
type LinkUpdate struct {
	LinkID       string
	HasComment   bool
	CommentCount int64
	MarkLink     bool
}

const defaultJournalSizeLimit = 64 * 1024 * 1024 // 64 MiB

func useSinglePoolPath(path string) bool {
	if path == "" || path == ":memory:" {
		return true
	}
	if !strings.HasPrefix(path, "file:") {
		return false
	}
	if strings.HasPrefix(path, "file::memory:") {
		return true
	}
	if _, query, ok := strings.Cut(path, "?"); ok {
		vals, err := url.ParseQuery(query)
		if err == nil && strings.EqualFold(vals.Get("mode"), "memory") {
			return true
		}
	}
	return false
}

func appendURIParams(baseURI, params string) string {
	if strings.Contains(baseURI, "?") {
		return baseURI + "&" + params
	}
	return baseURI + "?" + params
}

func fileURIForPath(path string) (string, error) {
	if strings.HasPrefix(path, "file:") {
		return path, nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	escaped := filepath.ToSlash(absPath)
	escaped = strings.ReplaceAll(escaped, "%", "%25")
	escaped = strings.ReplaceAll(escaped, "?", "%3F")
	escaped = strings.ReplaceAll(escaped, "#", "%23")
	return "file:" + escaped, nil
}

func writeDSN(path string) (string, error) {
	writePragmas := fmt.Sprintf(
		"_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=journal_size_limit(%d)",
		defaultJournalSizeLimit,
	)
	if path == "" || path == ":memory:" {
		return path, nil
	}
	uri, err := fileURIForPath(path)
	if err != nil {
		return "", err
	}
	return appendURIParams(uri, writePragmas), nil
}

func readOnlyDSN(path string) (string, error) {
	const readPragmas = "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)"
	uri, err := fileURIForPath(path)
	if err != nil {
		return "", err
	}
	return appendURIParams(uri, readPragmas), nil
}

// Open opens (creating if needed) the SQLite database at path, applies the
// required pragmas, runs versioned migrations, and initializes separate read
// and write connection pools.
func Open(path string) (*Store, error) {
	wDSN, err := writeDSN(path)
	if err != nil {
		return nil, fmt.Errorf("write pool dsn: %w", err)
	}
	writeDB, err := sql.Open("sqlite", wDSN)
	if err != nil {
		return nil, err
	}
	// SQLite is a single-writer database; one write connection avoids
	// "database is locked" contention between concurrent writers.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
		fmt.Sprintf("PRAGMA journal_size_limit=%d", defaultJournalSizeLimit),
	} {
		if _, err := writeDB.Exec(pragma); err != nil {
			writeDB.Close()
			return nil, fmt.Errorf("%s: %w", pragma, err)
		}
	}
	if err := runMigrations(writeDB); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}

	var readDB *sql.DB
	if useSinglePoolPath(path) {
		readDB = writeDB
	} else {
		rDSN, err := readOnlyDSN(path)
		if err != nil {
			writeDB.Close()
			return nil, fmt.Errorf("read pool dsn: %w", err)
		}
		readDB, err = sql.Open("sqlite", rDSN)
		if err != nil {
			writeDB.Close()
			return nil, fmt.Errorf("open read pool: %w", err)
		}
		maxReaders := max(4, runtime.NumCPU())
		readDB.SetMaxOpenConns(maxReaders)
		readDB.SetMaxIdleConns(maxReaders)
		if err := readDB.Ping(); err != nil {
			readDB.Close()
			writeDB.Close()
			return nil, fmt.Errorf("ping read pool: %w", err)
		}
	}

	return &Store{
		writeDB: writeDB,
		readDB:  readDB,
	}, nil
}

// Close closes the database connection pools, running a best-effort WAL
// truncate checkpoint after readers are closed so the WAL file does not stay
// bloated across restarts.
func (s *Store) Close() error {
	var readErr, writeErr error
	if s.readDB != nil && s.readDB != s.writeDB {
		readErr = s.readDB.Close()
	}
	if s.writeDB != nil {
		_, _ = s.writeDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		writeErr = s.writeDB.Close()
	}
	return errors.Join(readErr, writeErr)
}

// Ping verifies that the database read pool can read the schema and that the
// write pool is not closed or broken. The write-pool check is bounded to 500ms
// and treats a timeout while the parent context is still active as a busy
// write queue rather than an unhealthy database.
func (s *Store) Ping(ctx context.Context) error {
	var n int
	if err := s.readDB.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&n); err != nil {
		return err
	}
	if s.writeDB != s.readDB {
		wctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		if err := s.writeDB.QueryRowContext(wctx, `SELECT count(*) FROM sqlite_schema`).Scan(&n); err != nil {
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				return nil
			}
			return err
		}
	}
	return nil
}

// ErrNotFound is returned by lookups with no matching row.
var ErrNotFound = errors.New("not found")

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// ---- users ----

const userColumns = `id, username, password_hash, COALESCE(email,''), lastlogin, lastactivity, COALESCE(lastip,''), loginattempts, created, COALESCE(createdby,''), COALESCE(resethash,''), canreset`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Email, &u.LastLogin,
		&u.LastActivity, &u.LastIP, &u.LoginAttempts, &u.Created, &u.CreatedBy,
		&u.ResetHash, &u.CanReset)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// GetUserByUsername returns the user with the given username, or ErrNotFound.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.readDB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM user WHERE username = ? COLLATE NOCASE LIMIT 1`, username))
}

// GetUserByID returns the user with the given id, or ErrNotFound.
func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.readDB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM user WHERE id = ? LIMIT 1`, id))
}

// CreateUser inserts a new user. It returns an error satisfying
// IsUniqueViolation when the username already exists.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash, email string, created int64, createdBy, lastIP string) (int64, error) {
	res, err := s.writeDB.ExecContext(ctx,
		`INSERT INTO user (username, password_hash, email, created, createdby, lastip) VALUES (?, ?, ?, ?, ?, ?)`,
		username, passwordHash, email, created, createdBy, lastIP)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// IsUniqueViolation reports whether err is a UNIQUE constraint failure.
func IsUniqueViolation(err error) bool { return isUniqueViolation(err) }

// UpdatePasswordHash replaces a user's stored password hash (used for the
// transparent legacy->argon2id rehash during login without revoking sessions).
func (s *Store) UpdatePasswordHash(ctx context.Context, userID int64, hash string) error {
	_, err := s.writeDB.ExecContext(ctx, `UPDATE user SET password_hash = ? WHERE id = ?`, hash, userID)
	return err
}

// UpdatePasswordAndRevokeLogins replaces a user's stored password hash and
// deletes all of their account-API login tokens in a single transaction.
func (s *Store) UpdatePasswordAndRevokeLogins(ctx context.Context, userID int64, hash string) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE user SET password_hash = ? WHERE id = ?`, hash, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM logincodes WHERE userid = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListUsers returns all users ordered by id.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT `+userColumns+` FROM user ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUserCascade deletes a user and lets SQLite FOREIGN KEY ... ON DELETE
// CASCADE remove all of their authcodes, links, and logincodes.
func (s *Store) DeleteUserCascade(ctx context.Context, userID int64) error {
	_, err := s.writeDB.ExecContext(ctx, `DELETE FROM user WHERE id = ?`, userID)
	return err
}

// ---- authcodes ----

// InsertAuthCode creates a device auth code for a user. It returns an error
// satisfying IsUniqueViolation when (userid, authhash) already exists.
func (s *Store) InsertAuthCode(ctx context.Context, userID int64, username, code, description string, created int64, createdBy string) error {
	_, err := s.writeDB.ExecContext(ctx,
		`INSERT INTO authcodes (userid, username, authhash, description, created, createdby) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, username, code, description, created, createdBy)
	return err
}

// FindAuthCode looks up a device auth code by (username, authhash).
func (s *Store) FindAuthCode(ctx context.Context, username, code string) (*AuthCode, error) {
	row := s.readDB.QueryRowContext(ctx,
		`SELECT id, userid, username, authhash, description, lastused, created, COALESCE(createdby,'')
		 FROM authcodes WHERE username = ? COLLATE NOCASE AND authhash = ? LIMIT 1`, username, code)
	ac := &AuthCode{}
	err := row.Scan(&ac.ID, &ac.UserID, &ac.Username, &ac.AuthHash, &ac.Description, &ac.LastUsed, &ac.Created, &ac.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return ac, nil
}

func scanAuthCodes(rows *sql.Rows) ([]*AuthCode, error) {
	defer rows.Close()
	var out []*AuthCode
	for rows.Next() {
		ac := &AuthCode{}
		if err := rows.Scan(&ac.ID, &ac.UserID, &ac.Username, &ac.AuthHash, &ac.Description, &ac.LastUsed, &ac.Created, &ac.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, ac)
	}
	return out, rows.Err()
}

// ListAuthCodesByUserID returns a user's auth codes, newest first (the
// account API `devices` ordering).
func (s *Store) ListAuthCodesByUserID(ctx context.Context, userID int64) ([]*AuthCode, error) {
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT id, userid, username, authhash, description, lastused, created, COALESCE(createdby,'')
		 FROM authcodes WHERE userid = ? ORDER BY created DESC, id DESC`, userID)
	if err != nil {
		return nil, err
	}
	return scanAuthCodes(rows)
}

// ListAuthCodesByUsername returns a user's auth codes, oldest first (CLI).
func (s *Store) ListAuthCodesByUsername(ctx context.Context, username string) ([]*AuthCode, error) {
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT id, userid, username, authhash, description, lastused, created, COALESCE(createdby,'')
		 FROM authcodes WHERE username = ? COLLATE NOCASE ORDER BY id`, username)
	if err != nil {
		return nil, err
	}
	return scanAuthCodes(rows)
}

// DeleteAuthCode removes one auth code; returns rows affected.
func (s *Store) DeleteAuthCode(ctx context.Context, userID int64, username, code string) (int64, error) {
	res, err := s.writeDB.ExecContext(ctx,
		`DELETE FROM authcodes WHERE userid = ? AND username = ? COLLATE NOCASE AND authhash = ?`,
		userID, username, code)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteAuthCodes removes multiple auth codes in a single transaction; returns
// total rows affected.
func (s *Store) DeleteAuthCodes(ctx context.Context, userID int64, username string, codes []string) (int64, error) {
	if len(codes) == 0 {
		return 0, nil
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `DELETE FROM authcodes WHERE userid = ? AND username = ? COLLATE NOCASE AND authhash = ?`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	var total int64
	for _, code := range codes {
		res, err := stmt.ExecContext(ctx, userID, username, code)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		total += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return total, nil
}

// ---- logincodes ----

func hashLoginToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// InsertLoginCode stores an account-API login token for a user, hashed at rest.
func (s *Store) InsertLoginCode(ctx context.Context, userID int64, token string, now int64) error {
	_, err := s.writeDB.ExecContext(ctx,
		`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, ?, ?)`,
		userID, hashLoginToken(token), now, now)
	return err
}

// RecordLogin stores a hashed account-API login token and updates the user's
// lastlogin, lastactivity, and lastip fields in a single transaction.
func (s *Store) RecordLogin(ctx context.Context, userID int64, token string, now int64, lastIP string) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, ?, ?)`,
		userID, hashLoginToken(token), now, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE user SET lastlogin = ?, lastactivity = ?, lastip = ? WHERE id = ?`,
		now, now, lastIP, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// FindLoginSession resolves an account-API login token to its session row,
// joining logincodes and user like the original checkAuth(). Matches both
// sha256-hashed tokens and pre-existing legacy plaintext rows (never matching
// a stored sha256:... hash directly as a bearer token), transparently upgrading
// matched legacy plaintext rows to hashed-at-rest.
func (s *Store) FindLoginSession(ctx context.Context, username, token string) (*LoginSession, error) {
	if token == "" {
		return nil, ErrNotFound
	}
	hashed := hashLoginToken(token)
	sess := &LoginSession{}
	var storedHash string
	err := s.readDB.QueryRowContext(ctx,
		`SELECT logincodes.id, user.id, logincodes.lastlogin, logincodes.authhash
		 FROM logincodes JOIN user ON user.id = logincodes.userid
		 WHERE user.username = ? COLLATE NOCASE
		   AND (logincodes.authhash = ? OR (logincodes.authhash = ? AND substr(logincodes.authhash, 1, 7) <> 'sha256:'))
		 ORDER BY CASE WHEN substr(logincodes.authhash, 1, 7) <> 'sha256:' THEN 0 ELSE 1 END
		 LIMIT 1`,
		username, hashed, token).Scan(&sess.ID, &sess.UserID, &sess.LastLogin, &storedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(storedHash, "sha256:") {
		// Best-effort transparent upgrade of all matching legacy plaintext rows
		// for this user so duplicate plaintext entries don't remain unhashed.
		_, _ = s.writeDB.ExecContext(ctx,
			`UPDATE logincodes SET authhash = ?
			 WHERE userid = ? AND authhash = ? AND substr(authhash, 1, 7) <> 'sha256:'`,
			hashed, sess.UserID, token)
	}
	return sess, nil
}

// FindLoginUser resolves an account-API login token to a user id.
func (s *Store) FindLoginUser(ctx context.Context, username, token string) (int64, error) {
	sess, err := s.FindLoginSession(ctx, username, token)
	if err != nil {
		return 0, err
	}
	return sess.UserID, nil
}

// DeleteLoginCodesByUserID revokes all account-API login tokens for a user.
func (s *Store) DeleteLoginCodesByUserID(ctx context.Context, userID int64) error {
	_, err := s.writeDB.ExecContext(ctx, `DELETE FROM logincodes WHERE userid = ?`, userID)
	return err
}

// ---- activity tracking ----

// TouchAuthCodeUsage updates an auth code's lastused timestamp and its user's
// lastactivity and lastip in a single transaction.
func (s *Store) TouchAuthCodeUsage(ctx context.Context, authCodeID, userID, now int64, lastIP string) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE authcodes SET lastused = ? WHERE id = ?`, now, authCodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user SET lastactivity = ?, lastip = ? WHERE id = ?`, now, lastIP, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// TouchLoginUsage updates a login session's lastlogin timestamp and its user's
// lastactivity and lastip in a single transaction.
func (s *Store) TouchLoginUsage(ctx context.Context, loginID, userID, now int64, lastIP string) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE logincodes SET lastlogin = ? WHERE id = ?`, now, loginID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user SET lastactivity = ?, lastip = ? WHERE id = ?`, now, lastIP, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// TouchUserActivity updates a user's lastactivity and lastip fields.
func (s *Store) TouchUserActivity(ctx context.Context, userID, now int64, lastIP string) error {
	_, err := s.writeDB.ExecContext(ctx, `UPDATE user SET lastactivity = ?, lastip = ? WHERE id = ?`, now, lastIP, userID)
	return err
}

// ---- links ----

// UpsertLinks applies a batch of link updates in one transaction, using an
// INSERT ... ON CONFLICT upsert with the original insertLinks() semantics:
//
//   - comment counts only ever increase (MAX), comment time moves only when a
//     comment count is part of the update;
//   - lastvisit/firstvisit move only when the link itself is marked;
//   - firstvisit is set on first mark and never overwritten afterwards;
//   - lastcall always becomes the calling device, developers appends the dev
//     if non-empty and not already present.
//
// Updates for link ids shorter than 6 characters are skipped (the caller
// still counts them in its response, like the original).
func (s *Store) UpsertLinks(ctx context.Context, userID int64, dev, device string, updates []LinkUpdate, now int64) error {
	if len(updates) == 0 {
		return nil
	}
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO links (linkid, userid, lastvisit, lastcommenttime, lastcommentcount, firstvisit, lastcall, developers)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(linkid, userid) DO UPDATE SET
			lastcommentcount = CASE WHEN ? THEN MAX(lastcommentcount, excluded.lastcommentcount) ELSE lastcommentcount END,
			lastcommenttime  = CASE WHEN ? THEN excluded.lastcommenttime ELSE lastcommenttime END,
			lastvisit        = CASE WHEN ? THEN excluded.lastvisit ELSE lastvisit END,
			firstvisit       = CASE WHEN ? THEN (CASE WHEN firstvisit = 0 THEN excluded.lastvisit ELSE firstvisit END) ELSE firstvisit END,
			lastcall         = excluded.lastcall,
			developers       = CASE
				WHEN excluded.developers = '' THEN developers
				WHEN developers IS NULL OR developers = '' THEN excluded.developers
				WHEN INSTR(', ' || developers || ', ', ', ' || excluded.developers || ', ') > 0 THEN developers
				ELSE developers || ', ' || excluded.developers
			END`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, u := range updates {
		if len(u.LinkID) < 6 {
			continue
		}
		var commentCount, commentTime, lastVisit int64
		if u.HasComment {
			commentCount = u.CommentCount
			if commentCount < 0 {
				// The original column was MySQL unsigned: negative values
				// (the internal -1 sentinel) were clipped to 0. Store 0.
				commentCount = 0
			}
			commentTime = now
		}
		if u.MarkLink {
			lastVisit = now
		}
		hasComment := 0
		if u.HasComment {
			hasComment = 1
		}
		mark := 0
		if u.MarkLink {
			mark = 1
		}
		_, err := stmt.ExecContext(ctx, u.LinkID, userID, lastVisit, commentTime, commentCount, lastVisit, device, dev,
			hasComment, hasComment, mark, mark)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

const linkColumns = `id, linkid, userid, lastvisit, lastcommenttime, lastcommentcount, firstvisit, COALESCE(lastcall,''), COALESCE(developers,'')`

func scanLinks(rows *sql.Rows) ([]*Link, error) {
	defer rows.Close()
	var out []*Link
	for rows.Next() {
		l := &Link{}
		if err := rows.Scan(&l.ID, &l.LinkID, &l.UserID, &l.LastVisit, &l.LastCommentTime, &l.LastCommentCount, &l.FirstVisit, &l.LastCall, &l.Developers); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

const readLinksChunkSize = 500

// ReadLinks returns the given user's rows for the requested link ids,
// ordered by row id.
func (s *Store) ReadLinks(ctx context.Context, userID int64, ids []string) ([]*Link, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	unique := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	var out []*Link
	chunks := 0
	for start := 0; start < len(unique); start += readLinksChunkSize {
		end := start + readLinksChunkSize
		if end > len(unique) {
			end = len(unique)
		}
		chunk := unique[start:end]
		chunks++
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, 0, len(chunk)+1)
		args = append(args, userID)
		for _, id := range chunk {
			args = append(args, id)
		}
		rows, err := s.readDB.QueryContext(ctx,
			`SELECT `+linkColumns+` FROM links WHERE userid = ? AND linkid IN (`+placeholders+`) ORDER BY id`, args...)
		if err != nil {
			return nil, err
		}
		batch, err := scanLinks(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, batch...)
	}
	if chunks > 1 {
		sort.Slice(out, func(i, j int) bool {
			return out[i].ID < out[j].ID
		})
	}
	return out, nil
}

// HistoryLinks returns a user's links changed at/after time (when time > 0),
// paged by offset with a page size of 100, like the original historyLinks().
func (s *Store) HistoryLinks(ctx context.Context, userID, since, offset int64) ([]*Link, error) {
	if offset < 0 {
		offset = 0
	}
	var rows *sql.Rows
	var err error
	if since > 0 {
		rows, err = s.readDB.QueryContext(ctx,
			`SELECT `+linkColumns+` FROM links
			 WHERE (lastvisit >= ? OR lastcommenttime >= ?) AND userid = ?
			 ORDER BY id LIMIT 100 OFFSET ?`, since, since, userID, offset)
	} else {
		rows, err = s.readDB.QueryContext(ctx,
			`SELECT `+linkColumns+` FROM links WHERE userid = ? ORDER BY id LIMIT 100 OFFSET ?`,
			userID, offset)
	}
	if err != nil {
		return nil, err
	}
	return scanLinks(rows)
}

// RecentLinks returns a user's 20 most recently visited links (account API
// history): ORDER BY lastvisit DESC LIMIT 20.
func (s *Store) RecentLinks(ctx context.Context, userID int64) ([]*Link, error) {
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT `+linkColumns+` FROM links WHERE userid = ? ORDER BY lastvisit DESC LIMIT 20`, userID)
	if err != nil {
		return nil, err
	}
	return scanLinks(rows)
}

// ---- apps ----

// ListApps returns apps, optionally filtered by platform. An empty platform
// or "all" returns everything, like the original apps.php.
func (s *Store) ListApps(ctx context.Context, platform string) ([]*App, error) {
	var rows *sql.Rows
	var err error
	if platform == "" || platform == "all" {
		rows, err = s.readDB.QueryContext(ctx, `SELECT name, COALESCE(description,''), link, platform FROM apps ORDER BY id`)
	} else {
		rows, err = s.readDB.QueryContext(ctx, `SELECT name, COALESCE(description,''), link, platform FROM apps WHERE platform = ? ORDER BY id`, platform)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*App
	for rows.Next() {
		a := &App{}
		if err := rows.Scan(&a.Name, &a.Description, &a.Link, &a.Platform); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// InsertApp adds an app row (used by tests and manual seeding).
func (s *Store) InsertApp(ctx context.Context, name, description, link, platform string) error {
	_, err := s.writeDB.ExecContext(ctx,
		`INSERT INTO apps (name, description, link, platform) VALUES (?, ?, ?, ?)`,
		name, description, link, platform)
	return err
}
