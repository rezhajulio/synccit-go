// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestUpsertSemantics(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1000)

	// Plain link mark.
	if err := st.UpsertLinks(ctx, uid, "dev1", "phone", []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}, now); err != nil {
		t.Fatal(err)
	}
	// Comments-only update: must not mark the link.
	if err := st.UpsertLinks(ctx, uid, "dev1", "phone", []LinkUpdate{{LinkID: "bbbbbb", HasComment: true, CommentCount: 42}}, now); err != nil {
		t.Fatal(err)
	}
	links, err := st.ReadLinks(ctx, uid, []string{"aaaaaa", "bbbbbb"})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2", len(links))
	}
	byID := map[string]*Link{}
	for _, l := range links {
		byID[l.LinkID] = l
	}
	if a := byID["aaaaaa"]; a.LastVisit != now || a.FirstVisit != now || a.LastCommentCount != 0 || a.LastCommentTime != 0 {
		t.Errorf("plain mark wrong: %+v", a)
	}
	if b := byID["bbbbbb"]; b.LastVisit != 0 || b.FirstVisit != 0 || b.LastCommentCount != 42 || b.LastCommentTime != now {
		t.Errorf("comments-only wrong: %+v", b)
	}

	// Later update: lower comment count keeps the max but moves comment
	// time; marking the link now sets lastvisit but not firstvisit's
	// original... firstvisit was 0 for bbbbbb, so it gets set now.
	later := int64(2000)
	if err := st.UpsertLinks(ctx, uid, "dev2", "tablet", []LinkUpdate{
		{LinkID: "bbbbbb", HasComment: true, CommentCount: 10, MarkLink: true},
		{LinkID: "aaaaaa", MarkLink: true},
	}, later); err != nil {
		t.Fatal(err)
	}
	links, _ = st.ReadLinks(ctx, uid, []string{"aaaaaa", "bbbbbb"})
	for _, l := range links {
		byID[l.LinkID] = l
	}
	if b := byID["bbbbbb"]; b.LastCommentCount != 42 || b.LastCommentTime != later || b.LastVisit != later || b.FirstVisit != later {
		t.Errorf("max/firstvisit semantics wrong: %+v", b)
	}
	if a := byID["aaaaaa"]; a.LastVisit != later || a.FirstVisit != now {
		t.Errorf("firstvisit must be preserved: %+v", a)
	}
	if byID["aaaaaa"].Developers != "dev1, dev2" {
		t.Errorf("developers append wrong: %q", byID["aaaaaa"].Developers)
	}
	if byID["aaaaaa"].LastCall != "tablet" {
		t.Errorf("lastcall wrong: %q", byID["aaaaaa"].LastCall)
	}

	// Short ids are skipped by the insert loop.
	if err := st.UpsertLinks(ctx, uid, "dev1", "phone", []LinkUpdate{{LinkID: "abc", MarkLink: true}}, now); err != nil {
		t.Fatal(err)
	}
	links, _ = st.ReadLinks(ctx, uid, []string{"abc"})
	if len(links) != 0 {
		t.Errorf("short id was stored: %+v", links)
	}
}

func TestUserUniquenessAndCascade(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, "james", "hash2", "", 100, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("duplicate create err = %v, want unique violation", err)
	}
	if err := st.InsertAuthCode(ctx, uid, "james", "abc123", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(ctx, uid, "tok", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertLinks(ctx, uid, "dev", "phone", []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}, 100); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteUserCascade(ctx, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserByUsername(ctx, "james"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("user still exists: %v", err)
	}
	if _, err := st.FindAuthCode(ctx, "james", "abc123"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("authcode still exists: %v", err)
	}
	if _, err := st.FindLoginUser(ctx, "james", "tok"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("logincode still exists: %v", err)
	}
	links, _ := st.ReadLinks(ctx, uid, []string{"aaaaaa"})
	if len(links) != 0 {
		t.Fatalf("links still exist after cascade")
	}
}

func TestHistoryPaging(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, _ := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	var updates []LinkUpdate
	for _, id := range []string{"link01", "link02", "link03", "link04", "link05"} {
		updates = append(updates, LinkUpdate{LinkID: id, MarkLink: true})
	}
	if err := st.UpsertLinks(ctx, uid, "dev", "phone", updates, 5000); err != nil {
		t.Fatal(err)
	}
	all, err := st.HistoryLinks(ctx, uid, 0, 0)
	if err != nil || len(all) != 5 {
		t.Fatalf("history all: %v links, err %v", len(all), err)
	}
	page, _ := st.HistoryLinks(ctx, uid, 0, 3)
	if len(page) != 2 {
		t.Fatalf("history offset 3: %d links, want 2", len(page))
	}
	since, _ := st.HistoryLinks(ctx, uid, 4000, 0)
	if len(since) != 5 {
		t.Fatalf("history since 4000: %d, want 5", len(since))
	}
	future, _ := st.HistoryLinks(ctx, uid, 999999, 0)
	if len(future) != 0 {
		t.Fatalf("history future: %d, want 0", len(future))
	}
	neg, err := st.HistoryLinks(ctx, uid, 0, -10)
	if err != nil || len(neg) != 5 {
		t.Fatalf("history negative offset: %v links, err %v", len(neg), err)
	}
}

func TestUpsertLinksEmptyUpdates(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertLinks(ctx, uid, "dev1", "phone", nil, 1000); err != nil {
		t.Fatalf("UpsertLinks(nil) error: %v", err)
	}
	if err := st.UpsertLinks(ctx, uid, "dev1", "phone", []LinkUpdate{}, 1000); err != nil {
		t.Fatalf("UpsertLinks(empty) error: %v", err)
	}
}

func TestUpsertDevelopersDeduplication(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	upd := []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}

	steps := []struct {
		dev  string
		want string
	}{
		{"dev1", "dev1"},
		{"dev1", "dev1"},
		{"", "dev1"},
		{"dev2", "dev1, dev2"},
		{"dev1", "dev1, dev2"},
		{"dev2", "dev1, dev2"},
		{"", "dev1, dev2"},
		// Substring of existing dev must still be appended as a distinct token.
		{"dev", "dev1, dev2, dev"},
		{"dev", "dev1, dev2, dev"},
	}
	for i, step := range steps {
		if err := st.UpsertLinks(ctx, uid, step.dev, "phone", upd, int64(1000+i)); err != nil {
			t.Fatalf("step %d (%q): %v", i, step.dev, err)
		}
		links, err := st.ReadLinks(ctx, uid, []string{"aaaaaa"})
		if err != nil || len(links) != 1 {
			t.Fatalf("step %d read: %v (%d)", i, err, len(links))
		}
		if links[0].Developers != step.want {
			t.Fatalf("step %d (%q): developers = %q, want %q", i, step.dev, links[0].Developers, step.want)
		}
	}

	// Link initially inserted with empty developer gets cleanly populated later.
	upd2 := []LinkUpdate{{LinkID: "bbbbbb", MarkLink: true}}
	if err := st.UpsertLinks(ctx, uid, "", "phone", upd2, 2000); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertLinks(ctx, uid, "dev1", "phone", upd2, 2001); err != nil {
		t.Fatal(err)
	}
	links, err := st.ReadLinks(ctx, uid, []string{"bbbbbb"})
	if err != nil || len(links) != 1 {
		t.Fatalf("read bbbbbb: %v (%d)", err, len(links))
	}
	if links[0].Developers != "dev1" {
		t.Fatalf("developers after empty initial = %q, want %q", links[0].Developers, "dev1")
	}
}

func TestReadLinksChunkedAndDeduplicated(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	const total = 1250
	updates := make([]LinkUpdate, total)
	for i := 0; i < total; i++ {
		updates[i] = LinkUpdate{
			LinkID:   fmt.Sprintf("lnk%04d", i),
			MarkLink: true,
		}
	}
	if err := st.UpsertLinks(ctx, uid, "dev", "phone", updates, 5000); err != nil {
		t.Fatal(err)
	}

	// Request IDs in reverse order with duplicates and missing IDs so that
	// chunks return out-of-order rows that must be merged and sorted by ID.
	queryIDs := make([]string, 0, total*2+2)
	for i := total - 1; i >= 0; i-- {
		id := fmt.Sprintf("lnk%04d", i)
		queryIDs = append(queryIDs, id, id)
	}
	queryIDs = append(queryIDs, "missing1", "missing2")

	got, err := st.ReadLinks(ctx, uid, queryIDs)
	if err != nil {
		t.Fatalf("ReadLinks(%d ids) error: %v", len(queryIDs), err)
	}
	if len(got) != total {
		t.Fatalf("got %d links, want %d", len(got), total)
	}
	for i, l := range got {
		wantLinkID := fmt.Sprintf("lnk%04d", i)
		if l.LinkID != wantLinkID {
			t.Fatalf("index %d: got LinkID %q (ID=%d), want %q", i, l.LinkID, l.ID, wantLinkID)
		}
		if i > 0 && l.ID <= got[i-1].ID {
			t.Fatalf("results not strictly ordered by ID at index %d: %d <= %d", i, l.ID, got[i-1].ID)
		}
	}
}

func TestCaseInsensitiveUsernames(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "James", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate username differing only in case must fail with unique violation.
	if _, err := st.CreateUser(ctx, "james", "hash2", "", 100, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("case-insensitive duplicate create err = %v, want unique violation", err)
	}

	// GetUserByUsername matches case-insensitively.
	u, err := st.GetUserByUsername(ctx, "james")
	if err != nil || u.ID != uid {
		t.Fatalf("GetUserByUsername(james) = (%+v, %v), want id %d", u, err, uid)
	}
	u2, err := st.GetUserByUsername(ctx, "JAMES")
	if err != nil || u2.ID != uid {
		t.Fatalf("GetUserByUsername(JAMES) = (%+v, %v), want id %d", u2, err, uid)
	}

	// AuthCode lookups, listings, and deletes match username case-insensitively.
	if err := st.InsertAuthCode(ctx, uid, "James", "code01", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	ac, err := st.FindAuthCode(ctx, "james", "code01")
	if err != nil || ac.UserID != uid {
		t.Fatalf("FindAuthCode(james) = (%+v, %v), want uid %d", ac, err, uid)
	}
	list, err := st.ListAuthCodesByUsername(ctx, "JAMES")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListAuthCodesByUsername(JAMES) = (%d, %v), want 1", len(list), err)
	}
	deleted, err := st.DeleteAuthCode(ctx, uid, "jAmEs", "code01")
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteAuthCode(jAmEs) = (%d, %v), want 1", deleted, err)
	}

	// FindLoginUser matches username case-insensitively.
	if err := st.InsertLoginCode(ctx, uid, "secret-token", 100); err != nil {
		t.Fatal(err)
	}
	gotUID, err := st.FindLoginUser(ctx, "james", "secret-token")
	if err != nil || gotUID != uid {
		t.Fatalf("FindLoginUser(james) = (%d, %v), want %d", gotUID, err, uid)
	}
}

func TestAuthCodeUniqueConstraint(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid1, err := st.CreateUser(ctx, "alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	uid2, err := st.CreateUser(ctx, "bob", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(ctx, uid1, "alice", "abc123", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(ctx, uid1, "alice", "abc123", "tablet", 101, "test"); !IsUniqueViolation(err) {
		t.Fatalf("duplicate (userid, authhash) err = %v, want unique violation", err)
	}
	// Different user with same code is allowed by (userid, authhash) unique index.
	if err := st.InsertAuthCode(ctx, uid2, "bob", "abc123", "phone", 102, "test"); err != nil {
		t.Fatalf("same code for different user failed: %v", err)
	}
}

func TestLoginTokenHashingLegacyAndRevocation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid1, err := st.CreateUser(ctx, "alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	uid2, err := st.CreateUser(ctx, "bob", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	const rawToken = "my-secret-login-token"
	if err := st.InsertLoginCode(ctx, uid1, rawToken, 1000); err != nil {
		t.Fatal(err)
	}

	// Verify raw token is NOT stored in plaintext in logincodes.authhash.
	var stored string
	if err := st.readDB.QueryRow(`SELECT authhash FROM logincodes WHERE userid = ?`, uid1).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == rawToken {
		t.Fatalf("login token stored in plaintext: %q", stored)
	}
	if !strings.HasPrefix(stored, "sha256:") {
		t.Fatalf("stored login token %q does not have sha256: prefix", stored)
	}

	// FindLoginUser succeeds with hashed token.
	gotUID, err := st.FindLoginUser(ctx, "alice", rawToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(hashed) = (%d, %v), want %d", gotUID, err, uid1)
	}
	// Wrong token returns ErrNotFound.
	if _, err := st.FindLoginUser(ctx, "alice", "wrong-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(wrong) err = %v, want ErrNotFound", err)
	}

	// Pass-the-hash regression: presenting the stored sha256:... hash directly
	// must be rejected.
	if _, err := st.FindLoginUser(ctx, "alice", stored); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(storedHash) err = %v, want ErrNotFound", err)
	}
	// Empty token must be rejected immediately.
	if _, err := st.FindLoginUser(ctx, "alice", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(empty) err = %v, want ErrNotFound", err)
	}

	// Pre-existing legacy plaintext row still verifies seamlessly AND is
	// transparently upgraded in place to sha256:... on first successful lookup.
	const legacyToken = "legacy-plaintext-token"
	res, err := st.writeDB.Exec(
		`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, ?, ?)`,
		uid1, legacyToken, 900, 900)
	if err != nil {
		t.Fatal(err)
	}
	legacyID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	gotUID, err = st.FindLoginUser(ctx, "alice", legacyToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(legacy) = (%d, %v), want %d", gotUID, err, uid1)
	}
	var upgraded string
	if err := st.readDB.QueryRow(`SELECT authhash FROM logincodes WHERE id = ?`, legacyID).Scan(&upgraded); err != nil {
		t.Fatal(err)
	}
	wantUpgraded := hashLoginToken(legacyToken)
	if upgraded != wantUpgraded {
		t.Fatalf("legacy row after lookup = %q, want upgraded %q", upgraded, wantUpgraded)
	}
	// Subsequent lookup with the raw legacy token still works (via hashed match),
	// while presenting the upgraded sha256:... hash directly is rejected.
	gotUID, err = st.FindLoginUser(ctx, "alice", legacyToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(legacy second call) = (%d, %v), want %d", gotUID, err, uid1)
	}
	if _, err := st.FindLoginUser(ctx, "alice", upgraded); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(upgradedHash) err = %v, want ErrNotFound", err)
	}

	// Insert token for bob to ensure revocation only affects the target user.
	if err := st.InsertLoginCode(ctx, uid2, "bob-token", 1000); err != nil {
		t.Fatal(err)
	}

	// Revoke all login tokens for alice.
	if err := st.DeleteLoginCodesByUserID(ctx, uid1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindLoginUser(ctx, "alice", rawToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hashed token still valid after revocation: %v", err)
	}
	if _, err := st.FindLoginUser(ctx, "alice", legacyToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy token still valid after revocation: %v", err)
	}
	if gotUID, err := st.FindLoginUser(ctx, "bob", "bob-token"); err != nil || gotUID != uid2 {
		t.Fatalf("bob's token was unexpectedly affected: (%d, %v)", gotUID, err)
	}
}

func TestFindLoginUserPassTheHashAndEmptyToken(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(ctx, uid, "real-token", 1000); err != nil {
		t.Fatal(err)
	}
	var storedHash string
	if err := st.readDB.QueryRow(`SELECT authhash FROM logincodes WHERE userid = ?`, uid).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedHash, "sha256:") {
		t.Fatalf("expected sha256:-prefixed stored hash, got %q", storedHash)
	}
	if _, err := st.FindLoginUser(ctx, "james", storedHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pass-the-hash accepted storedHash %q: err = %v, want ErrNotFound", storedHash, err)
	}

	// Even if a degenerate empty authhash row exists, empty token must never match.
	if _, err := st.writeDB.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, '', 1000, 1000)`, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindLoginUser(ctx, "james", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty token accepted: err = %v, want ErrNotFound", err)
	}
}

// legacySchemaStatements reproduces main's original CREATE TABLE / CREATE INDEX
// DDL before COLLATE NOCASE, idx_authcodes_userid_authhash, and foreign keys
// were introduced.
var legacySchemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS user (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		email TEXT,
		lastlogin INTEGER DEFAULT 0,
		lastactivity INTEGER DEFAULT 0,
		lastip TEXT,
		loginattempts INTEGER DEFAULT 0,
		created INTEGER NOT NULL DEFAULT 0,
		createdby TEXT,
		resethash TEXT,
		canreset INTEGER DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS authcodes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		userid INTEGER NOT NULL,
		username TEXT NOT NULL,
		authhash TEXT NOT NULL,
		description TEXT NOT NULL,
		lastused INTEGER DEFAULT 0,
		created INTEGER DEFAULT 0,
		createdby TEXT
	)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_authhash ON authcodes(authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_userid ON authcodes(userid)`,
	`CREATE TABLE IF NOT EXISTS links (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		linkid TEXT NOT NULL,
		userid INTEGER NOT NULL,
		lastvisit INTEGER NOT NULL DEFAULT 0,
		lastcommenttime INTEGER NOT NULL DEFAULT 0,
		lastcommentcount INTEGER NOT NULL DEFAULT 0,
		firstvisit INTEGER NOT NULL DEFAULT 0,
		lastcall TEXT NOT NULL DEFAULT '',
		developers TEXT NOT NULL DEFAULT '',
		UNIQUE(linkid, userid)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_links_userid ON links(userid)`,
	`CREATE INDEX IF NOT EXISTS idx_links_userid_lastvisit ON links(userid, lastvisit)`,
	`CREATE INDEX IF NOT EXISTS idx_links_userid_lastcommenttime ON links(userid, lastcommenttime)`,
	`CREATE TABLE IF NOT EXISTS logincodes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		userid INTEGER NOT NULL,
		authhash TEXT NOT NULL,
		lastlogin INTEGER NOT NULL DEFAULT 0,
		created INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_logincodes_authhash ON logincodes(authhash)`,
	`CREATE TABLE IF NOT EXISTS faq (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		question TEXT NOT NULL,
		answer TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS apps (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT UNIQUE NOT NULL,
		description TEXT,
		link TEXT NOT NULL,
		platform TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_apps_platform ON apps(platform)`,
}

func createLegacyDB(t *testing.T, seed func(db *sql.DB)) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range legacySchemaStatements {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			t.Fatalf("legacy schema %q: %v", stmt, err)
		}
	}
	if seed != nil {
		seed(db)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func TestUpgradeLegacyDBDuplicateAuthCodes(t *testing.T) {
	ctx := context.Background()
	var aliceID, bobID, earliestID int64
	dbPath := createLegacyDB(t, func(db *sql.DB) {
		res, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('alice', 'hash1', 100)`)
		if err != nil {
			t.Fatal(err)
		}
		aliceID, _ = res.LastInsertId()
		res, err = db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('bob', 'hash2', 100)`)
		if err != nil {
			t.Fatal(err)
		}
		bobID, _ = res.LastInsertId()

		res, err = db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (?, 'alice', 'dup123', 'earliest', 100)`, aliceID)
		if err != nil {
			t.Fatal(err)
		}
		earliestID, _ = res.LastInsertId()
		if _, err := db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (?, 'alice', 'dup123', 'duplicate-2', 200)`, aliceID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (?, 'alice', 'dup123', 'duplicate-3', 300)`, aliceID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (?, 'alice', 'other1', 'other-device', 150)`, aliceID); err != nil {
			t.Fatal(err)
		}
		// Same code belonging to a different user must not be deduplicated.
		if _, err := db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (?, 'bob', 'dup123', 'bob-phone', 120)`, bobID); err != nil {
			t.Fatal(err)
		}
	})

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(legacy DB with duplicate authcodes) failed: %v", err)
	}
	defer st.Close()

	aliceCodes, err := st.ListAuthCodesByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(aliceCodes) != 2 {
		t.Fatalf("alice has %d authcodes after dedupe, want 2", len(aliceCodes))
	}
	if aliceCodes[0].ID != earliestID || aliceCodes[0].AuthHash != "dup123" || aliceCodes[0].Description != "earliest" {
		t.Fatalf("expected earliest dup123 row (id=%d, desc=earliest) kept, got %+v", earliestID, aliceCodes[0])
	}
	if aliceCodes[1].AuthHash != "other1" {
		t.Fatalf("expected other1 kept, got %+v", aliceCodes[1])
	}

	bobCodes, err := st.ListAuthCodesByUsername(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(bobCodes) != 1 || bobCodes[0].AuthHash != "dup123" {
		t.Fatalf("bob's authcode unexpectedly changed: %+v", bobCodes)
	}

	// Unique constraint must now be enforced.
	if err := st.InsertAuthCode(ctx, aliceID, "alice", "dup123", "new-dup", 400, "test"); !IsUniqueViolation(err) {
		t.Fatalf("duplicate InsertAuthCode after upgrade err = %v, want unique violation", err)
	}

	// Reopening the upgraded DB must remain idempotent.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopening upgraded DB failed: %v", err)
	}
	st2.Close()
}

func TestUpgradeLegacyDBCaseInsensitiveUsers(t *testing.T) {
	ctx := context.Background()
	dbPath := createLegacyDB(t, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('admin', 'hash', 100)`); err != nil {
			t.Fatal(err)
		}
	})

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(legacy DB without duplicates) failed: %v", err)
	}
	defer st.Close()

	// Verify idx_user_username_nocase was created with UNIQUE + COLLATE NOCASE.
	def, exists, err := indexSQL(st.readDB, "idx_user_username_nocase")
	if err != nil || !exists || !strings.Contains(strings.ToUpper(def), "UNIQUE") || !strings.Contains(strings.ToUpper(def), "NOCASE") {
		t.Fatalf("indexSQL(idx_user_username_nocase) = (%q, %v, %v), want UNIQUE NOCASE index", def, exists, err)
	}

	// Case-variant duplicate creates must now be rejected.
	for _, variant := range []string{"Admin", "ADMIN", "aDmIn"} {
		if _, err := st.CreateUser(ctx, variant, "hash2", "", 200, "test", ""); !IsUniqueViolation(err) {
			t.Fatalf("CreateUser(%q) after upgrade err = %v, want unique violation", variant, err)
		}
	}

	// Case-insensitive lookup finds the existing user.
	u, err := st.GetUserByUsername(ctx, "ADMIN")
	if err != nil || u.Username != "admin" {
		t.Fatalf("GetUserByUsername(ADMIN) = (%+v, %v), want admin", u, err)
	}
}

func TestUpgradeLegacyDBCaseVariantUserCollision(t *testing.T) {
	dbPath := createLegacyDB(t, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('james', 'hash1', 100)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('James', 'hash2', 101)`); err != nil {
			t.Fatal(err)
		}
	})

	st, err := Open(dbPath)
	if err == nil {
		st.Close()
		t.Fatalf("Open(legacy DB with case-variant duplicate users) succeeded, want error")
	}
	if !strings.Contains(err.Error(), "james") {
		t.Fatalf("expected error to name colliding username 'james', got: %v", err)
	}

	// Verify neither user was deleted.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var count int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM user`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected both colliding users to remain untouched, got count=%d", count)
	}
}

func TestUpdatePasswordAndRevokeLogins(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	aliceID, err := st.CreateUser(ctx, "alice", "old-hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := st.CreateUser(ctx, "bob", "bob-hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	if err := st.InsertLoginCode(ctx, aliceID, "alice-tok-1", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(ctx, aliceID, "alice-tok-2", 1001); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(ctx, bobID, "bob-tok-1", 1002); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(ctx, aliceID, "alice", "devcode1", "phone", 1000, "test"); err != nil {
		t.Fatal(err)
	}

	if err := st.UpdatePasswordAndRevokeLogins(ctx, aliceID, "new-argon2-hash"); err != nil {
		t.Fatalf("UpdatePasswordAndRevokeLogins failed: %v", err)
	}

	// Password hash updated for alice.
	alice, err := st.GetUserByID(ctx, aliceID)
	if err != nil {
		t.Fatal(err)
	}
	if alice.PasswordHash != "new-argon2-hash" {
		t.Fatalf("alice PasswordHash = %q, want %q", alice.PasswordHash, "new-argon2-hash")
	}

	// All of alice's logincodes revoked.
	if _, err := st.FindLoginUser(ctx, "alice", "alice-tok-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alice-tok-1 still valid after UpdatePasswordAndRevokeLogins: %v", err)
	}
	if _, err := st.FindLoginUser(ctx, "alice", "alice-tok-2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alice-tok-2 still valid after UpdatePasswordAndRevokeLogins: %v", err)
	}

	// Device authcodes preserved.
	ac, err := st.FindAuthCode(ctx, "alice", "devcode1")
	if err != nil || ac.UserID != aliceID {
		t.Fatalf("alice authcode was not preserved: (%+v, %v)", ac, err)
	}

	// Bob is completely unaffected.
	bob, err := st.GetUserByID(ctx, bobID)
	if err != nil {
		t.Fatal(err)
	}
	if bob.PasswordHash != "bob-hash" {
		t.Fatalf("bob PasswordHash changed to %q", bob.PasswordHash)
	}
	if gotUID, err := st.FindLoginUser(ctx, "bob", "bob-tok-1"); err != nil || gotUID != bobID {
		t.Fatalf("bob login token affected: (%d, %v)", gotUID, err)
	}
}

func TestFindLoginUserUpgradesAllDuplicateLegacyRows(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	const rawTok = "dup-legacy-token-123456"
	// Seed a hashed row PLUS two duplicate legacy plaintext rows for the same token.
	if err := st.InsertLoginCode(ctx, uid, rawTok, 1000); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := st.writeDB.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, 1000, 1000)`, uid, rawTok); err != nil {
			t.Fatal(err)
		}
	}

	gotUID, err := st.FindLoginUser(ctx, "james", rawTok)
	if err != nil || gotUID != uid {
		t.Fatalf("FindLoginUser = (%d, %v), want (%d, nil)", gotUID, err, uid)
	}
	var remainingPlain int
	if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM logincodes WHERE userid = ? AND authhash = ?`, uid, rawTok).Scan(&remainingPlain); err != nil {
		t.Fatal(err)
	}
	if remainingPlain != 0 {
		t.Fatalf("expected all duplicate legacy plaintext rows upgraded, %d remain", remainingPlain)
	}

	// Exact case-sensitive prefix check: a legacy plaintext token starting with
	// uppercase "SHA256:" is NOT blocked by the lowercase "sha256:" guard.
	const upperTok = "SHA256:legacy-weird-token"
	if _, err := st.writeDB.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, 1000, 1000)`, uid, upperTok); err != nil {
		t.Fatal(err)
	}
	if gotUID, err := st.FindLoginUser(ctx, "james", upperTok); err != nil || gotUID != uid {
		t.Fatalf("FindLoginUser(SHA256: legacy token) = (%d, %v), want (%d, nil)", gotUID, err, uid)
	}
}

func TestUpgradeLegacyDBReplacesNonUniqueSameNameIndexes(t *testing.T) {
	ctx := context.Background()
	dbPath := createLegacyDB(t, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('admin', 'hash1', 100)`); err != nil {
			t.Fatal(err)
		}
		// Pre-existing non-unique indexes with the exact target names must be
		// replaced with UNIQUE indexes rather than trusted by name alone.
		if _, err := db.Exec(`CREATE INDEX idx_user_username_nocase ON user(username)`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE INDEX idx_authcodes_userid_authhash ON authcodes(userid, authhash)`); err != nil {
			t.Fatal(err)
		}
	})

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(DB with non-unique same-name indexes) failed: %v", err)
	}
	defer st.Close()

	if _, err := st.CreateUser(ctx, "ADMIN", "hash2", "", 101, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("CreateUser(ADMIN) after replacing non-unique index: err = %v, want unique violation", err)
	}
	u, err := st.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(ctx, u.ID, u.Username, "abc123", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(ctx, u.ID, u.Username, "abc123", "dup", 101, "test"); !IsUniqueViolation(err) {
		t.Fatalf("duplicate InsertAuthCode after replacing non-unique index: err = %v, want unique violation", err)
	}
}

func TestSchemaVersionFreshUpgradedAndFuture(t *testing.T) {
	// Fresh DB sets PRAGMA user_version = 1, omits unused faq, and keeps idx_links_userid for ORDER BY id.
	st := openTestStore(t)
	var version int
	if err := st.readDB.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != currentSchemaVersion {
		t.Fatalf("fresh DB user_version = %d, want %d", version, currentSchemaVersion)
	}
	var faqCount int
	if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'faq'`).Scan(&faqCount); err != nil {
		t.Fatal(err)
	}
	if faqCount != 0 {
		t.Fatalf("fresh DB unexpectedly created faq table")
	}
	for _, wantIdx := range []string{
		"idx_user_username_nocase",
		"idx_authcodes_authhash",
		"idx_authcodes_userid",
		"idx_authcodes_userid_authhash",
		"idx_authcodes_username_authhash",
		"idx_links_userid",
		"idx_links_userid_lastvisit",
		"idx_links_userid_lastcommenttime",
		"idx_logincodes_authhash",
		"idx_logincodes_userid",
		"idx_apps_platform",
	} {
		if _, exists, err := indexSQL(st.readDB, wantIdx); err != nil || !exists {
			t.Fatalf("fresh DB missing index %q (exists=%v, err=%v)", wantIdx, exists, err)
		}
	}

	// Upgraded legacy DB sets PRAGMA user_version = 1.
	legacyPath := createLegacyDB(t, nil)
	stLegacy, err := Open(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := stLegacy.readDB.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		stLegacy.Close()
		t.Fatal(err)
	}
	stLegacy.Close()
	if version != currentSchemaVersion {
		t.Fatalf("upgraded DB user_version = %d, want %d", version, currentSchemaVersion)
	}

	// Future schema version (> currentSchemaVersion) fails cleanly.
	futurePath := filepath.Join(t.TempDir(), "future.db")
	raw, err := sql.Open("sqlite", futurePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`PRAGMA user_version = 99`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	stFuture, err := Open(futurePath)
	if err == nil {
		stFuture.Close()
		t.Fatalf("Open(user_version=99) succeeded, want error")
	}
	if !strings.Contains(err.Error(), "99") || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("expected actionable version error mentioning 99, got: %v", err)
	}
}

func assertForeignKeyBehavior(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()

	// Inserting rows referencing a non-existent user must fail with FK error.
	if err := st.InsertAuthCode(ctx, 99999, "ghost", "code01", "phone", 100, "test"); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatalf("InsertAuthCode(non-existent user) err = %v, want FOREIGN KEY constraint failed", err)
	}
	if err := st.UpsertLinks(ctx, 99999, "dev", "phone", []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}, 100); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatalf("UpsertLinks(non-existent user) err = %v, want FOREIGN KEY constraint failed", err)
	}
	if err := st.InsertLoginCode(ctx, 99999, "ghost-tok", 100); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatalf("InsertLoginCode(non-existent user) err = %v, want FOREIGN KEY constraint failed", err)
	}

	// Deleting a user via plain DELETE FROM user must cascade automatically.
	uid, err := st.CreateUser(ctx, "fkuser", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(ctx, uid, "fkuser", "fkcode", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertLinks(ctx, uid, "dev", "phone", []LinkUpdate{{LinkID: "fklink1", MarkLink: true}}, 100); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(ctx, uid, "fktoken", 100); err != nil {
		t.Fatal(err)
	}

	if _, err := st.writeDB.Exec(`DELETE FROM user WHERE id = ?`, uid); err != nil {
		t.Fatalf("DELETE FROM user failed: %v", err)
	}

	for _, tbl := range []string{"authcodes", "links", "logincodes"} {
		var count int
		if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM `+tbl+` WHERE userid = ?`, uid).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		if count != 0 {
			t.Fatalf("expected ON DELETE CASCADE to clear %s for deleted user %d, got %d rows", tbl, uid, count)
		}
	}
}

func TestForeignKeyEnforcementFreshAndUpgraded(t *testing.T) {
	t.Run("fresh", func(t *testing.T) {
		st := openTestStore(t)
		assertForeignKeyBehavior(t, st)
	})

	t.Run("upgraded_legacy", func(t *testing.T) {
		dbPath := createLegacyDB(t, func(db *sql.DB) {
			if _, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('existing', 'hash', 100)`); err != nil {
				t.Fatal(err)
			}
		})
		st, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		assertForeignKeyBehavior(t, st)
	})
}

func TestUpgradeLegacyDBOrphansFaqAndIndexes(t *testing.T) {
	ctx := context.Background()

	t.Run("orphans_empty_faq_and_indexes", func(t *testing.T) {
		var validUID int64
		dbPath := createLegacyDB(t, func(db *sql.DB) {
			res, err := db.Exec(`INSERT INTO user (username, password_hash, created) VALUES ('alice', 'hash', 100)`)
			if err != nil {
				t.Fatal(err)
			}
			validUID, _ = res.LastInsertId()

			// Valid rows for alice.
			if _, err := db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (?, 'alice', 'valid1', 'phone', 100)`, validUID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO links (linkid, userid, lastvisit, firstvisit) VALUES ('valid01', ?, 100, 100)`, validUID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, 'valid-tok', 100, 100)`, validUID); err != nil {
				t.Fatal(err)
			}

			// Orphaned rows referencing deleted user 9999.
			if _, err := db.Exec(`INSERT INTO authcodes (userid, username, authhash, description, created) VALUES (9999, 'ghost', 'orphan1', 'old', 50)`); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO links (linkid, userid, lastvisit, firstvisit) VALUES ('orphan1', 9999, 50, 50)`); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (9999, 'orphan-tok', 50, 50)`); err != nil {
				t.Fatal(err)
			}
		})

		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open(legacy DB with orphans) failed: %v", err)
		}
		defer st.Close()

		// Orphaned rows cleaned; valid rows preserved.
		for _, tbl := range []string{"authcodes", "links", "logincodes"} {
			var orphans, valid int
			if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM ` + tbl + ` WHERE userid = 9999`).Scan(&orphans); err != nil {
				t.Fatal(err)
			}
			if orphans != 0 {
				t.Fatalf("%s still has %d orphaned rows", tbl, orphans)
			}
			if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM `+tbl+` WHERE userid = ?`, validUID).Scan(&valid); err != nil {
				t.Fatal(err)
			}
			if valid != 1 {
				t.Fatalf("%s has %d valid rows, want 1", tbl, valid)
			}
		}

		// Empty faq table dropped.
		var faqTable int
		if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'faq'`).Scan(&faqTable); err != nil {
			t.Fatal(err)
		}
		if faqTable != 0 {
			t.Fatalf("expected empty faq table to be dropped")
		}

		// idx_links_userid preserved and new indexes created.
		for _, wantIdx := range []string{
			"idx_links_userid",
			"idx_logincodes_userid",
			"idx_authcodes_username_authhash",
			"idx_authcodes_userid_authhash",
			"idx_user_username_nocase",
		} {
			if _, exists, err := indexSQL(st.readDB, wantIdx); err != nil || !exists {
				t.Fatalf("expected index %q after upgrade (exists=%v, err=%v)", wantIdx, exists, err)
			}
		}

		// Valid rows remain accessible through Store methods.
		ac, err := st.FindAuthCode(ctx, "alice", "valid1")
		if err != nil || ac.UserID != validUID {
			t.Fatalf("FindAuthCode after upgrade = (%+v, %v)", ac, err)
		}
		links, err := st.ReadLinks(ctx, validUID, []string{"valid01"})
		if err != nil || len(links) != 1 {
			t.Fatalf("ReadLinks after upgrade = (%d, %v)", len(links), err)
		}
		gotUID, err := st.FindLoginUser(ctx, "alice", "valid-tok")
		if err != nil || gotUID != validUID {
			t.Fatalf("FindLoginUser after upgrade = (%d, %v)", gotUID, err)
		}
	})

	t.Run("preserves_non_empty_faq", func(t *testing.T) {
		dbPath := createLegacyDB(t, func(db *sql.DB) {
			if _, err := db.Exec(`INSERT INTO faq (question, answer) VALUES ('What is synccit?', 'Link sync')`); err != nil {
				t.Fatal(err)
			}
		})

		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open(legacy DB with non-empty faq) failed: %v", err)
		}
		defer st.Close()

		var count int
		if err := st.readDB.QueryRow(`SELECT COUNT(*) FROM faq`).Scan(&count); err != nil {
			t.Fatalf("expected non-empty faq table to be preserved: %v", err)
		}
		if count != 1 {
			t.Fatalf("faq row count = %d, want 1", count)
		}
	})
}

func TestSplitReadWritePools(t *testing.T) {
	ctx := context.Background()

	t.Run("read_pool_rejects_writes", func(t *testing.T) {
		st := openTestStore(t)
		if st.readDB == st.writeDB {
			t.Fatalf("file-backed store unexpectedly shares readDB and writeDB")
		}
		if _, err := st.readDB.Exec(`INSERT INTO apps (name, description, link, platform) VALUES ('x', 'y', 'z', 'ios')`); err == nil {
			t.Fatalf("readDB unexpectedly allowed a write")
		}
	})

	t.Run("concurrent_readers_and_writer", func(t *testing.T) {
		st := openTestStore(t)
		uid, err := st.CreateUser(ctx, "alice", "hash", "", 100, "test", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertLinks(ctx, uid, "dev", "phone", []LinkUpdate{{LinkID: "seed01", MarkLink: true}}, 100); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		errCh := make(chan error, 16)

		// Writer goroutine.
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				linkID := fmt.Sprintf("lnk%04d", i)
				if err := st.UpsertLinks(ctx, uid, "dev", "phone", []LinkUpdate{{LinkID: linkID, MarkLink: true}}, int64(1000+i)); err != nil {
					errCh <- fmt.Errorf("writer iter %d: %w", i, err)
					return
				}
			}
		}()

		// Multiple concurrent reader goroutines.
		for r := range 6 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := range 60 {
					if _, err := st.GetUserByID(ctx, uid); err != nil {
						errCh <- fmt.Errorf("reader %d GetUserByID iter %d: %w", id, i, err)
						return
					}
					if _, err := st.RecentLinks(ctx, uid); err != nil {
						errCh <- fmt.Errorf("reader %d RecentLinks iter %d: %w", id, i, err)
						return
					}
					if _, err := st.HistoryLinks(ctx, uid, 0, 0); err != nil {
						errCh <- fmt.Errorf("reader %d HistoryLinks iter %d: %w", id, i, err)
						return
					}
				}
			}(r)
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})

	t.Run("in_memory_db_shares_pool", func(t *testing.T) {
		st, err := Open(":memory:")
		if err != nil {
			t.Fatalf("Open(:memory:) failed: %v", err)
		}
		if st.readDB != st.writeDB {
			st.Close()
			t.Fatalf(":memory: store should share readDB and writeDB")
		}
		uid, err := st.CreateUser(ctx, "memuser", "hash", "", 100, "test", "")
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		u, err := st.GetUserByID(ctx, uid)
		if err != nil || u.Username != "memuser" {
			st.Close()
			t.Fatalf("GetUserByID on :memory: = (%+v, %v)", u, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close(:memory:) failed: %v", err)
		}
	})

	t.Run("special_uri_chars_in_path", func(t *testing.T) {
		dsn, err := readOnlyDSN("/tmp/dir%20#1?test/db#1?v%2.sqlite")
		if err != nil {
			t.Fatalf("readOnlyDSN failed: %v", err)
		}
		wantPrefix := "file:/tmp/dir%2520%231%3Ftest/db%231%3Fv%252.sqlite?mode=ro&"
		if !strings.HasPrefix(dsn, wantPrefix) {
			t.Fatalf("readOnlyDSN = %q, want prefix %q", dsn, wantPrefix)
		}

		dir := filepath.Join(t.TempDir(), "dir #1")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(dir, "db #2.sqlite")
		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open(%q) failed: %v", dbPath, err)
		}
		defer st.Close()
		uid, err := st.CreateUser(ctx, "special", "hash", "", 100, "test", "")
		if err != nil {
			t.Fatal(err)
		}
		if u, err := st.GetUserByID(ctx, uid); err != nil || u.Username != "special" {
			t.Fatalf("GetUserByID = (%+v, %v)", u, err)
		}
	})
}

func TestContextCancellation(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser(context.Background(), "alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := st.GetUserByUsername(canceled, "alice"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetUserByUsername(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := st.ListUsers(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListUsers(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := st.CreateUser(canceled, "bob", "hash", "", 100, "test", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateUser(canceled) err = %v, want context.Canceled", err)
	}
	if err := st.UpsertLinks(canceled, uid, "dev", "phone", []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}, 100); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpsertLinks(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := st.ReadLinks(canceled, uid, []string{"aaaaaa"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadLinks(canceled) err = %v, want context.Canceled", err)
	}
	if err := st.TouchUserActivity(canceled, uid, 200, "1.2.3.4"); !errors.Is(err, context.Canceled) {
		t.Fatalf("TouchUserActivity(canceled) err = %v, want context.Canceled", err)
	}
}

func TestRecordLoginAndTouchHelpers(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	uid, err := st.CreateUser(ctx, "alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	// RecordLogin inserts hashed login token AND updates user lastlogin/lastactivity/lastip.
	if err := st.RecordLogin(ctx, uid, "session-tok-1", 2000, "198.51.100.10"); err != nil {
		t.Fatalf("RecordLogin failed: %v", err)
	}
	u, err := st.GetUserByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if u.LastLogin != 2000 || u.LastActivity != 2000 || u.LastIP != "198.51.100.10" {
		t.Fatalf("user after RecordLogin = (lastlogin=%d, lastactivity=%d, lastip=%q), want (2000, 2000, 198.51.100.10)",
			u.LastLogin, u.LastActivity, u.LastIP)
	}

	// FindLoginSession returns session ID, UserID, and LastLogin.
	sess, err := st.FindLoginSession(ctx, "ALICE", "session-tok-1")
	if err != nil {
		t.Fatalf("FindLoginSession failed: %v", err)
	}
	if sess.ID <= 0 || sess.UserID != uid || sess.LastLogin != 2000 {
		t.Fatalf("FindLoginSession = %+v, want ID>0, UserID=%d, LastLogin=2000", sess, uid)
	}

	// TouchLoginUsage updates logincodes.lastlogin and user.lastactivity + lastip.
	if err := st.TouchLoginUsage(ctx, sess.ID, uid, 2500, "198.51.100.20"); err != nil {
		t.Fatalf("TouchLoginUsage failed: %v", err)
	}
	sess2, err := st.FindLoginSession(ctx, "alice", "session-tok-1")
	if err != nil {
		t.Fatal(err)
	}
	if sess2.LastLogin != 2500 {
		t.Fatalf("session LastLogin after TouchLoginUsage = %d, want 2500", sess2.LastLogin)
	}
	u, err = st.GetUserByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if u.LastActivity != 2500 || u.LastIP != "198.51.100.20" || u.LastLogin != 2000 {
		t.Fatalf("user after TouchLoginUsage = (lastlogin=%d, lastactivity=%d, lastip=%q)", u.LastLogin, u.LastActivity, u.LastIP)
	}

	// TouchAuthCodeUsage updates authcodes.lastused and user.lastactivity + lastip.
	if err := st.InsertAuthCode(ctx, uid, "alice", "dev001", "phone", 1500, "test"); err != nil {
		t.Fatal(err)
	}
	ac, err := st.FindAuthCode(ctx, "alice", "dev001")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.TouchAuthCodeUsage(ctx, ac.ID, uid, 3000, "203.0.113.5"); err != nil {
		t.Fatalf("TouchAuthCodeUsage failed: %v", err)
	}
	ac2, err := st.FindAuthCode(ctx, "alice", "dev001")
	if err != nil {
		t.Fatal(err)
	}
	if ac2.LastUsed != 3000 {
		t.Fatalf("authcode LastUsed = %d, want 3000", ac2.LastUsed)
	}
	u, err = st.GetUserByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if u.LastActivity != 3000 || u.LastIP != "203.0.113.5" {
		t.Fatalf("user after TouchAuthCodeUsage = (lastactivity=%d, lastip=%q), want (3000, 203.0.113.5)", u.LastActivity, u.LastIP)
	}

	// TouchUserActivity updates user.lastactivity + lastip.
	if err := st.TouchUserActivity(ctx, uid, 3500, "203.0.113.9"); err != nil {
		t.Fatalf("TouchUserActivity failed: %v", err)
	}
	u, err = st.GetUserByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if u.LastActivity != 3500 || u.LastIP != "203.0.113.9" {
		t.Fatalf("user after TouchUserActivity = (lastactivity=%d, lastip=%q), want (3500, 203.0.113.9)", u.LastActivity, u.LastIP)
	}
}

func TestDeleteAuthCodesBatch(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	aliceID, err := st.CreateUser(ctx, "Alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := st.CreateUser(ctx, "Bob", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []string{"code1", "code2", "code3"} {
		if err := st.InsertAuthCode(ctx, aliceID, "Alice", c, c, 100, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.InsertAuthCode(ctx, bobID, "Bob", "code1", "bob-phone", 100, "test"); err != nil {
		t.Fatal(err)
	}

	// Empty slice returns (0, nil) without touching rows.
	if n, err := st.DeleteAuthCodes(ctx, aliceID, "alice", nil); err != nil || n != 0 {
		t.Fatalf("DeleteAuthCodes(nil) = (%d, %v), want (0, nil)", n, err)
	}

	// Delete two codes (including a duplicate and a missing code) case-insensitively.
	n, err := st.DeleteAuthCodes(ctx, aliceID, "ALICE", []string{"code1", "code1", "code2", "missing"})
	if err != nil || n != 2 {
		t.Fatalf("DeleteAuthCodes = (%d, %v), want (2, nil)", n, err)
	}

	remaining, err := st.ListAuthCodesByUserID(ctx, aliceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].AuthHash != "code3" {
		t.Fatalf("remaining alice authcodes = %+v, want only code3", remaining)
	}

	// Bob's matching code1 must remain untouched.
	if ac, err := st.FindAuthCode(ctx, "bob", "code1"); err != nil || ac.UserID != bobID {
		t.Fatalf("bob's authcode unexpectedly affected: (%+v, %v)", ac, err)
	}
}

func TestUpgradeLegacyDBNullColumnsAndNonCascadeFK(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nulls-and-fk.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an imported legacy DB with nullable columns containing NULLs
	// and a foreign key on authcodes that lacks ON DELETE CASCADE.
	for _, stmt := range []string{
		`CREATE TABLE user (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			email TEXT,
			lastlogin INTEGER DEFAULT 0,
			lastactivity INTEGER DEFAULT 0,
			lastip TEXT,
			loginattempts INTEGER DEFAULT 0,
			created INTEGER NOT NULL DEFAULT 0,
			createdby TEXT,
			resethash TEXT,
			canreset INTEGER DEFAULT 0
		)`,
		`CREATE TABLE authcodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			userid INTEGER NOT NULL,
			username TEXT,
			authhash TEXT,
			description TEXT,
			lastused INTEGER,
			created INTEGER,
			createdby TEXT,
			FOREIGN KEY (userid) REFERENCES user(id)
		)`,
		`CREATE TABLE links (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			linkid TEXT,
			userid INTEGER NOT NULL,
			lastvisit INTEGER,
			lastcommenttime INTEGER,
			lastcommentcount INTEGER,
			firstvisit INTEGER,
			lastcall TEXT,
			developers TEXT,
			UNIQUE(linkid, userid)
		)`,
		`CREATE TABLE logincodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			userid INTEGER NOT NULL,
			authhash TEXT,
			lastlogin INTEGER,
			created INTEGER
		)`,
		`INSERT INTO user (id, username, password_hash, created) VALUES (1, 'alice', 'hash', 100)`,
		`INSERT INTO authcodes (userid, username, authhash, description, lastused, created) VALUES (1, 'alice', 'abc123', NULL, NULL, NULL)`,
		`INSERT INTO links (linkid, userid, lastvisit, lastcommenttime, lastcommentcount, firstvisit, lastcall, developers) VALUES ('link01', 1, NULL, NULL, NULL, NULL, NULL, NULL)`,
		`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (1, 'tok123', NULL, NULL)`,
	} {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}
	rawDB.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(legacy DB with NULLs and non-CASCADE FK) failed: %v", err)
	}
	defer st.Close()

	// All rebuilt tables must now have ON DELETE CASCADE.
	for _, tbl := range []string{"authcodes", "links", "logincodes"} {
		ok, err := tableHasUserCascadeFK(st.writeDB, tbl)
		if err != nil || !ok {
			t.Fatalf("tableHasUserCascadeFK(%q) = (%v, %v), want (true, nil)", tbl, ok, err)
		}
	}

	// Rows with NULLs survived with coalesced defaults.
	links, err := st.ReadLinks(ctx, 1, []string{"link01"})
	if err != nil || len(links) != 1 || links[0].LastCall != "" || links[0].LastVisit != 0 {
		t.Fatalf("ReadLinks after NULL upgrade = (%+v, %v)", links, err)
	}

	// DeleteUserCascade succeeds because authcodes was rebuilt WITH ON DELETE CASCADE.
	if err := st.DeleteUserCascade(ctx, 1); err != nil {
		t.Fatalf("DeleteUserCascade after non-CASCADE FK rebuild failed: %v", err)
	}
}

func TestV1ReopenSelfHealsDroppedIndexes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v1-heal.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := st.CreateUser(ctx, "admin", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate manual tampering on an already-v1 DB: drop critical indexes,
	// and also verify an empty faq table present on v1 is NOT dropped by self-heal.
	for _, stmt := range []string{
		`CREATE TABLE faq (id INTEGER PRIMARY KEY AUTOINCREMENT, question TEXT NOT NULL, answer TEXT NOT NULL)`,
		`DROP INDEX idx_user_username_nocase`,
		`DROP INDEX idx_authcodes_userid_authhash`,
		`DROP INDEX idx_links_userid`,
	} {
		if _, err := st.writeDB.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()

	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen v1 DB with dropped indexes failed: %v", err)
	}
	defer st2.Close()

	var faqExists int
	if err := st2.readDB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'faq'`).Scan(&faqExists); err != nil {
		t.Fatal(err)
	}
	if faqExists != 1 {
		t.Fatalf("v1 index self-heal unexpectedly dropped faq table")
	}

	if _, err := st2.CreateUser(ctx, "ADMIN", "hash2", "", 101, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("expected NOCASE uniqueness restored on v1 reopen, err=%v", err)
	}
	if err := st2.InsertAuthCode(ctx, uid, "admin", "dup001", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st2.InsertAuthCode(ctx, uid, "admin", "dup001", "dup", 101, "test"); !IsUniqueViolation(err) {
		t.Fatalf("expected authcodes uniqueness restored on v1 reopen, err=%v", err)
	}
	if _, exists, err := indexSQL(st2.readDB, "idx_links_userid"); err != nil || !exists {
		t.Fatalf("expected idx_links_userid restored on v1 reopen (exists=%v, err=%v)", exists, err)
	}
}

func TestPlainFileNamedModeMemoryUsesDualPoolsAndJournalLimit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mode=memory.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(mode=memory.db) failed: %v", err)
	}
	defer st.Close()

	if st.readDB == st.writeDB {
		t.Fatal("plain file named mode=memory.db should use separate read/write pools, not single-pool memory mode")
	}

	var limit int64
	if err := st.writeDB.QueryRow(`PRAGMA journal_size_limit`).Scan(&limit); err != nil {
		t.Fatal(err)
	}
	if limit != defaultJournalSizeLimit {
		t.Fatalf("PRAGMA journal_size_limit = %d, want %d", limit, defaultJournalSizeLimit)
	}
}

func TestPing(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "ping.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping on open store failed: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := st.Ping(canceledCtx); err == nil {
		t.Fatal("Ping on canceled context succeeded, want error")
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := st.Ping(ctx); err == nil {
		t.Fatal("Ping on closed store succeeded, want error")
	}

	t.Run("write_pool_closed", func(t *testing.T) {
		st, err := Open(filepath.Join(t.TempDir(), "ping-write-closed.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.readDB.Close()

		if st.writeDB == st.readDB {
			t.Fatal("expected separate readDB and writeDB for file-backed store")
		}
		if err := st.writeDB.Close(); err != nil {
			t.Fatalf("close writeDB: %v", err)
		}
		// readDB is still open and readable, but Ping must fail because writeDB is closed.
		var n int
		if err := st.readDB.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema`).Scan(&n); err != nil {
			t.Fatalf("expected readDB to remain usable while writeDB is closed: %v", err)
		}
		if err := st.Ping(ctx); err == nil {
			t.Fatal("Ping with closed writeDB succeeded, want error")
		}
	})

	t.Run("corrupted_db", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "ping-corrupt.db")
		st, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Ping(ctx); err != nil {
			st.Close()
			t.Fatalf("Ping before corruption failed: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close before corruption failed: %v", err)
		}

		// Overwrite the database file with non-SQLite garbage bytes.
		garbage := []byte(strings.Repeat("not-a-valid-sqlite-database-page", 256))
		if err := os.WriteFile(dbPath, garbage, 0o600); err != nil {
			t.Fatalf("corrupt db file: %v", err)
		}

		rawRead, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rawRead.Close()
		rawWrite, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rawWrite.Close()

		corruptStore := &Store{readDB: rawRead, writeDB: rawWrite}
		if err := corruptStore.Ping(ctx); err == nil {
			t.Fatal("Ping on corrupted db file succeeded, want error")
		}
	})

	t.Run("write_pool_busy", func(t *testing.T) {
		st, err := Open(filepath.Join(t.TempDir(), "ping-write-busy.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		// Hold the single writeDB connection in an open transaction.
		tx, err := st.writeDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin write tx: %v", err)
		}
		defer tx.Rollback()

		pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()

		start := time.Now()
		if err := st.Ping(pingCtx); err != nil {
			t.Fatalf("Ping while writeDB is busy failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
			t.Fatalf("Ping blocked for %v while writeDB was busy, want bounded ~500ms", elapsed)
		}
	})
}
