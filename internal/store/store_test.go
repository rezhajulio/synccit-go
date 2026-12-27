// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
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
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1000)

	// Plain link mark.
	if err := st.UpsertLinks(uid, "dev1", "phone", []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}, now); err != nil {
		t.Fatal(err)
	}
	// Comments-only update: must not mark the link.
	if err := st.UpsertLinks(uid, "dev1", "phone", []LinkUpdate{{LinkID: "bbbbbb", HasComment: true, CommentCount: 42}}, now); err != nil {
		t.Fatal(err)
	}
	links, err := st.ReadLinks(uid, []string{"aaaaaa", "bbbbbb"})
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
	if err := st.UpsertLinks(uid, "dev2", "tablet", []LinkUpdate{
		{LinkID: "bbbbbb", HasComment: true, CommentCount: 10, MarkLink: true},
		{LinkID: "aaaaaa", MarkLink: true},
	}, later); err != nil {
		t.Fatal(err)
	}
	links, _ = st.ReadLinks(uid, []string{"aaaaaa", "bbbbbb"})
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
	if err := st.UpsertLinks(uid, "dev1", "phone", []LinkUpdate{{LinkID: "abc", MarkLink: true}}, now); err != nil {
		t.Fatal(err)
	}
	links, _ = st.ReadLinks(uid, []string{"abc"})
	if len(links) != 0 {
		t.Errorf("short id was stored: %+v", links)
	}
}

func TestUserUniquenessAndCascade(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("james", "hash2", "", 100, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("duplicate create err = %v, want unique violation", err)
	}
	_ = st.InsertAuthCode(uid, "james", "abc123", "phone", 100, "test")
	_ = st.InsertLoginCode(uid, "tok", 100)
	_ = st.UpsertLinks(uid, "dev", "phone", []LinkUpdate{{LinkID: "aaaaaa", MarkLink: true}}, 100)
	if err := st.DeleteUserCascade(uid); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserByUsername("james"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("user still exists: %v", err)
	}
	if _, err := st.FindAuthCode("james", "abc123"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("authcode still exists: %v", err)
	}
	links, _ := st.ReadLinks(uid, []string{"aaaaaa"})
	if len(links) != 0 {
		t.Fatalf("links still exist after cascade")
	}
}

func TestHistoryPaging(t *testing.T) {
	st := openTestStore(t)
	uid, _ := st.CreateUser("james", "hash", "", 100, "test", "")
	var updates []LinkUpdate
	for _, id := range []string{"link01", "link02", "link03", "link04", "link05"} {
		updates = append(updates, LinkUpdate{LinkID: id, MarkLink: true})
	}
	if err := st.UpsertLinks(uid, "dev", "phone", updates, 5000); err != nil {
		t.Fatal(err)
	}
	all, err := st.HistoryLinks(uid, 0, 0)
	if err != nil || len(all) != 5 {
		t.Fatalf("history all: %v links, err %v", len(all), err)
	}
	page, _ := st.HistoryLinks(uid, 0, 3)
	if len(page) != 2 {
		t.Fatalf("history offset 3: %d links, want 2", len(page))
	}
	since, _ := st.HistoryLinks(uid, 4000, 0)
	if len(since) != 5 {
		t.Fatalf("history since 4000: %d, want 5", len(since))
	}
	future, _ := st.HistoryLinks(uid, 999999, 0)
	if len(future) != 0 {
		t.Fatalf("history future: %d, want 0", len(future))
	}
	neg, err := st.HistoryLinks(uid, 0, -10)
	if err != nil || len(neg) != 5 {
		t.Fatalf("history negative offset: %v links, err %v", len(neg), err)
	}
}

func TestUpsertLinksEmptyUpdates(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertLinks(uid, "dev1", "phone", nil, 1000); err != nil {
		t.Fatalf("UpsertLinks(nil) error: %v", err)
	}
	if err := st.UpsertLinks(uid, "dev1", "phone", []LinkUpdate{}, 1000); err != nil {
		t.Fatalf("UpsertLinks(empty) error: %v", err)
	}
}

func TestUpsertDevelopersDeduplication(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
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
		if err := st.UpsertLinks(uid, step.dev, "phone", upd, int64(1000+i)); err != nil {
			t.Fatalf("step %d (%q): %v", i, step.dev, err)
		}
		links, err := st.ReadLinks(uid, []string{"aaaaaa"})
		if err != nil || len(links) != 1 {
			t.Fatalf("step %d read: %v (%d)", i, err, len(links))
		}
		if links[0].Developers != step.want {
			t.Fatalf("step %d (%q): developers = %q, want %q", i, step.dev, links[0].Developers, step.want)
		}
	}

	// Link initially inserted with empty developer gets cleanly populated later.
	upd2 := []LinkUpdate{{LinkID: "bbbbbb", MarkLink: true}}
	if err := st.UpsertLinks(uid, "", "phone", upd2, 2000); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertLinks(uid, "dev1", "phone", upd2, 2001); err != nil {
		t.Fatal(err)
	}
	links, err := st.ReadLinks(uid, []string{"bbbbbb"})
	if err != nil || len(links) != 1 {
		t.Fatalf("read bbbbbb: %v (%d)", err, len(links))
	}
	if links[0].Developers != "dev1" {
		t.Fatalf("developers after empty initial = %q, want %q", links[0].Developers, "dev1")
	}
}

func TestReadLinksChunkedAndDeduplicated(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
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
	if err := st.UpsertLinks(uid, "dev", "phone", updates, 5000); err != nil {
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

	got, err := st.ReadLinks(uid, queryIDs)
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
	st := openTestStore(t)
	uid, err := st.CreateUser("James", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate username differing only in case must fail with unique violation.
	if _, err := st.CreateUser("james", "hash2", "", 100, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("case-insensitive duplicate create err = %v, want unique violation", err)
	}

	// GetUserByUsername matches case-insensitively.
	u, err := st.GetUserByUsername("james")
	if err != nil || u.ID != uid {
		t.Fatalf("GetUserByUsername(james) = (%+v, %v), want id %d", u, err, uid)
	}
	u2, err := st.GetUserByUsername("JAMES")
	if err != nil || u2.ID != uid {
		t.Fatalf("GetUserByUsername(JAMES) = (%+v, %v), want id %d", u2, err, uid)
	}

	// AuthCode lookups, listings, and deletes match username case-insensitively.
	if err := st.InsertAuthCode(uid, "James", "code01", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	ac, err := st.FindAuthCode("james", "code01")
	if err != nil || ac.UserID != uid {
		t.Fatalf("FindAuthCode(james) = (%+v, %v), want uid %d", ac, err, uid)
	}
	list, err := st.ListAuthCodesByUsername("JAMES")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListAuthCodesByUsername(JAMES) = (%d, %v), want 1", len(list), err)
	}
	deleted, err := st.DeleteAuthCode(uid, "jAmEs", "code01")
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteAuthCode(jAmEs) = (%d, %v), want 1", deleted, err)
	}

	// FindLoginUser matches username case-insensitively.
	if err := st.InsertLoginCode(uid, "secret-token", 100); err != nil {
		t.Fatal(err)
	}
	gotUID, err := st.FindLoginUser("james", "secret-token")
	if err != nil || gotUID != uid {
		t.Fatalf("FindLoginUser(james) = (%d, %v), want %d", gotUID, err, uid)
	}
}

func TestAuthCodeUniqueConstraint(t *testing.T) {
	st := openTestStore(t)
	uid1, err := st.CreateUser("alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	uid2, err := st.CreateUser("bob", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(uid1, "alice", "abc123", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(uid1, "alice", "abc123", "tablet", 101, "test"); !IsUniqueViolation(err) {
		t.Fatalf("duplicate (userid, authhash) err = %v, want unique violation", err)
	}
	// Different user with same code is allowed by (userid, authhash) unique index.
	if err := st.InsertAuthCode(uid2, "bob", "abc123", "phone", 102, "test"); err != nil {
		t.Fatalf("same code for different user failed: %v", err)
	}
}

func TestLoginTokenHashingLegacyAndRevocation(t *testing.T) {
	st := openTestStore(t)
	uid1, err := st.CreateUser("alice", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	uid2, err := st.CreateUser("bob", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	const rawToken = "my-secret-login-token"
	if err := st.InsertLoginCode(uid1, rawToken, 1000); err != nil {
		t.Fatal(err)
	}

	// Verify raw token is NOT stored in plaintext in logincodes.authhash.
	var stored string
	if err := st.DB.QueryRow(`SELECT authhash FROM logincodes WHERE userid = ?`, uid1).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == rawToken {
		t.Fatalf("login token stored in plaintext: %q", stored)
	}
	if !strings.HasPrefix(stored, "sha256:") {
		t.Fatalf("stored login token %q does not have sha256: prefix", stored)
	}

	// FindLoginUser succeeds with hashed token.
	gotUID, err := st.FindLoginUser("alice", rawToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(hashed) = (%d, %v), want %d", gotUID, err, uid1)
	}
	// Wrong token returns ErrNotFound.
	if _, err := st.FindLoginUser("alice", "wrong-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(wrong) err = %v, want ErrNotFound", err)
	}

	// Pass-the-hash regression: presenting the stored sha256:... hash directly
	// must be rejected.
	if _, err := st.FindLoginUser("alice", stored); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(storedHash) err = %v, want ErrNotFound", err)
	}
	// Empty token must be rejected immediately.
	if _, err := st.FindLoginUser("alice", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(empty) err = %v, want ErrNotFound", err)
	}

	// Pre-existing legacy plaintext row still verifies seamlessly AND is
	// transparently upgraded in place to sha256:... on first successful lookup.
	const legacyToken = "legacy-plaintext-token"
	res, err := st.DB.Exec(
		`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, ?, ?)`,
		uid1, legacyToken, 900, 900)
	if err != nil {
		t.Fatal(err)
	}
	legacyID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	gotUID, err = st.FindLoginUser("alice", legacyToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(legacy) = (%d, %v), want %d", gotUID, err, uid1)
	}
	var upgraded string
	if err := st.DB.QueryRow(`SELECT authhash FROM logincodes WHERE id = ?`, legacyID).Scan(&upgraded); err != nil {
		t.Fatal(err)
	}
	wantUpgraded := hashLoginToken(legacyToken)
	if upgraded != wantUpgraded {
		t.Fatalf("legacy row after lookup = %q, want upgraded %q", upgraded, wantUpgraded)
	}
	// Subsequent lookup with the raw legacy token still works (via hashed match),
	// while presenting the upgraded sha256:... hash directly is rejected.
	gotUID, err = st.FindLoginUser("alice", legacyToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(legacy second call) = (%d, %v), want %d", gotUID, err, uid1)
	}
	if _, err := st.FindLoginUser("alice", upgraded); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindLoginUser(upgradedHash) err = %v, want ErrNotFound", err)
	}

	// Insert token for bob to ensure revocation only affects the target user.
	if err := st.InsertLoginCode(uid2, "bob-token", 1000); err != nil {
		t.Fatal(err)
	}

	// Revoke all login tokens for alice.
	if err := st.DeleteLoginCodesByUserID(uid1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindLoginUser("alice", rawToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hashed token still valid after revocation: %v", err)
	}
	if _, err := st.FindLoginUser("alice", legacyToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy token still valid after revocation: %v", err)
	}
	if gotUID, err := st.FindLoginUser("bob", "bob-token"); err != nil || gotUID != uid2 {
		t.Fatalf("bob's token was unexpectedly affected: (%d, %v)", gotUID, err)
	}
}

func TestFindLoginUserPassTheHashAndEmptyToken(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(uid, "real-token", 1000); err != nil {
		t.Fatal(err)
	}
	var storedHash string
	if err := st.DB.QueryRow(`SELECT authhash FROM logincodes WHERE userid = ?`, uid).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedHash, "sha256:") {
		t.Fatalf("expected sha256:-prefixed stored hash, got %q", storedHash)
	}
	if _, err := st.FindLoginUser("james", storedHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pass-the-hash accepted storedHash %q: err = %v, want ErrNotFound", storedHash, err)
	}

	// Even if a degenerate empty authhash row exists, empty token must never match.
	if _, err := st.DB.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, '', 1000, 1000)`, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindLoginUser("james", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty token accepted: err = %v, want ErrNotFound", err)
	}
}

// legacySchemaStatements reproduces main's original CREATE TABLE / CREATE INDEX
// DDL before COLLATE NOCASE and idx_authcodes_userid_authhash were introduced.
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

	aliceCodes, err := st.ListAuthCodesByUsername("alice")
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

	bobCodes, err := st.ListAuthCodesByUsername("bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(bobCodes) != 1 || bobCodes[0].AuthHash != "dup123" {
		t.Fatalf("bob's authcode unexpectedly changed: %+v", bobCodes)
	}

	// Unique constraint must now be enforced.
	if err := st.InsertAuthCode(aliceID, "alice", "dup123", "new-dup", 400, "test"); !IsUniqueViolation(err) {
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
	def, exists, err := indexSQL(st.DB, "idx_user_username_nocase")
	if err != nil || !exists || !strings.Contains(strings.ToUpper(def), "UNIQUE") || !strings.Contains(strings.ToUpper(def), "NOCASE") {
		t.Fatalf("indexSQL(idx_user_username_nocase) = (%q, %v, %v), want UNIQUE NOCASE index", def, exists, err)
	}

	// Case-variant duplicate creates must now be rejected.
	for _, variant := range []string{"Admin", "ADMIN", "aDmIn"} {
		if _, err := st.CreateUser(variant, "hash2", "", 200, "test", ""); !IsUniqueViolation(err) {
			t.Fatalf("CreateUser(%q) after upgrade err = %v, want unique violation", variant, err)
		}
	}

	// Case-insensitive lookup finds the existing user.
	u, err := st.GetUserByUsername("ADMIN")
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
	st := openTestStore(t)
	aliceID, err := st.CreateUser("alice", "old-hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := st.CreateUser("bob", "bob-hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}

	if err := st.InsertLoginCode(aliceID, "alice-tok-1", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(aliceID, "alice-tok-2", 1001); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(bobID, "bob-tok-1", 1002); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(aliceID, "alice", "devcode1", "phone", 1000, "test"); err != nil {
		t.Fatal(err)
	}

	if err := st.UpdatePasswordAndRevokeLogins(aliceID, "new-argon2-hash"); err != nil {
		t.Fatalf("UpdatePasswordAndRevokeLogins failed: %v", err)
	}

	// Password hash updated for alice.
	alice, err := st.GetUserByID(aliceID)
	if err != nil {
		t.Fatal(err)
	}
	if alice.PasswordHash != "new-argon2-hash" {
		t.Fatalf("alice PasswordHash = %q, want %q", alice.PasswordHash, "new-argon2-hash")
	}

	// All of alice's logincodes revoked.
	if _, err := st.FindLoginUser("alice", "alice-tok-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alice-tok-1 still valid after UpdatePasswordAndRevokeLogins: %v", err)
	}
	if _, err := st.FindLoginUser("alice", "alice-tok-2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alice-tok-2 still valid after UpdatePasswordAndRevokeLogins: %v", err)
	}

	// Device authcodes preserved.
	ac, err := st.FindAuthCode("alice", "devcode1")
	if err != nil || ac.UserID != aliceID {
		t.Fatalf("alice authcode was not preserved: (%+v, %v)", ac, err)
	}

	// Bob is completely unaffected.
	bob, err := st.GetUserByID(bobID)
	if err != nil {
		t.Fatal(err)
	}
	if bob.PasswordHash != "bob-hash" {
		t.Fatalf("bob PasswordHash changed to %q", bob.PasswordHash)
	}
	if gotUID, err := st.FindLoginUser("bob", "bob-tok-1"); err != nil || gotUID != bobID {
		t.Fatalf("bob login token affected: (%d, %v)", gotUID, err)
	}
}

func TestFindLoginUserUpgradesAllDuplicateLegacyRows(t *testing.T) {
	st := openTestStore(t)
	uid, err := st.CreateUser("james", "hash", "", 100, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	const rawTok = "dup-legacy-token-123456"
	// Seed a hashed row PLUS two duplicate legacy plaintext rows for the same token.
	if err := st.InsertLoginCode(uid, rawTok, 1000); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := st.DB.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, 1000, 1000)`, uid, rawTok); err != nil {
			t.Fatal(err)
		}
	}

	gotUID, err := st.FindLoginUser("james", rawTok)
	if err != nil || gotUID != uid {
		t.Fatalf("FindLoginUser = (%d, %v), want (%d, nil)", gotUID, err, uid)
	}
	var remainingPlain int
	if err := st.DB.QueryRow(`SELECT COUNT(*) FROM logincodes WHERE userid = ? AND authhash = ?`, uid, rawTok).Scan(&remainingPlain); err != nil {
		t.Fatal(err)
	}
	if remainingPlain != 0 {
		t.Fatalf("expected all duplicate legacy plaintext rows upgraded, %d remain", remainingPlain)
	}

	// Exact case-sensitive prefix check: a legacy plaintext token starting with
	// uppercase "SHA256:" is NOT blocked by the lowercase "sha256:" guard.
	const upperTok = "SHA256:legacy-weird-token"
	if _, err := st.DB.Exec(`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, 1000, 1000)`, uid, upperTok); err != nil {
		t.Fatal(err)
	}
	if gotUID, err := st.FindLoginUser("james", upperTok); err != nil || gotUID != uid {
		t.Fatalf("FindLoginUser(SHA256: legacy token) = (%d, %v), want (%d, nil)", gotUID, err, uid)
	}
}

func TestUpgradeLegacyDBReplacesNonUniqueSameNameIndexes(t *testing.T) {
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

	if _, err := st.CreateUser("ADMIN", "hash2", "", 101, "test", ""); !IsUniqueViolation(err) {
		t.Fatalf("CreateUser(ADMIN) after replacing non-unique index: err = %v, want unique violation", err)
	}
	u, err := st.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(u.ID, u.Username, "abc123", "phone", 100, "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAuthCode(u.ID, u.Username, "abc123", "dup", 101, "test"); !IsUniqueViolation(err) {
		t.Fatalf("duplicate InsertAuthCode after replacing non-unique index: err = %v, want unique violation", err)
	}
}

