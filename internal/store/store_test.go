// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package store

import (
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

	// Pre-existing legacy plaintext row still verifies seamlessly.
	const legacyToken = "legacy-plaintext-token"
	if _, err := st.DB.Exec(
		`INSERT INTO logincodes (userid, authhash, lastlogin, created) VALUES (?, ?, ?, ?)`,
		uid1, legacyToken, 900, 900); err != nil {
		t.Fatal(err)
	}
	gotUID, err = st.FindLoginUser("alice", legacyToken)
	if err != nil || gotUID != uid1 {
		t.Fatalf("FindLoginUser(legacy) = (%d, %v), want %d", gotUID, err, uid1)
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
