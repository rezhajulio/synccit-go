// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const currentSchemaVersion = 1

// tableStatements defines the v1 schema tables for fresh databases.
// The unused legacy `faq` table is intentionally omitted.
var tableStatements = []string{
	`CREATE TABLE IF NOT EXISTS user (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL COLLATE NOCASE,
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
		createdby TEXT,
		FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
	)`,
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
		UNIQUE(linkid, userid),
		FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
	)`,
	`CREATE TABLE IF NOT EXISTS logincodes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		userid INTEGER NOT NULL,
		authhash TEXT NOT NULL,
		lastlogin INTEGER NOT NULL DEFAULT 0,
		created INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
	)`,
	`CREATE TABLE IF NOT EXISTS apps (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT UNIQUE NOT NULL,
		description TEXT,
		link TEXT NOT NULL,
		platform TEXT NOT NULL
	)`,
}

// indexStatements defines all v1 indexes. Redundant `idx_links_userid` is
// omitted because `idx_links_userid_lastvisit` and
// `idx_links_userid_lastcommenttime` already cover `userid` as their leftmost
// prefix.
var indexStatements = []string{
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_username_nocase ON user(username COLLATE NOCASE)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_authhash ON authcodes(authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_userid ON authcodes(userid)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_authcodes_userid_authhash ON authcodes(userid, authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_username_authhash ON authcodes(username COLLATE NOCASE, authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_links_userid_lastvisit ON links(userid, lastvisit)`,
	`CREATE INDEX IF NOT EXISTS idx_links_userid_lastcommenttime ON links(userid, lastcommenttime)`,
	`CREATE INDEX IF NOT EXISTS idx_logincodes_authhash ON logincodes(authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_logincodes_userid ON logincodes(userid)`,
	`CREATE INDEX IF NOT EXISTS idx_apps_platform ON apps(platform)`,
}

type tableRebuildSpec struct {
	name      string
	createNew string
	copyRows  string
}

var fkTableRebuildSpecs = []tableRebuildSpec{
	{
		name: "authcodes",
		createNew: `CREATE TABLE authcodes_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			userid INTEGER NOT NULL,
			username TEXT NOT NULL,
			authhash TEXT NOT NULL,
			description TEXT NOT NULL,
			lastused INTEGER DEFAULT 0,
			created INTEGER DEFAULT 0,
			createdby TEXT,
			FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
		)`,
		copyRows: `INSERT INTO authcodes_new (id, userid, username, authhash, description, lastused, created, createdby)
			SELECT id, userid, username, authhash, description, lastused, created, createdby
			FROM authcodes
			WHERE userid IN (SELECT id FROM user)`,
	},
	{
		name: "links",
		createNew: `CREATE TABLE links_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			linkid TEXT NOT NULL,
			userid INTEGER NOT NULL,
			lastvisit INTEGER NOT NULL DEFAULT 0,
			lastcommenttime INTEGER NOT NULL DEFAULT 0,
			lastcommentcount INTEGER NOT NULL DEFAULT 0,
			firstvisit INTEGER NOT NULL DEFAULT 0,
			lastcall TEXT NOT NULL DEFAULT '',
			developers TEXT NOT NULL DEFAULT '',
			UNIQUE(linkid, userid),
			FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
		)`,
		copyRows: `INSERT INTO links_new (id, linkid, userid, lastvisit, lastcommenttime, lastcommentcount, firstvisit, lastcall, developers)
			SELECT id, linkid, userid, lastvisit, lastcommenttime, lastcommentcount, firstvisit, lastcall, developers
			FROM links
			WHERE userid IN (SELECT id FROM user)`,
	},
	{
		name: "logincodes",
		createNew: `CREATE TABLE logincodes_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			userid INTEGER NOT NULL,
			authhash TEXT NOT NULL,
			lastlogin INTEGER NOT NULL DEFAULT 0,
			created INTEGER NOT NULL DEFAULT 0,
			FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
		)`,
		copyRows: `INSERT INTO logincodes_new (id, userid, authhash, lastlogin, created)
			SELECT id, userid, authhash, lastlogin, created
			FROM logincodes
			WHERE userid IN (SELECT id FROM user)`,
	},
}

func indexSQL(db *sql.DB, name string) (sqlDef string, exists bool, err error) {
	err = db.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&sqlDef)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return sqlDef, true, nil
}

func tableHasForeignKey(db *sql.DB, name string) (bool, error) {
	var sqlDef string
	err := db.QueryRow(`SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&sqlDef)
	if err != nil {
		return false, err
	}
	return strings.Contains(strings.ToUpper(sqlDef), "REFERENCES"), nil
}

// ensureCaseInsensitiveUserIndex creates a UNIQUE COLLATE NOCASE index on
// user(username) so upgraded pre-existing databases enforce case-insensitive
// uniqueness and can use the index for COLLATE NOCASE lookups. If colliding
// case-variant usernames already exist, it fails with an actionable error
// instead of silently allowing ambiguous lookups or deleting accounts.
func ensureCaseInsensitiveUserIndex(db *sql.DB) error {
	def, exists, err := indexSQL(db, "idx_user_username_nocase")
	if err != nil {
		return err
	}
	upper := strings.ToUpper(def)
	if exists && strings.Contains(upper, "UNIQUE") && strings.Contains(upper, "NOCASE") {
		return nil
	}
	rows, err := db.Query(`SELECT LOWER(username) FROM user GROUP BY LOWER(username) HAVING COUNT(*) > 1 ORDER BY LOWER(username) LIMIT 5`)
	if err != nil {
		return err
	}
	var dupes []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		dupes = append(dupes, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(dupes) > 0 {
		return fmt.Errorf("cannot enforce case-insensitive usernames due to existing case-variant duplicate users: [%s]", strings.Join(dupes, ", "))
	}
	if exists {
		if _, err := db.Exec(`DROP INDEX IF EXISTS idx_user_username_nocase`); err != nil {
			return err
		}
	}
	_, err = db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_username_nocase ON user(username COLLATE NOCASE)`)
	return err
}

// ensureAuthCodesUniqueIndex deduplicates pre-existing duplicate
// (userid, authhash) rows keeping the earliest row, then creates the unique
// index on authcodes(userid, authhash).
func ensureAuthCodesUniqueIndex(db *sql.DB) error {
	def, exists, err := indexSQL(db, "idx_authcodes_userid_authhash")
	if err != nil {
		return err
	}
	if exists && strings.Contains(strings.ToUpper(def), "UNIQUE") {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if exists {
		if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_authcodes_userid_authhash`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM authcodes WHERE id NOT IN (SELECT MIN(id) FROM authcodes GROUP BY userid, authhash)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_authcodes_userid_authhash ON authcodes(userid, authhash)`); err != nil {
		return err
	}
	return tx.Commit()
}

func checkForeignKeys(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("foreign_key_check: %w", err)
	}
	defer rows.Close()
	if rows.Next() {
		var tbl, parent string
		var rowid, fkid sql.NullInt64
		if scanErr := rows.Scan(&tbl, &rowid, &parent, &fkid); scanErr != nil {
			return fmt.Errorf("foreign key violation detected: %w", scanErr)
		}
		return fmt.Errorf("foreign key violation in table %q (rowid=%d, parent=%q, fkid=%d)", tbl, rowid.Int64, parent, fkid.Int64)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("foreign_key_check: %w", err)
	}
	return nil
}

func applyV1SchemaTx(db *sql.DB, rebuilds []tableRebuildSpec) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, spec := range rebuilds {
		if _, err := tx.Exec(`DROP TABLE IF EXISTS ` + spec.name + `_new`); err != nil {
			return fmt.Errorf("drop temp %s_new: %w", spec.name, err)
		}
		if _, err := tx.Exec(spec.createNew); err != nil {
			return fmt.Errorf("create %s_new: %w", spec.name, err)
		}
		if _, err := tx.Exec(spec.copyRows); err != nil {
			return fmt.Errorf("copy %s: %w", spec.name, err)
		}
		if _, err := tx.Exec(`DROP TABLE ` + spec.name); err != nil {
			return fmt.Errorf("drop %s: %w", spec.name, err)
		}
		if _, err := tx.Exec(`ALTER TABLE ` + spec.name + `_new RENAME TO ` + spec.name); err != nil {
			return fmt.Errorf("rename %s_new: %w", spec.name, err)
		}
	}

	if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_links_userid`); err != nil {
		return fmt.Errorf("drop redundant idx_links_userid: %w", err)
	}

	for _, stmt := range indexStatements {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("index: %w", err)
		}
	}

	var faqExists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'faq'`).Scan(&faqExists); err != nil {
		return fmt.Errorf("check faq table: %w", err)
	}
	if faqExists > 0 {
		var faqCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM faq`).Scan(&faqCount); err != nil {
			return fmt.Errorf("count faq rows: %w", err)
		}
		if faqCount == 0 {
			if _, err := tx.Exec(`DROP TABLE faq`); err != nil {
				return fmt.Errorf("drop empty faq table: %w", err)
			}
		}
	}

	return tx.Commit()
}

func migrateV0ToV1(db *sql.DB) error {
	for _, stmt := range tableStatements {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}

	// Preserve pre-existing upgrade invariants before any table rebuild.
	if err := ensureCaseInsensitiveUserIndex(db); err != nil {
		return err
	}
	if err := ensureAuthCodesUniqueIndex(db); err != nil {
		return err
	}

	var rebuilds []tableRebuildSpec
	for _, spec := range fkTableRebuildSpecs {
		hasFK, err := tableHasForeignKey(db, spec.name)
		if err != nil {
			return fmt.Errorf("inspect %s schema: %w", spec.name, err)
		}
		if !hasFK {
			rebuilds = append(rebuilds, spec)
		}
	}

	if len(rebuilds) > 0 {
		if _, err := db.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
			return fmt.Errorf("disable foreign_keys: %w", err)
		}
		fkRestored := false
		defer func() {
			if !fkRestored {
				_, _ = db.Exec(`PRAGMA foreign_keys=ON`)
			}
		}()

		if err := applyV1SchemaTx(db, rebuilds); err != nil {
			return err
		}

		if _, err := db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
			return fmt.Errorf("re-enable foreign_keys: %w", err)
		}
		fkRestored = true
	} else {
		if err := applyV1SchemaTx(db, nil); err != nil {
			return err
		}
	}

	if err := checkForeignKeys(db); err != nil {
		return err
	}

	if _, err := db.Exec(`PRAGMA user_version = 1`); err != nil {
		return fmt.Errorf("set user_version: %w", err)
	}
	return nil
}

// runMigrations brings the database schema up to currentSchemaVersion.
func runMigrations(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("read user_version: %w", err)
	}
	if version > currentSchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", version, currentSchemaVersion)
	}
	if version < 0 {
		return fmt.Errorf("invalid database schema version %d", version)
	}
	if version == currentSchemaVersion {
		return nil
	}
	if version == 0 {
		if err := migrateV0ToV1(db); err != nil {
			return err
		}
	}
	return nil
}
