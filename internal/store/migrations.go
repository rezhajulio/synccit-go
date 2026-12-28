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

// indexStatements defines all v1 indexes.
// `idx_links_userid` is kept deliberately: SQLite B-tree indexes implicitly
// append rowid (`id`), so `WHERE userid = ? ORDER BY id LIMIT 100` uses it for
// an ordered scan without a temp B-tree sort.
var indexStatements = []string{
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_username_nocase ON user(username COLLATE NOCASE)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_authhash ON authcodes(authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_userid ON authcodes(userid)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_authcodes_userid_authhash ON authcodes(userid, authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_authcodes_username_authhash ON authcodes(username COLLATE NOCASE, authhash)`,
	`CREATE INDEX IF NOT EXISTS idx_links_userid ON links(userid)`,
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
			SELECT id, userid, COALESCE(username, ''), COALESCE(authhash, ''), COALESCE(description, ''),
			       COALESCE(lastused, 0), COALESCE(created, 0), createdby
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
			SELECT id, COALESCE(linkid, ''), userid, COALESCE(lastvisit, 0), COALESCE(lastcommenttime, 0),
			       COALESCE(lastcommentcount, 0), COALESCE(firstvisit, 0), COALESCE(lastcall, ''), COALESCE(developers, '')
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
			SELECT id, userid, COALESCE(authhash, ''), COALESCE(lastlogin, 0), COALESCE(created, 0)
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

// tableHasUserCascadeFK checks PRAGMA foreign_key_list(name) to verify the
// table actually defines FOREIGN KEY (userid) REFERENCES user(id) ON DELETE CASCADE
// rather than relying on fragile DDL substring matching.
func tableHasUserCascadeFK(db *sql.DB, name string) (bool, error) {
	rows, err := db.Query(`PRAGMA foreign_key_list(` + name + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			return false, err
		}
		if strings.EqualFold(table, "user") &&
			strings.EqualFold(from, "userid") &&
			(to == "" || strings.EqualFold(to, "id")) &&
			strings.EqualFold(onDelete, "CASCADE") {
			return true, nil
		}
	}
	return false, rows.Err()
}

// checkCaseVariantUserDuplicates queries for pre-existing case-variant
// duplicate usernames without modifying the database.
func checkCaseVariantUserDuplicates(db *sql.DB) error {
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
	return nil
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

func applyV1SchemaTx(db *sql.DB, rebuilds []tableRebuildSpec, dropUserIdx, dropAuthIdx, dedupeAuthCodes, dropEmptyFAQ bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if dropUserIdx {
		if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_user_username_nocase`); err != nil {
			return fmt.Errorf("drop non-conforming idx_user_username_nocase: %w", err)
		}
	}
	if dropAuthIdx {
		if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_authcodes_userid_authhash`); err != nil {
			return fmt.Errorf("drop non-conforming idx_authcodes_userid_authhash: %w", err)
		}
	}
	if dedupeAuthCodes {
		if _, err := tx.Exec(`DELETE FROM authcodes WHERE id NOT IN (SELECT MIN(id) FROM authcodes GROUP BY userid, COALESCE(authhash, ''))`); err != nil {
			return fmt.Errorf("dedupe authcodes: %w", err)
		}
	}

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

	for _, stmt := range indexStatements {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("index: %w", err)
		}
	}

	if dropEmptyFAQ {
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
	}

	return tx.Commit()
}

func migrateV0ToV1(db *sql.DB) error {
	for _, stmt := range tableStatements {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}

	userIdxDef, userIdxExists, err := indexSQL(db, "idx_user_username_nocase")
	if err != nil {
		return err
	}
	userIdxUpper := strings.ToUpper(userIdxDef)
	userIdxValid := userIdxExists && strings.Contains(userIdxUpper, "UNIQUE") && strings.Contains(userIdxUpper, "NOCASE")
	if !userIdxValid {
		// Check for case-variant collisions before modifying anything.
		if err := checkCaseVariantUserDuplicates(db); err != nil {
			return err
		}
	}

	authIdxDef, authIdxExists, err := indexSQL(db, "idx_authcodes_userid_authhash")
	if err != nil {
		return err
	}
	authIdxValid := authIdxExists && strings.Contains(strings.ToUpper(authIdxDef), "UNIQUE")

	var rebuilds []tableRebuildSpec
	for _, spec := range fkTableRebuildSpecs {
		hasFK, err := tableHasUserCascadeFK(db, spec.name)
		if err != nil {
			return fmt.Errorf("inspect %s foreign keys: %w", spec.name, err)
		}
		if !hasFK {
			rebuilds = append(rebuilds, spec)
		}
	}

	dropUserIdx := userIdxExists && !userIdxValid
	dropAuthIdx := authIdxExists && !authIdxValid
	dedupeAuthCodes := !authIdxValid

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

		if err := applyV1SchemaTx(db, rebuilds, dropUserIdx, dropAuthIdx, dedupeAuthCodes, true); err != nil {
			return err
		}

		if _, err := db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
			return fmt.Errorf("re-enable foreign_keys: %w", err)
		}
		fkRestored = true
	} else {
		if err := applyV1SchemaTx(db, nil, dropUserIdx, dropAuthIdx, dedupeAuthCodes, true); err != nil {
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

// ensureV1Indexes performs a lightweight startup check on already-v1 databases
// so critical unique/query indexes are recreated if manually dropped.
func ensureV1Indexes(db *sql.DB) error {
	userDef, userExists, err := indexSQL(db, "idx_user_username_nocase")
	if err != nil {
		return err
	}
	userUpper := strings.ToUpper(userDef)
	userValid := userExists && strings.Contains(userUpper, "UNIQUE") && strings.Contains(userUpper, "NOCASE")

	authDef, authExists, err := indexSQL(db, "idx_authcodes_userid_authhash")
	if err != nil {
		return err
	}
	authValid := authExists && strings.Contains(strings.ToUpper(authDef), "UNIQUE")

	_, linksIdxExists, err := indexSQL(db, "idx_links_userid")
	if err != nil {
		return err
	}
	if userValid && authValid && linksIdxExists {
		return nil
	}

	if !userValid {
		if err := checkCaseVariantUserDuplicates(db); err != nil {
			return err
		}
	}
	return applyV1SchemaTx(db, nil, userExists && !userValid, authExists && !authValid, !authValid, false)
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
		return ensureV1Indexes(db)
	}
	if version == 0 {
		if err := migrateV0ToV1(db); err != nil {
			return err
		}
	}
	return nil
}
