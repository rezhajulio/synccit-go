// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package cli

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rezhajulio/synccit-go/internal/auth"
	"github.com/rezhajulio/synccit-go/internal/store"
)

func runWithIn(t *testing.T, in string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, strings.NewReader(in), &out, &errOut)
	return code, out.String(), errOut.String()
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runWithIn(t, "", args...)
}

func TestCLIUserAndDeviceFlow(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cli.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	code, out, errOut := run(t, "user", "add", "alice", "--email", "alice@example.com", "--password", "alice-password")
	if code != 0 || !strings.Contains(out, "user alice created") {
		t.Fatalf("user add: code=%d out=%q err=%q", code, out, errOut)
	}
	// Duplicate fails.
	code, _, errOut = run(t, "user", "add", "alice", "--password", "alice-password")
	if code == 0 || !strings.Contains(errOut, "username already exists") {
		t.Fatalf("duplicate add: code=%d err=%q", code, errOut)
	}
	// Validation fails.
	code, _, errOut = run(t, "user", "add", "ab", "--password", "alice-password")
	if code == 0 || !strings.Contains(errOut, "at least 3 characters") {
		t.Fatalf("short username add: code=%d err=%q", code, errOut)
	}

	code, out, _ = run(t, "device", "add", "alice", "my phone")
	if code != 0 || !strings.Contains(out, "auth code for alice (my phone): ") {
		t.Fatalf("device add: code=%d out=%q", code, out)
	}
	authCode := strings.TrimSpace(out[strings.LastIndex(out, ": ")+2:])
	if len(authCode) != 6 {
		t.Fatalf("device code %q is not 6 chars", authCode)
	}
	code, out, _ = run(t, "device", "list", "alice")
	if code != 0 || !strings.Contains(out, authCode) || !strings.Contains(out, "my phone") {
		t.Fatalf("device list: code=%d out=%q", code, out)
	}

	code, out, _ = run(t, "user", "list")
	if code != 0 || !strings.Contains(out, "alice") || !strings.Contains(out, "alice@example.com") {
		t.Fatalf("user list: code=%d out=%q", code, out)
	}

	// Password change takes effect at the store level.
	code, out, _ = run(t, "user", "passwd", "alice", "--password", "new-password-1")
	if code != 0 {
		t.Fatalf("user passwd: code=%d out=%q", code, out)
	}
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.GetUserByUsername("alice")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := auth.VerifyPassword("new-password-1", u.PasswordHash); !ok {
		t.Fatalf("new password does not verify")
	}
	if ok, _ := auth.VerifyPassword("alice-password", u.PasswordHash); ok {
		t.Fatalf("old password still verifies")
	}
	st.Close()

	code, out, _ = run(t, "device", "revoke", "alice", authCode)
	if code != 0 {
		t.Fatalf("device revoke: code=%d out=%q", code, out)
	}
	code, out, _ = run(t, "device", "list", "alice")
	if code != 0 || strings.Contains(out, authCode) {
		t.Fatalf("device list after revoke: code=%d out=%q", code, out)
	}

	code, out, _ = run(t, "user", "delete", "alice")
	if code != 0 || !strings.Contains(out, "user alice deleted") {
		t.Fatalf("user delete: code=%d out=%q", code, out)
	}
	code, _, errOut = run(t, "user", "delete", "alice")
	if code == 0 || !strings.Contains(errOut, "user not found") {
		t.Fatalf("second delete: code=%d err=%q", code, errOut)
	}

	code, out, _ = run(t, "help")
	if code != 0 || !strings.Contains(out, "user add") {
		t.Fatalf("help: code=%d out=%q", code, out)
	}
}

func TestCLIServeRoutingAndArgs(t *testing.T) {
	// Unknown flag without serve routes to runServe and fails with exit code 2.
	code, _, errOut := run(t, "--unknown-flag")
	if code != 2 {
		t.Fatalf("--unknown-flag: code=%d want 2 (err=%q)", code, errOut)
	}
	if strings.Contains(errOut, "unknown command") {
		t.Fatalf("--unknown-flag routed to unknown command instead of serve: %q", errOut)
	}

	// Extra positional arg to serve is rejected with exit code 2.
	code, _, errOut = run(t, "serve", "extraarg")
	if code != 2 || !strings.Contains(errOut, "unexpected arguments") {
		t.Fatalf("serve extraarg: code=%d err=%q", code, errOut)
	}

	// Omitting "serve" before valid serve flags routes to runServe (verified by DB open error on nonexistent dir).
	badDB := filepath.Join(t.TempDir(), "nonexistent-dir", "synccit.db")
	code, _, errOut = run(t, "--addr", "127.0.0.1:0", "--db", badDB)
	if code != 1 || !strings.Contains(errOut, "open database:") {
		t.Fatalf("--addr without serve: code=%d err=%q", code, errOut)
	}
	if strings.Contains(errOut, "unknown command") {
		t.Fatalf("--addr without serve hit unknown command: %q", errOut)
	}
}

func TestCLIFlagParsingErrorsAndEmptyPassword(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "flags.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	// Unknown --flag=val.
	code, _, errOut := run(t, "user", "add", "alice", "--emial=a@b.com", "--password", "secret123")
	if code != 2 || !strings.Contains(errOut, "unknown flag: --emial") {
		t.Fatalf("unknown flag=val: code=%d err=%q", code, errOut)
	}

	// Unknown bare --flag.
	code, _, errOut = run(t, "user", "add", "alice", "--bogus")
	if code != 2 || !strings.Contains(errOut, "unknown flag: --bogus") {
		t.Fatalf("unknown bare flag: code=%d err=%q", code, errOut)
	}

	// Missing value flag at end of args.
	code, _, errOut = run(t, "user", "add", "alice", "--email")
	if code != 2 || !strings.Contains(errOut, "flag requires a value: --email") {
		t.Fatalf("missing flag value: code=%d err=%q", code, errOut)
	}

	// Invalid boolean value.
	code, _, errOut = run(t, "user", "add", "alice", "--password-stdin=maybe")
	if code != 2 || !strings.Contains(errOut, "invalid boolean value") {
		t.Fatalf("invalid bool: code=%d err=%q", code, errOut)
	}

	// --password "" fails validation instead of prompting stdin.
	code, _, errOut = runWithIn(t, "fallback-pw\n", "user", "add", "alice", "--password", "")
	if code != 1 || !strings.Contains(errOut, "password needs to be at least 6 characters long") {
		t.Fatalf("empty --password: code=%d err=%q", code, errOut)
	}
	if strings.Contains(errOut, "Password:") {
		t.Fatalf("empty --password should not prompt: err=%q", errOut)
	}

	// End-of-flags terminator `--` treats subsequent `--...` as positional.
	pos, set, err := splitArgs([]string{"--email", "a@b.com", "--", "--literal"},
		map[string]*string{"email": new(string)}, nil)
	if err != nil {
		t.Fatalf("splitArgs with --: %v", err)
	}
	if !set["email"] || len(pos) != 1 || pos[0] != "--literal" {
		t.Fatalf("splitArgs with --: pos=%v set=%v", pos, set)
	}
}

func TestCLIPasswordStdinAndConflicts(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "stdin.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	// user add --password-stdin reads from stdin without printing "Password: ".
	code, out, errOut := runWithIn(t, "stdin-secret-1\r\n", "user", "add", "bob", "--password-stdin")
	if code != 0 || !strings.Contains(out, "user bob created") {
		t.Fatalf("user add --password-stdin: code=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(errOut, "Password:") {
		t.Fatalf("user add --password-stdin printed prompt: %q", errOut)
	}

	// user add with both --password and --password-stdin fails.
	code, _, errOut = runWithIn(t, "stdin-secret\n", "user", "add", "carol", "--password", "flag-secret", "--password-stdin")
	if code == 0 || !strings.Contains(errOut, "cannot use both --password and --password-stdin") {
		t.Fatalf("user add both password flags: code=%d err=%q", code, errOut)
	}

	// user passwd --password-stdin reads from stdin without printing "Password: ".
	code, out, errOut = runWithIn(t, "stdin-secret-2\n", "user", "passwd", "bob", "--password-stdin")
	if code != 0 || !strings.Contains(out, "password updated for bob") {
		t.Fatalf("user passwd --password-stdin: code=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(errOut, "Password:") {
		t.Fatalf("user passwd --password-stdin printed prompt: %q", errOut)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.GetUserByUsername("bob")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := auth.VerifyPassword("stdin-secret-2", u.PasswordHash); !ok {
		t.Fatalf("updated password from stdin does not verify")
	}
	st.Close()

	// user passwd with both --password and --password-stdin fails.
	code, _, errOut = runWithIn(t, "stdin-secret\n", "user", "passwd", "bob", "--password", "flag-secret", "--password-stdin")
	if code == 0 || !strings.Contains(errOut, "cannot use both --password and --password-stdin") {
		t.Fatalf("user passwd both password flags: code=%d err=%q", code, errOut)
	}
}

func TestCLIPasswdRevokesLoginCodes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "revoke.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	code, _, errOut := run(t, "user", "add", "alice", "--password", "initial-pw")
	if code != 0 {
		t.Fatalf("user add: code=%d err=%q", code, errOut)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.GetUserByUsername("alice")
	if err != nil {
		t.Fatal(err)
	}
	token, err := auth.GenerateLoginToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(u.ID, token, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindLoginUser("alice", token); err != nil {
		t.Fatalf("expected login token to be valid before passwd: %v", err)
	}
	st.Close()

	code, _, errOut = run(t, "user", "passwd", "alice", "--password", "rotated-pw")
	if code != 0 {
		t.Fatalf("user passwd: code=%d err=%q", code, errOut)
	}

	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.FindLoginUser("alice", token); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindLoginUser after passwd: got err=%v, want store.ErrNotFound", err)
	}
}

func TestCLIUserAddFailsEarlyBeforePrompt(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "early.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	// Create an existing user first.
	code, _, errOut := run(t, "user", "add", "alice", "--password", "alice-password")
	if code != 0 {
		t.Fatalf("seed user add: code=%d err=%q", code, errOut)
	}

	// Invalid username (too short) fails before prompting (even with empty stdin).
	code, _, errOut = run(t, "user", "add", "ab")
	if code != 1 || !strings.Contains(errOut, "at least 3 characters") {
		t.Fatalf("early invalid username: code=%d err=%q", code, errOut)
	}
	if strings.Contains(errOut, "Password:") {
		t.Fatalf("early invalid username prompted for password: %q", errOut)
	}

	// Invalid email fails before prompting.
	code, _, errOut = run(t, "user", "add", "charlie", "--email", "not-an-email")
	if code != 1 || !strings.Contains(errOut, "email not valid") {
		t.Fatalf("early invalid email: code=%d err=%q", code, errOut)
	}
	if strings.Contains(errOut, "Password:") {
		t.Fatalf("early invalid email prompted for password: %q", errOut)
	}

	// Existing username fails before prompting (even with empty stdin).
	code, _, errOut = run(t, "user", "add", "alice")
	if code != 1 || !strings.Contains(errOut, "username already exists") {
		t.Fatalf("early existing username: code=%d err=%q", code, errOut)
	}
	if strings.Contains(errOut, "Password:") {
		t.Fatalf("early existing username prompted for password: %q", errOut)
	}
}
