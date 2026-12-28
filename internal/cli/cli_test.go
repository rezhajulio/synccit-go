// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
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
	u, err := st.GetUserByUsername(context.Background(), "alice")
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

	// Bare `--` must be rejected with exit code 2 and must not start the server.
	code, _, errOut = run(t, "--")
	if code != 2 || !strings.Contains(errOut, "unknown command: --") {
		t.Fatalf("bare --: code=%d err=%q", code, errOut)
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
	u, err := st.GetUserByUsername(context.Background(), "bob")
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
	code, out, errOut := run(t, "device", "add", "alice", "my phone")
	if code != 0 {
		t.Fatalf("device add: code=%d err=%q", code, errOut)
	}
	deviceCode := strings.TrimSpace(out[strings.LastIndex(out, ": ")+2:])

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	token, err := auth.GenerateLoginToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertLoginCode(context.Background(), u.ID, token, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindLoginUser(context.Background(), "alice", token); err != nil {
		t.Fatalf("expected login token to be valid before passwd: %v", err)
	}
	if _, err := st.FindAuthCode(context.Background(), "alice", deviceCode); err != nil {
		t.Fatalf("expected device auth code to be valid before passwd: %v", err)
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
	if _, err := st.FindLoginUser(context.Background(), "alice", token); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindLoginUser after passwd: got err=%v, want store.ErrNotFound", err)
	}
	ac, err := st.FindAuthCode(context.Background(), "alice", deviceCode)
	if err != nil {
		t.Fatalf("FindAuthCode after passwd: got err=%v, want preserved device code", err)
	}
	if ac.AuthHash != deviceCode {
		t.Fatalf("FindAuthCode after passwd: got %q, want %q", ac.AuthHash, deviceCode)
	}
}

type failOnRead struct {
	t *testing.T
}

func (r failOnRead) Read([]byte) (int, error) {
	r.t.Error("stdin should not have been read")
	return 0, errors.New("unexpected stdin read")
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

	// --password-stdin also fails early without touching stdin on invalid or duplicate username.
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"invalid username", []string{"user", "add", "ab", "--password-stdin"}, "at least 3 characters"},
		{"invalid email", []string{"user", "add", "charlie", "--email", "not-an-email", "--password-stdin"}, "email not valid"},
		{"duplicate username", []string{"user", "add", "alice", "--password-stdin"}, "username already exists"},
	} {
		t.Run("password-stdin "+tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			code := Run(tc.args, failOnRead{t: t}, &outBuf, &errBuf)
			if code != 1 || !strings.Contains(errBuf.String(), tc.wantErr) {
				t.Fatalf("%s: code=%d err=%q", tc.name, code, errBuf.String())
			}
		})
	}
}

type notifyBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	substr string
	ready  chan struct{}
	once   sync.Once
}

func (w *notifyBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	matched := w.substr != "" && strings.Contains(w.buf.String(), w.substr)
	w.mu.Unlock()
	if matched {
		w.once.Do(func() { close(w.ready) })
	}
	return n, err
}

func (w *notifyBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestCLIRunServeWithContext(t *testing.T) {
	t.Run("graceful shutdown", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "serve.db")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var outBuf bytes.Buffer
		errBuf := &notifyBuffer{
			substr: "synccit listening on ",
			ready:  make(chan struct{}),
		}

		shutdownCalled := false
		done := make(chan int, 1)
		go func() {
			done <- runServeWithContext(ctx, func() { shutdownCalled = true }, []string{"--addr", "127.0.0.1:0", "--db", dbPath}, &outBuf, errBuf)
		}()

		select {
		case <-errBuf.ready:
		case code := <-done:
			t.Fatalf("server exited before listening: code=%d err=%q", code, errBuf.String())
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for server to start: err=%q", errBuf.String())
		}

		cancel()

		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("graceful shutdown exit code=%d, want 0 (err=%q)", code, errBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for graceful shutdown: err=%q", errBuf.String())
		}

		if !shutdownCalled {
			t.Fatalf("expected onShutdown callback to fire on context cancellation")
		}
		if !strings.Contains(errBuf.String(), "shutting down...") {
			t.Fatalf("expected shutting down log, got: %q", errBuf.String())
		}

		// Verify SQLite DB is intact and cleanly reopenable after shutdown.
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatalf("reopen db after shutdown: %v", err)
		}
		defer st.Close()
		if _, err := st.ListUsers(context.Background()); err != nil {
			t.Fatalf("query reopened db after shutdown: %v", err)
		}
	})

	t.Run("port in use", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "busy.db")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var outBuf, errBuf bytes.Buffer
		code := runServeWithContext(context.Background(), nil, []string{"--addr", ln.Addr().String(), "--db", dbPath}, &outBuf, &errBuf)
		if code != 1 {
			t.Fatalf("port in use: code=%d want 1 (err=%q)", code, errBuf.String())
		}
		if strings.Contains(errBuf.String(), "listening on") {
			t.Fatalf("port in use must not print 'listening on': %q", errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "serve:") {
			t.Fatalf("port in use should report serve error: %q", errBuf.String())
		}
	})
}

func TestCLIGlobalDBFlag(t *testing.T) {
	dir := t.TempDir()
	envDB := filepath.Join(dir, "env.db")
	overrideDB := filepath.Join(dir, "override.db")
	// Point SYNCCIT_DB at a different path to prove --db overrides it.
	t.Setenv("SYNCCIT_DB", envDB)

	// Leading --db before `user add`.
	code, out, errOut := run(t, "--db", overrideDB, "user", "add", "alice", "--password", "alice-pw")
	if code != 0 || !strings.Contains(out, "user alice created") {
		t.Fatalf("leading --db user add: code=%d out=%q err=%q", code, out, errOut)
	}

	// Trailing --db after `user list`.
	code, out, errOut = run(t, "user", "list", "--db", overrideDB)
	if code != 0 || !strings.Contains(out, "alice") {
		t.Fatalf("trailing --db user list: code=%d out=%q err=%q", code, out, errOut)
	}

	// Verify envDB does NOT contain alice.
	code, out, errOut = run(t, "user", "list")
	if code != 0 || strings.Contains(out, "alice") {
		t.Fatalf("env DB should not contain alice: code=%d out=%q err=%q", code, out, errOut)
	}

	// Leading --db= syntax before `user passwd`.
	code, out, errOut = run(t, "--db="+overrideDB, "user", "passwd", "alice", "--password", "alice-pw-2")
	if code != 0 || !strings.Contains(out, "password updated for alice") {
		t.Fatalf("leading --db= user passwd: code=%d out=%q err=%q", code, out, errOut)
	}

	// Trailing --db after `device add` (with multi-token device name).
	code, out, errOut = run(t, "device", "add", "alice", "my", "phone", "--db", overrideDB)
	if code != 0 || !strings.Contains(out, "auth code for alice (my phone): ") {
		t.Fatalf("trailing --db device add: code=%d out=%q err=%q", code, out, errOut)
	}
	authCode := strings.TrimSpace(out[strings.LastIndex(out, ": ")+2:])

	// Leading --db before `device list`.
	code, out, errOut = run(t, "--db", overrideDB, "device", "list", "alice")
	if code != 0 || !strings.Contains(out, authCode) {
		t.Fatalf("leading --db device list: code=%d out=%q err=%q", code, out, errOut)
	}

	// Trailing --db after `device list`.
	code, out, errOut = run(t, "device", "list", "alice", "--db="+overrideDB)
	if code != 0 || !strings.Contains(out, authCode) {
		t.Fatalf("trailing --db= device list: code=%d out=%q err=%q", code, out, errOut)
	}

	// Trailing --db after `device revoke`.
	code, out, errOut = run(t, "device", "revoke", "alice", authCode, "--db", overrideDB)
	if code != 0 || !strings.Contains(out, "revoked") {
		t.Fatalf("trailing --db device revoke: code=%d out=%q err=%q", code, out, errOut)
	}

	// Leading --db before `device add` and `device revoke`.
	code, out, errOut = run(t, "--db", overrideDB, "device", "add", "alice", "tablet")
	if code != 0 || !strings.Contains(out, "auth code for alice (tablet): ") {
		t.Fatalf("leading --db device add: code=%d out=%q err=%q", code, out, errOut)
	}
	authCode2 := strings.TrimSpace(out[strings.LastIndex(out, ": ")+2:])
	code, out, errOut = run(t, "--db", overrideDB, "device", "revoke", "alice", authCode2)
	if code != 0 || !strings.Contains(out, "revoked") {
		t.Fatalf("leading --db device revoke: code=%d out=%q err=%q", code, out, errOut)
	}

	// Trailing --db after `user delete`.
	code, out, errOut = run(t, "user", "delete", "alice", "--db", overrideDB)
	if code != 0 || !strings.Contains(out, "user alice deleted") {
		t.Fatalf("trailing --db user delete: code=%d out=%q err=%q", code, out, errOut)
	}

	// Leading --db before `serve` routes to serve with --db intact.
	badDB := filepath.Join(dir, "missing-dir", "synccit.db")
	code, _, errOut = run(t, "--db", badDB, "serve", "--addr", "127.0.0.1:0")
	if code != 1 || !strings.Contains(errOut, "open database:") {
		t.Fatalf("leading --db serve: code=%d err=%q", code, errOut)
	}

	// Leading --db with no subcommand routes to serve.
	code, _, errOut = run(t, "--db", badDB)
	if code != 1 || !strings.Contains(errOut, "open database:") {
		t.Fatalf("leading --db alone: code=%d err=%q", code, errOut)
	}

	// Trailing --db without a value returns exit code 2.
	code, _, errOut = run(t, "--db")
	if code != 2 || !strings.Contains(errOut, "--db") {
		t.Fatalf("missing --db value: code=%d err=%q", code, errOut)
	}
}

func TestCLIEmptyDBFlagRejected(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "emptydb.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	cases := []struct {
		name string
		args []string
	}{
		{"serve trailing --db empty", []string{"serve", "--db", ""}},
		{"serve trailing --db= empty", []string{"serve", "--db="}},
		{"serve trailing --db whitespace", []string{"serve", "--db", "   "}},
		{"serve leading --db empty", []string{"--db", "", "serve"}},
		{"serve implicit --db empty", []string{"--db", ""}},
		{"serve implicit --addr --db empty", []string{"--addr", "127.0.0.1:0", "--db", ""}},
		{"user add leading --db empty", []string{"--db", "", "user", "add", "alice", "--password", "secret123"}},
		{"user add after user --db empty", []string{"user", "--db", "", "add", "alice", "--password", "secret123"}},
		{"user add trailing --db empty", []string{"user", "add", "alice", "--password", "secret123", "--db", ""}},
		{"user add trailing --db= empty", []string{"user", "add", "alice", "--password", "secret123", "--db="}},
		{"user list leading --db empty", []string{"--db", "", "user", "list"}},
		{"user list trailing --db empty", []string{"user", "list", "--db", ""}},
		{"user list trailing --db whitespace", []string{"user", "list", "--db", "  \t "}},
		{"device list leading --db empty", []string{"--db", "", "device", "list", "alice"}},
		{"device list after device --db empty", []string{"device", "--db", "", "list", "alice"}},
		{"device list trailing --db empty", []string{"device", "list", "alice", "--db", ""}},
		{"device list trailing --db= empty", []string{"device", "list", "alice", "--db="}},
		{"healthcheck leading --db empty", []string{"--db", "", "healthcheck"}},
		{"healthcheck trailing --db empty", []string{"healthcheck", "--db", ""}},
		{"healthcheck trailing --db= empty", []string{"healthcheck", "--db="}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := run(t, tc.args...)
			if code != 2 || !strings.Contains(errOut, "--db path cannot be empty") {
				t.Fatalf("%s (%v): code=%d want 2 (err=%q)", tc.name, tc.args, code, errOut)
			}
		})
	}
}

func TestCLIInvalidEnvConfig(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "envcfg.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	healthAddr := srv.Listener.Addr().String()

	t.Run("invalid SYNCCIT_ALLOW_REGISTRATION", func(t *testing.T) {
		t.Setenv("SYNCCIT_ALLOW_REGISTRATION", "definitely-not-a-bool")

		// serve must fail fast with exit code 2.
		code, _, errOut := run(t, "serve", "--addr", "127.0.0.1:0")
		if code != 2 || !strings.Contains(errOut, "SYNCCIT_ALLOW_REGISTRATION") {
			t.Fatalf("serve: code=%d want 2 (err=%q)", code, errOut)
		}

		// Non-serve commands must not be blocked by unrelated serve-only env vars.
		code, _, errOut = run(t, "user", "list")
		if code != 0 {
			t.Fatalf("user list with invalid SYNCCIT_ALLOW_REGISTRATION: code=%d want 0 (err=%q)", code, errOut)
		}
		code, _, errOut = run(t, "healthcheck", "--addr", healthAddr)
		if code != 0 {
			t.Fatalf("healthcheck with invalid SYNCCIT_ALLOW_REGISTRATION: code=%d want 0 (err=%q)", code, errOut)
		}
	})

	t.Run("invalid SYNCCIT_TRUSTED_PROXIES", func(t *testing.T) {
		t.Setenv("SYNCCIT_TRUSTED_PROXIES", "not-an-ip")

		// serve must fail fast with exit code 2.
		code, _, errOut := run(t, "serve", "--addr", "127.0.0.1:0")
		if code != 2 || !strings.Contains(errOut, "SYNCCIT_TRUSTED_PROXIES") {
			t.Fatalf("serve: code=%d want 2 (err=%q)", code, errOut)
		}

		// Non-serve commands must not be blocked by unrelated serve-only env vars.
		code, _, errOut = run(t, "user", "list")
		if code != 0 {
			t.Fatalf("user list with invalid SYNCCIT_TRUSTED_PROXIES: code=%d want 0 (err=%q)", code, errOut)
		}
		code, _, errOut = run(t, "healthcheck", "--addr", healthAddr)
		if code != 0 {
			t.Fatalf("healthcheck with invalid SYNCCIT_TRUSTED_PROXIES: code=%d want 0 (err=%q)", code, errOut)
		}
	})
}

func TestCLIServeTrustedProxiesFlag(t *testing.T) {
	badDB := filepath.Join(t.TempDir(), "missing", "synccit.db")

	// Invalid --trusted-proxies fails with exit code 2.
	code, _, errOut := run(t, "serve", "--db", badDB, "--trusted-proxies", "not-a-cidr")
	if code != 2 || !strings.Contains(errOut, "invalid --trusted-proxies") {
		t.Fatalf("invalid --trusted-proxies: code=%d want 2 (err=%q)", code, errOut)
	}

	// Valid --trusted-proxies passes flag validation and proceeds to DB open (exit 1 on badDB).
	code, _, errOut = run(t, "serve", "--db", badDB, "--trusted-proxies", "127.0.0.1,10.0.0.0/8")
	if code != 1 || !strings.Contains(errOut, "open database:") {
		t.Fatalf("valid --trusted-proxies: code=%d err=%q", code, errOut)
	}

	// Empty --trusted-proxies "" explicitly clears env var and proceeds cleanly.
	t.Setenv("SYNCCIT_TRUSTED_PROXIES", "127.0.0.1")
	code, _, errOut = run(t, "serve", "--db", badDB, "--trusted-proxies", "")
	if code != 1 || !strings.Contains(errOut, "open database:") {
		t.Fatalf("empty --trusted-proxies override: code=%d err=%q", code, errOut)
	}

	// Startup banner includes trusted-proxies count when configured.
	dbPath := filepath.Join(t.TempDir(), "proxies.db")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var outBuf bytes.Buffer
	errBuf := &notifyBuffer{
		substr: "synccit listening on ",
		ready:  make(chan struct{}),
	}
	done := make(chan int, 1)
	go func() {
		done <- runServeWithContext(ctx, nil, []string{"--addr", "127.0.0.1:0", "--db", dbPath, "--trusted-proxies", "127.0.0.1,10.0.0.0/8"}, &outBuf, errBuf)
	}()
	select {
	case <-errBuf.ready:
	case code := <-done:
		t.Fatalf("server exited before listening: code=%d err=%q", code, errBuf.String())
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for server to start: err=%q", errBuf.String())
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve shutdown exit code=%d want 0 (err=%q)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "trusted-proxies 2") {
		t.Fatalf("expected trusted-proxies count in banner, got: %q", errBuf.String())
	}
}

func TestCLIExtraPositionalArgsRejected(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "extra.db")
	t.Setenv("SYNCCIT_DB", dbPath)

	cases := []struct {
		name string
		args []string
	}{
		{"user add extra", []string{"user", "add", "alice", "extra"}},
		{"user list extra", []string{"user", "list", "extra"}},
		{"user passwd extra", []string{"user", "passwd", "alice", "extra"}},
		{"user delete extra", []string{"user", "delete", "alice", "extra"}},
		{"device list extra", []string{"device", "list", "alice", "extra"}},
		{"device revoke extra", []string{"device", "revoke", "alice", "abc123", "extra"}},
		{"healthcheck extra", []string{"healthcheck", "extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := run(t, tc.args...)
			if code != 2 {
				t.Fatalf("%s (%v): code=%d want 2 (err=%q)", tc.name, tc.args, code, errOut)
			}
		})
	}
}

func TestHealthcheckURL(t *testing.T) {
	cases := []struct {
		addr    string
		want    string
		wantErr bool
	}{
		{":8080", "http://127.0.0.1:8080/healthz", false},
		{"  :8080", "http://127.0.0.1:8080/healthz", false},
		{"  127.0.0.1:8080  ", "http://127.0.0.1:8080/healthz", false},
		{"0.0.0.0:9090", "http://127.0.0.1:9090/healthz", false},
		{"[::]:8080", "http://[::1]:8080/healthz", false},
		{"127.0.0.1:8080", "http://127.0.0.1:8080/healthz", false},
		{"invalid", "", true},
		{"127.0.0.1:", "", true},
		{":abc", "", true},
		{"127.0.0.1:99999", "", true},
		{"127.0.0.1:0", "", true},
		{"127.0.0.1:-1", "", true},
		{"127.0.0.1:+8080", "", true},
	}
	for _, tc := range cases {
		got, err := healthcheckURL(tc.addr)
		if tc.wantErr {
			if err == nil {
				t.Errorf("healthcheckURL(%q) = %q, nil; want error", tc.addr, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("healthcheckURL(%q) error: %v", tc.addr, err)
			continue
		}
		if got != tc.want {
			t.Errorf("healthcheckURL(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestCLIHealthcheck(t *testing.T) {
	t.Run("200 OK with status ok", func(t *testing.T) {
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		defer srv.Close()

		addr := srv.Listener.Addr().String()
		code, _, errOut := run(t, "healthcheck", "--addr", addr)
		if code != 0 {
			t.Fatalf("healthcheck 200: code=%d want 0 (err=%q)", code, errOut)
		}
		if gotPath != "/healthz" {
			t.Fatalf("healthcheck requested %q, want /healthz", gotPath)
		}
	})

	t.Run("200 OK via SYNCCIT_ADDR", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		defer srv.Close()

		t.Setenv("SYNCCIT_ADDR", srv.Listener.Addr().String())
		code, _, errOut := run(t, "healthcheck")
		if code != 0 {
			t.Fatalf("healthcheck via env: code=%d want 0 (err=%q)", code, errOut)
		}
	})

	t.Run("200 OK with non-synccit body fails", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello from other service"))
		}))
		defer srv.Close()

		addr := srv.Listener.Addr().String()
		code, _, errOut := run(t, "healthcheck", "--addr", addr)
		if code != 1 || !strings.Contains(errOut, "healthcheck:") {
			t.Fatalf("healthcheck non-synccit 200: code=%d want 1 (err=%q)", code, errOut)
		}
	})

	t.Run("200 OK with wrong JSON status fails", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"degraded"}`))
		}))
		defer srv.Close()

		addr := srv.Listener.Addr().String()
		code, _, errOut := run(t, "healthcheck", "--addr", addr)
		if code != 1 || !strings.Contains(errOut, "healthcheck:") {
			t.Fatalf("healthcheck wrong status 200: code=%d want 1 (err=%q)", code, errOut)
		}
	})

	t.Run("invalid port exits 2", func(t *testing.T) {
		for _, badAddr := range []string{":abc", "127.0.0.1:99999", "127.0.0.1:0"} {
			code, _, errOut := run(t, "healthcheck", "--addr", badAddr)
			if code != 2 || !strings.Contains(errOut, "healthcheck:") {
				t.Fatalf("healthcheck --addr %q: code=%d want 2 (err=%q)", badAddr, code, errOut)
			}
		}
	})

	t.Run("503 Service Unavailable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		addr := srv.Listener.Addr().String()
		code, _, errOut := run(t, "healthcheck", "--addr", addr)
		if code != 1 || !strings.Contains(errOut, "503") {
			t.Fatalf("healthcheck 503: code=%d want 1 (err=%q)", code, errOut)
		}
	})

	t.Run("unreachable port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()

		code, _, errOut := run(t, "healthcheck", "--addr", addr)
		if code != 1 || !strings.Contains(errOut, "healthcheck:") {
			t.Fatalf("healthcheck unreachable: code=%d want 1 (err=%q)", code, errOut)
		}
	})
}
