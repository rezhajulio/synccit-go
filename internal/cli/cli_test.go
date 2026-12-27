// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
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
