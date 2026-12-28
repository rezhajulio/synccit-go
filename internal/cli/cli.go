// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

// Package cli implements the synccit command line: the HTTP server (serve,
// the default) plus user and device administration subcommands. Registration
// on a fresh instance is done here, not over the API.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/rezhajulio/synccit-go/internal/api"
	"github.com/rezhajulio/synccit-go/internal/auth"
	"github.com/rezhajulio/synccit-go/internal/config"
	"github.com/rezhajulio/synccit-go/internal/store"
)

const usageText = `synccit-go — Go + SQLite port of synccit (syncs your reddit history between devices)

Usage:
  synccit [serve] [--db <path>] [--addr <addr>] [--allow-registration] [--trusted-proxies <cidrs>]
  synccit healthcheck [--addr <addr>]
  synccit [--db <path>] user add <username> [--email <email>] [--password <pw> | --password-stdin]
  synccit [--db <path>] user list
  synccit [--db <path>] user passwd <username> [--password <pw> | --password-stdin]
  synccit [--db <path>] user delete <username>
  synccit [--db <path>] device add <username> "<device name>"
  synccit [--db <path>] device list <username>
  synccit [--db <path>] device revoke <username> <code>
  synccit help

Global flags:
  --db <path>                  SQLite database path (accepted before or after any subcommand)

Configuration (environment, flags override):
  SYNCCIT_DB                   SQLite database path (default ./synccit.db)
  SYNCCIT_ADDR                 Listen address (default :8080)
  SYNCCIT_ALLOW_REGISTRATION   "true"/"1" enables API account creation
                               (default: disabled; create users via the CLI)
  SYNCCIT_TRUSTED_PROXIES      Comma-separated trusted proxy IPs/CIDRs for
                               X-Forwarded-For / X-Real-IP (default: none)

Examples:
  synccit user add james --email james@example.com
  synccit device add james "my phone"
  synccit serve --addr :8080
  # then point your synccit client at https://your-host/api.php
`

// peelLeadingDB consumes leading --db <path> / --db=<path> flags from args.
// It returns the last db value seen, whether --db was present, the remaining
// args, and an error if a trailing --db has no value or an empty value.
func peelLeadingDB(args []string) (db string, set bool, rest []string, err error) {
	rest = args
	for len(rest) > 0 {
		if rest[0] == "--db" {
			if len(rest) < 2 {
				return "", false, nil, errors.New("flag requires a value: --db")
			}
			if strings.TrimSpace(rest[1]) == "" {
				return "", false, nil, errors.New("--db path cannot be empty")
			}
			db = rest[1]
			set = true
			rest = rest[2:]
			continue
		}
		if strings.HasPrefix(rest[0], "--db=") {
			val := strings.TrimPrefix(rest[0], "--db=")
			if strings.TrimSpace(val) == "" {
				return "", false, nil, errors.New("--db path cannot be empty")
			}
			db = val
			set = true
			rest = rest[1:]
			continue
		}
		break
	}
	return db, set, rest, nil
}

// Run executes one CLI invocation and returns the process exit code.
func Run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		return runServe(nil, out, errOut)
	}
	dbOverride, dbSet, rest, err := peelLeadingDB(args)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	if len(rest) == 0 {
		return runServe(args, out, errOut)
	}
	switch rest[0] {
	case "serve":
		serveArgs := rest[1:]
		if dbSet {
			serveArgs = append([]string{"--db", dbOverride}, serveArgs...)
		}
		return runServe(serveArgs, out, errOut)
	case "healthcheck":
		return runHealthcheck(rest[1:], out, errOut)
	case "user":
		return runUser(rest[1:], dbOverride, in, out, errOut)
	case "device":
		return runDevice(rest[1:], dbOverride, out, errOut)
	case "help", "--help", "-h":
		fmt.Fprint(out, usageText)
		return 0
	default:
		if strings.HasPrefix(rest[0], "-") && rest[0] != "--" {
			return runServe(args, out, errOut)
		}
		fmt.Fprintf(errOut, "unknown command: %s\n\n%s", rest[0], usageText)
		return 2
	}
}

// ---- healthcheck ----

func healthcheckURL(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid address %q: %w", addr, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || strings.HasPrefix(port, "+") {
		return "", fmt.Errorf("invalid address %q: invalid port %q", addr, port)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(p)) + "/healthz", nil
}

func runHealthcheck(args []string, out, errOut io.Writer) int {
	defaultAddr := ":8080"
	if v := os.Getenv("SYNCCIT_ADDR"); v != "" {
		defaultAddr = v
	}
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(errOut)
	addr := fs.String("addr", defaultAddr, "server listen address")
	dbPath := fs.String("db", "", "SQLite database path (unused)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var dbSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "db" {
			dbSet = true
		}
	})
	if dbSet && strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(errOut, "--db path cannot be empty")
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	u, err := healthcheckURL(*addr)
	if err != nil {
		fmt.Fprintf(errOut, "healthcheck: %v\n", err)
		return 2
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(u)
	if err != nil {
		fmt.Fprintf(errOut, "healthcheck: %v\n", err)
		return 1
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(errOut, "healthcheck: unexpected status %s\n", resp.Status)
		return 1
	}
	if readErr != nil {
		fmt.Fprintf(errOut, "healthcheck: read response: %v\n", readErr)
		return 1
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Status != "ok" {
		fmt.Fprintln(errOut, "healthcheck: unexpected response body")
		return 1
	}
	return 0
}

// ---- serve ----

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}

func runServe(args []string, out, errOut io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServeWithContext(ctx, stop, args, out, errOut)
}

func runServeWithContext(ctx context.Context, onShutdown func(), args []string, out, errOut io.Writer) int {
	safeErr := &syncWriter{w: errOut}
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintf(safeErr, "config: %v\n", err)
		return 2
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(safeErr)
	dbPath := fs.String("db", cfg.DBPath, "SQLite database path")
	addr := fs.String("addr", cfg.Addr, "listen address")
	allowReg := fs.Bool("allow-registration", cfg.AllowRegistration, "allow API account creation")
	trustedProxiesFlag := fs.String("trusted-proxies", "", "comma-separated trusted proxy IPs/CIDRs (overrides SYNCCIT_TRUSTED_PROXIES)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(safeErr, "unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	var dbSet, trustedProxiesSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "db":
			dbSet = true
		case "trusted-proxies":
			trustedProxiesSet = true
		}
	})
	if dbSet && strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(safeErr, "--db path cannot be empty")
		return 2
	}
	if trustedProxiesSet {
		proxies, err := config.ParseTrustedProxies(*trustedProxiesFlag)
		if err != nil {
			fmt.Fprintf(safeErr, "invalid --trusted-proxies: %v\n", err)
			return 2
		}
		cfg.TrustedProxies = proxies
	}
	cfg.DBPath = *dbPath
	cfg.Addr = *addr
	cfg.AllowRegistration = *allowReg

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintf(safeErr, "open database: %v\n", err)
		return 1
	}
	defer st.Close()

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		fmt.Fprintf(safeErr, "serve: %v\n", err)
		return 1
	}
	defer ln.Close()

	logger := slog.New(slog.NewTextHandler(safeErr, nil))
	server := &http.Server{
		Addr: cfg.Addr,
		Handler: api.NewServer(
			st,
			cfg.AllowRegistration,
			api.WithLogger(logger),
			api.WithTrustedProxies(cfg.TrustedProxies),
		).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	regStatus := "locked (CLI only)"
	if cfg.AllowRegistration {
		regStatus = "open"
	}
	if len(cfg.TrustedProxies) > 0 {
		fmt.Fprintf(safeErr, "synccit listening on %s (db %s, registration %s, trusted-proxies %d)\n",
			ln.Addr().String(), cfg.DBPath, regStatus, len(cfg.TrustedProxies))
	} else {
		fmt.Fprintf(safeErr, "synccit listening on %s (db %s, registration %s)\n",
			ln.Addr().String(), cfg.DBPath, regStatus)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(safeErr, "serve: %v\n", err)
			return 1
		}
		return 0
	case <-ctx.Done():
		if onShutdown != nil {
			onShutdown()
		}
		fmt.Fprintln(safeErr, "shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			fmt.Fprintf(safeErr, "shutdown: %v\n", err)
			return 1
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(safeErr, "serve: %v\n", err)
			return 1
		}
		return 0
	}
}

// ---- flag helpers ----

// splitArgs separates --flag value / --flag=value / boolean --flag arguments
// from positional arguments, so subcommand flags may appear anywhere.
// It returns positional arguments, a map of explicitly set flag names, and an
// error for unknown flags, missing flag values, or invalid boolean values.
func splitArgs(args []string, valueFlags map[string]*string, boolFlags map[string]*bool) ([]string, map[string]bool, error) {
	var positionals []string
	set := make(map[string]bool)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "--") {
			positionals = append(positionals, a)
			continue
		}
		name := strings.TrimPrefix(a, "--")
		if eq := strings.Index(name, "="); eq >= 0 {
			key, val := name[:eq], name[eq+1:]
			if dst, ok := valueFlags[key]; ok {
				if key == "db" && strings.TrimSpace(val) == "" {
					return nil, nil, errors.New("--db path cannot be empty")
				}
				*dst = val
				set[key] = true
			} else if dst, ok := boolFlags[key]; ok {
				switch val {
				case "true", "1":
					*dst = true
				case "false", "0":
					*dst = false
				default:
					return nil, nil, fmt.Errorf("invalid boolean value for --%s: %q", key, val)
				}
				set[key] = true
			} else {
				return nil, nil, fmt.Errorf("unknown flag: --%s", key)
			}
			continue
		}
		if dst, ok := valueFlags[name]; ok {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("flag requires a value: --%s", name)
			}
			i++
			if name == "db" && strings.TrimSpace(args[i]) == "" {
				return nil, nil, errors.New("--db path cannot be empty")
			}
			*dst = args[i]
			set[name] = true
			continue
		}
		if dst, ok := boolFlags[name]; ok {
			*dst = true
			set[name] = true
			continue
		}
		return nil, nil, fmt.Errorf("unknown flag: --%s", name)
	}
	return positionals, set, nil
}

func openStore(dbOverride string, errOut io.Writer) (*store.Store, int) {
	dbPath := "./synccit.db"
	if v := os.Getenv("SYNCCIT_DB"); v != "" {
		dbPath = v
	}
	if dbOverride != "" {
		dbPath = dbOverride
	}
	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(errOut, "open database: %v\n", err)
		return nil, 1
	}
	return st, 0
}

// promptPassword returns the --password flag value when flagSet is true; when
// fromStdin is true it reads one line from in without prompting; otherwise it
// prompts. On a terminal it uses term.ReadPassword (with a confirmation
// prompt when confirm is true); on a pipe it reads one line from in.
func promptPassword(in io.Reader, out io.Writer, flagValue string, flagSet, fromStdin, confirm bool) (string, error) {
	if flagSet && fromStdin {
		return "", errors.New("cannot use both --password and --password-stdin")
	}
	if flagSet {
		return flagValue, nil
	}
	if fromStdin {
		reader := bufio.NewReader(in)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(out, "Password: ")
		pw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return "", err
		}
		if confirm {
			fmt.Fprint(out, "Confirm password: ")
			pw2, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(out)
			if err != nil {
				return "", err
			}
			if string(pw) != string(pw2) {
				return "", errors.New("passwords do not match")
			}
		}
		return string(pw), nil
	}
	fmt.Fprint(out, "Password: ")
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// ---- user ----

func runUser(args []string, dbOverride string, in io.Reader, out, errOut io.Writer) int {
	if extraDB, extraSet, peeled, err := peelLeadingDB(args); err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	} else if extraSet {
		dbOverride = extraDB
		args = peeled
	}
	if len(args) == 0 {
		fmt.Fprint(errOut, usageText)
		return 2
	}
	ctx := context.Background()
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "add":
		dbPath := dbOverride
		var email, password string
		var passwordStdin bool
		pos, set, err := splitArgs(rest,
			map[string]*string{"db": &dbPath, "email": &email, "password": &password},
			map[string]*bool{"password-stdin": &passwordStdin})
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) != 1 {
			fmt.Fprintln(errOut, "usage: synccit user add <username> [--email <email>] [--password <pw> | --password-stdin] [--db <path>]")
			return 2
		}
		username := pos[0]
		var st *store.Store
		defer func() {
			if st != nil {
				st.Close()
			}
		}()
		if !set["password"] {
			if msg := auth.ValidateAccount(username, "placeholder", email); msg != "" {
				fmt.Fprintln(errOut, msg)
				return 1
			}
			var code int
			st, code = openStore(dbPath, errOut)
			if st == nil {
				return code
			}
			_, err := st.GetUserByUsername(ctx, username)
			if err == nil {
				fmt.Fprintln(errOut, "username already exists")
				return 1
			}
			if !errors.Is(err, store.ErrNotFound) {
				fmt.Fprintf(errOut, "lookup user: %v\n", err)
				return 1
			}
		}
		pw, err := promptPassword(in, errOut, password, set["password"], passwordStdin, true)
		if err != nil {
			fmt.Fprintf(errOut, "password: %v\n", err)
			return 1
		}
		if msg := auth.ValidateAccount(username, pw, email); msg != "" {
			fmt.Fprintln(errOut, msg)
			return 1
		}
		if st == nil {
			var code int
			st, code = openStore(dbPath, errOut)
			if st == nil {
				return code
			}
			_, err := st.GetUserByUsername(ctx, username)
			if err == nil {
				fmt.Fprintln(errOut, "username already exists")
				return 1
			}
			if !errors.Is(err, store.ErrNotFound) {
				fmt.Fprintf(errOut, "lookup user: %v\n", err)
				return 1
			}
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			fmt.Fprintf(errOut, "hash password: %v\n", err)
			return 1
		}
		id, err := st.CreateUser(ctx, username, hash, email, time.Now().Unix(), "cli", "")
		if err != nil {
			if store.IsUniqueViolation(err) {
				fmt.Fprintln(errOut, "username already exists")
			} else {
				fmt.Fprintf(errOut, "create user: %v\n", err)
			}
			return 1
		}
		fmt.Fprintf(out, "user %s created (id %d)\n", username, id)
		return 0

	case "list":
		dbPath := dbOverride
		pos, _, err := splitArgs(rest, map[string]*string{"db": &dbPath}, nil)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) != 0 {
			fmt.Fprintln(errOut, "usage: synccit user list [--db <path>]")
			return 2
		}
		st, code := openStore(dbPath, errOut)
		if st == nil {
			return code
		}
		defer st.Close()
		users, err := st.ListUsers(ctx)
		if err != nil {
			fmt.Fprintf(errOut, "list users: %v\n", err)
			return 1
		}
		for _, u := range users {
			fmt.Fprintf(out, "%d\t%s\t%s\t%s\n", u.ID, u.Username, u.Email,
				time.Unix(u.Created, 0).UTC().Format("2006-01-02 15:04:05"))
		}
		return 0

	case "passwd":
		dbPath := dbOverride
		var password string
		var passwordStdin bool
		pos, set, err := splitArgs(rest,
			map[string]*string{"db": &dbPath, "password": &password},
			map[string]*bool{"password-stdin": &passwordStdin})
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) != 1 {
			fmt.Fprintln(errOut, "usage: synccit user passwd <username> [--password <pw> | --password-stdin] [--db <path>]")
			return 2
		}
		username := pos[0]
		st, code := openStore(dbPath, errOut)
		if st == nil {
			return code
		}
		defer st.Close()
		u, err := st.GetUserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintln(errOut, "user not found")
			return 1
		}
		if err != nil {
			fmt.Fprintf(errOut, "lookup user: %v\n", err)
			return 1
		}
		pw, err := promptPassword(in, errOut, password, set["password"], passwordStdin, true)
		if err != nil {
			fmt.Fprintf(errOut, "password: %v\n", err)
			return 1
		}
		if msg := auth.ValidatePassword(pw); msg != "" {
			fmt.Fprintln(errOut, msg)
			return 1
		}
		hash, err := auth.HashPassword(pw)
		if err != nil {
			fmt.Fprintf(errOut, "hash password: %v\n", err)
			return 1
		}
		if err := st.UpdatePasswordAndRevokeLogins(ctx, u.ID, hash); err != nil {
			fmt.Fprintf(errOut, "update password: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "password updated for %s\n", username)
		return 0

	case "delete":
		dbPath := dbOverride
		pos, _, err := splitArgs(rest, map[string]*string{"db": &dbPath}, nil)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) != 1 {
			fmt.Fprintln(errOut, "usage: synccit user delete <username> [--db <path>]")
			return 2
		}
		username := pos[0]
		st, code := openStore(dbPath, errOut)
		if st == nil {
			return code
		}
		defer st.Close()
		u, err := st.GetUserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintln(errOut, "user not found")
			return 1
		}
		if err != nil {
			fmt.Fprintf(errOut, "lookup user: %v\n", err)
			return 1
		}
		if err := st.DeleteUserCascade(ctx, u.ID); err != nil {
			fmt.Fprintf(errOut, "delete user: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "user %s deleted\n", username)
		return 0
	}
	fmt.Fprintf(errOut, "unknown user subcommand: %s\n", sub)
	return 2
}

// ---- device ----

func runDevice(args []string, dbOverride string, out, errOut io.Writer) int {
	if extraDB, extraSet, peeled, err := peelLeadingDB(args); err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	} else if extraSet {
		dbOverride = extraDB
		args = peeled
	}
	if len(args) == 0 {
		fmt.Fprint(errOut, usageText)
		return 2
	}
	ctx := context.Background()
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "add":
		dbPath := dbOverride
		pos, _, err := splitArgs(rest, map[string]*string{"db": &dbPath}, nil)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) < 2 {
			fmt.Fprintln(errOut, `usage: synccit device add <username> "<device name>" [--db <path>]`)
			return 2
		}
		username := pos[0]
		deviceName := strings.Join(pos[1:], " ")
		st, code := openStore(dbPath, errOut)
		if st == nil {
			return code
		}
		defer st.Close()
		u, err := st.GetUserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintln(errOut, "user not found")
			return 1
		}
		if err != nil {
			fmt.Fprintf(errOut, "lookup user: %v\n", err)
			return 1
		}
		const maxAuthCodeAttempts = 5
		var codeVal string
		for attempt := 0; attempt < maxAuthCodeAttempts; attempt++ {
			codeVal, err = auth.GenerateAuthCode()
			if err != nil {
				fmt.Fprintf(errOut, "generate code: %v\n", err)
				return 1
			}
			err = st.InsertAuthCode(ctx, u.ID, u.Username, codeVal, deviceName, time.Now().Unix(), "cli")
			if err == nil {
				break
			}
			if !store.IsUniqueViolation(err) {
				fmt.Fprintf(errOut, "add device: %v\n", err)
				return 1
			}
		}
		if err != nil {
			fmt.Fprintf(errOut, "add device: failed to generate unique auth code after %d attempts\n", maxAuthCodeAttempts)
			return 1
		}
		fmt.Fprintf(out, "auth code for %s (%s): %s\n", username, deviceName, codeVal)
		return 0

	case "list":
		dbPath := dbOverride
		pos, _, err := splitArgs(rest, map[string]*string{"db": &dbPath}, nil)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) != 1 {
			fmt.Fprintln(errOut, "usage: synccit device list <username> [--db <path>]")
			return 2
		}
		username := pos[0]
		st, code := openStore(dbPath, errOut)
		if st == nil {
			return code
		}
		defer st.Close()
		if _, err := st.GetUserByUsername(ctx, username); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fmt.Fprintln(errOut, "user not found")
			} else {
				fmt.Fprintf(errOut, "lookup user: %v\n", err)
			}
			return 1
		}
		codes, err := st.ListAuthCodesByUsername(ctx, username)
		if err != nil {
			fmt.Fprintf(errOut, "list devices: %v\n", err)
			return 1
		}
		for _, c := range codes {
			fmt.Fprintf(out, "%s\t%s\t%s\t%s\n", c.AuthHash, c.Description,
				time.Unix(c.Created, 0).UTC().Format("2006-01-02 15:04:05"), c.CreatedBy)
		}
		return 0

	case "revoke":
		dbPath := dbOverride
		pos, _, err := splitArgs(rest, map[string]*string{"db": &dbPath}, nil)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		if len(pos) != 2 {
			fmt.Fprintln(errOut, "usage: synccit device revoke <username> <code> [--db <path>]")
			return 2
		}
		username, authCode := pos[0], pos[1]
		st, code := openStore(dbPath, errOut)
		if st == nil {
			return code
		}
		defer st.Close()
		u, err := st.GetUserByUsername(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintln(errOut, "user not found")
			return 1
		}
		if err != nil {
			fmt.Fprintf(errOut, "lookup user: %v\n", err)
			return 1
		}
		n, err := st.DeleteAuthCode(ctx, u.ID, u.Username, authCode)
		if err != nil {
			fmt.Fprintf(errOut, "revoke device: %v\n", err)
			return 1
		}
		if n == 0 {
			fmt.Fprintln(errOut, "auth code not found")
			return 1
		}
		fmt.Fprintf(out, "auth code %s for %s revoked\n", authCode, username)
		return 0
	}
	fmt.Fprintf(errOut, "unknown device subcommand: %s\n", sub)
	return 2
}
