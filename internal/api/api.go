// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

// Package api implements the synccit HTTP APIs: the sync API (/api.php), the
// account API (/account.php), and the apps API (/api/apps.php), wire-compatible
// with the original PHP implementation.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/xml"
	"errors"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rezhajulio/synccit-go/internal/auth"
	"github.com/rezhajulio/synccit-go/internal/store"
)

const (
	maxRequestBodyBytes   = 2 << 20 // 2 MiB
	maxLinksPerRequest    = 5000
	maxDevicesPerRequest  = 500
	maxDevLen             = 128
	maxDeviceLen          = 128
	maxLinkIDLen          = 64
	maxAuthCodeRetries    = 5
	activityTouchInterval = 3600 // seconds between activity timestamp writes
)

// Store is the persistence contract required by Server.
type Store interface {
	Ping(ctx context.Context) error
	GetUserByUsername(ctx context.Context, username string) (*store.User, error)
	CreateUser(ctx context.Context, username, passwordHash, email string, created int64, createdBy, lastIP string) (int64, error)
	UpdatePasswordHash(ctx context.Context, userID int64, hash string) error
	InsertAuthCode(ctx context.Context, userID int64, username, code, description string, created int64, createdBy string) error
	FindAuthCode(ctx context.Context, username, code string) (*store.AuthCode, error)
	ListAuthCodesByUserID(ctx context.Context, userID int64) ([]*store.AuthCode, error)
	DeleteAuthCodes(ctx context.Context, userID int64, username string, codes []string) (int64, error)
	RecordLogin(ctx context.Context, userID int64, token string, now int64, lastIP string) error
	FindLoginSession(ctx context.Context, username, token string) (*store.LoginSession, error)
	TouchAuthCodeUsage(ctx context.Context, authCodeID, userID, now int64, lastIP string) error
	TouchLoginUsage(ctx context.Context, loginID, userID, now int64, lastIP string) error
	TouchUserActivity(ctx context.Context, userID, now int64, lastIP string) error
	UpsertLinks(ctx context.Context, userID int64, dev, device string, updates []store.LinkUpdate, now int64) error
	ReadLinks(ctx context.Context, userID int64, ids []string) ([]*store.Link, error)
	HistoryLinks(ctx context.Context, userID, since, offset int64) ([]*store.Link, error)
	RecentLinks(ctx context.Context, userID int64) ([]*store.Link, error)
	ListApps(ctx context.Context, platform string) ([]*store.App, error)
}

var _ Store = (*store.Store)(nil)

// Output formats, mirroring the original type=json / type=xml / plain text.
type format int

const (
	formatJSON format = iota
	formatXML
	formatText
)

// Option configures optional Server dependencies.
type Option func(*Server)

// WithLogger sets the structured logger used by Server. A nil logger is ignored.
func WithLogger(l *slog.Logger) Option {
	return func(s *Server) {
		if l != nil {
			s.logger = l
		}
	}
}

// WithClock sets the clock function used by Server and its rate limiter.
// A nil function is ignored.
func WithClock(fn func() time.Time) Option {
	return func(s *Server) {
		if fn != nil {
			s.now = fn
			if s.authLimiter != nil {
				s.authLimiter.nowFunc = fn
				s.authLimiter.lastPrune = fn()
			}
		}
	}
}

// WithTrustedProxies configures proxy IP prefixes from which X-Forwarded-For
// and X-Real-IP headers are trusted when determining the client IP.
func WithTrustedProxies(prefixes []netip.Prefix) Option {
	return func(s *Server) {
		if len(prefixes) == 0 {
			s.trustedProxies = nil
			return
		}
		normalized := make([]netip.Prefix, 0, len(prefixes))
		for _, p := range prefixes {
			if !p.IsValid() {
				continue
			}
			addr := p.Addr().WithZone("")
			if addr.Is4In6() {
				if p.Bits() < 96 {
					continue
				}
				p = netip.PrefixFrom(addr.Unmap(), p.Bits()-96)
			} else {
				p = netip.PrefixFrom(addr, p.Bits())
			}
			normalized = append(normalized, p.Masked())
		}
		if len(normalized) == 0 {
			s.trustedProxies = nil
			return
		}
		s.trustedProxies = normalized
	}
}

// Server is the synccit API server.
type Server struct {
	store             Store
	allowRegistration bool
	logger            *slog.Logger
	now               func() time.Time
	pwSem             chan struct{}
	authLimiter       *rateLimiter
	trustedProxies    []netip.Prefix
}

// NewServer builds a Server over the given store.
func NewServer(st Store, allowRegistration bool, opts ...Option) *Server {
	semCap := max(2, min(4, runtime.NumCPU()))
	s := &Server{
		store:             st,
		allowRegistration: allowRegistration,
		logger:            slog.Default(),
		now:               time.Now,
		pwSem:             make(chan struct{}, semCap),
		authLimiter:       newRateLimiter(defaultAuthRateWindow),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Server) nowUnix() int64 {
	if s.now != nil {
		return s.now().Unix()
	}
	return time.Now().Unix()
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		h.Set("Access-Control-Expose-Headers", "X-API, X-Revision, X-Success, X-Error")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Handler returns the HTTP routing table: the original .php paths plus clean
// aliases handled identically.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /api.php", s.handleSync)
	mux.HandleFunc("POST /api", s.handleSync)
	mux.HandleFunc("POST /account.php", s.handleAccount)
	mux.HandleFunc("POST /account", s.handleAccount)
	mux.HandleFunc("POST /api/apps.php", s.handleApps)
	mux.HandleFunc("POST /apps", s.handleApps)
	return withCORS(mux)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.store.Ping(r.Context()); err != nil {
		s.logger.Error("health check failed", "op", "ping", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"error"}`))
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

// ---- shared request representation ----

type linkInput struct {
	ID              string
	CommentsPresent bool
	Comments        int64
	Both            bool
}

type requestData struct {
	Username string
	Auth     string
	Login    string
	Dev      string
	Mode     string
	Password string
	Email    string
	Device   string
	Time     int64
	Offset   int64
	Links    []linkInput
	Devices  []string // device auth codes referenced by id (account delete)
}

// flexInt accepts a JSON number or a numeric JSON string.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*f = 0
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		*f = flexInt(n)
		return nil
	}
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		*f = flexInt(v)
		return nil
	}
	var fl float64
	if err := json.Unmarshal(b, &fl); err == nil {
		*f = flexInt(fl)
		return nil
	}
	*f = 0
	return nil
}

// flexLink is one entry of a JSON `links` array.
type flexLink struct {
	input linkInput
}

func parseFlexBool(b []byte) bool {
	switch strings.TrimSpace(string(b)) {
	case "true", `"true"`, `"1"`, "1":
		return true
	}
	return false
}

func parseOptionalFlexInt(b []byte) (int64, bool) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return 0, false
	}
	if b[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return 0, false
		}
		v, err := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		return n, true
	}
	var fl float64
	if err := json.Unmarshal(b, &fl); err == nil && !math.IsNaN(fl) && !math.IsInf(fl, 0) && fl >= float64(math.MinInt64) && fl < float64(math.MaxInt64) {
		return int64(fl), true
	}
	return 0, false
}

func truncateBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (l *flexLink) UnmarshalJSON(b []byte) error {
	var raw map[string]jsontext.Value
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if v, ok := raw["id"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			l.input.ID = s
		} else {
			l.input.ID = strings.Trim(string(v), `"`)
		}
	}
	if v, ok := raw["comments"]; ok {
		if n, ok := parseOptionalFlexInt(v); ok {
			l.input.CommentsPresent = true
			l.input.Comments = n
		}
	}
	if v, ok := raw["both"]; ok {
		l.input.Both = parseFlexBool(v)
	}
	return nil
}

type deviceRef struct {
	ID string `json:"id"`
}

type jsonRequest struct {
	Username string      `json:"username"`
	Auth     string      `json:"auth"`
	Login    string      `json:"login"`
	Dev      *string     `json:"dev"`
	Mode     string      `json:"mode"`
	Password string      `json:"password"`
	Email    string      `json:"email"`
	Device   string      `json:"device"`
	Time     flexInt     `json:"time"`
	Offset   flexInt     `json:"offset"`
	Links    []flexLink  `json:"links"`
	Devices  []deviceRef `json:"devices"`
}

func (j *jsonRequest) toRequestData() *requestData {
	rd := &requestData{
		Username: j.Username,
		Auth:     j.Auth,
		Login:    j.Login,
		Dev:      "unknown",
		Mode:     j.Mode,
		Password: j.Password,
		Email:    j.Email,
		Device:   j.Device,
		Time:     int64(j.Time),
		Offset:   int64(j.Offset),
	}
	if j.Dev != nil {
		rd.Dev = truncateBytes(*j.Dev, maxDevLen)
	}
	for _, l := range j.Links {
		rd.Links = append(rd.Links, l.input)
	}
	for _, d := range j.Devices {
		rd.Devices = append(rd.Devices, d.ID)
	}
	return rd
}

type xmlLink struct {
	ID       string  `xml:"id"`
	Comments *string `xml:"comments"`
	Both     *string `xml:"both"`
}

type xmlDevice struct {
	ID string `xml:"id"`
}

type xmlRequest struct {
	XMLName  xml.Name    `xml:"synccit"`
	Username string      `xml:"username"`
	Auth     string      `xml:"auth"`
	Login    string      `xml:"login"`
	Dev      *string     `xml:"dev"`
	Mode     string      `xml:"mode"`
	Password string      `xml:"password"`
	Email    string      `xml:"email"`
	Device   string      `xml:"device"`
	Time     string      `xml:"time"`
	Offset   string      `xml:"offset"`
	Links    []xmlLink   `xml:"links>link"`
	Devices  []xmlDevice `xml:"devices>device"`
}

func (x *xmlRequest) toRequestData() *requestData {
	rd := &requestData{
		Username: x.Username,
		Auth:     x.Auth,
		Login:    x.Login,
		Dev:      "unknown",
		Mode:     x.Mode,
		Password: x.Password,
		Email:    x.Email,
		Device:   x.Device,
	}
	if x.Dev != nil {
		rd.Dev = truncateBytes(*x.Dev, maxDevLen)
	}
	rd.Time, _ = strconv.ParseInt(strings.TrimSpace(x.Time), 10, 64)
	rd.Offset, _ = strconv.ParseInt(strings.TrimSpace(x.Offset), 10, 64)
	for _, l := range x.Links {
		li := linkInput{ID: l.ID}
		if l.Comments != nil {
			if n, err := strconv.ParseInt(strings.TrimSpace(*l.Comments), 10, 64); err == nil {
				li.CommentsPresent = true
				li.Comments = n
			}
		}
		if l.Both != nil {
			v := strings.TrimSpace(*l.Both)
			li.Both = v == "true" || v == "1"
		}
		rd.Links = append(rd.Links, li)
	}
	for _, d := range x.Devices {
		rd.Devices = append(rd.Devices, d.ID)
	}
	return rd
}

// parseFormRequest caps the request body size and parses either
// multipart/form-data or application/x-www-form-urlencoded forms.
// Callers should defer the returned cleanup function to remove any temporary
// files created during multipart parsing.
func parseFormRequest(w http.ResponseWriter, r *http.Request) (cleanup func(), err error) {
	cleanup = func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mediaType, _, err := mime.ParseMediaType(ct); err == nil && mediaType == "multipart/form-data" {
			return cleanup, r.ParseMultipartForm(maxRequestBodyBytes)
		}
	}
	return cleanup, r.ParseForm()
}

func writeFormParseError(w http.ResponseWriter, f format, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeErrorStatus(w, http.StatusRequestEntityTooLarge, f, "request too large")
		return
	}
	writeErrorStatus(w, http.StatusBadRequest, f, "bad request")
}

// parseDataRequest parses a request carrying a POST form field `data`
// (JSON or XML). It reports false when an error response has already been
// written (or when there is no data field at all — the caller decides what
// that means). Callers should defer the returned cleanup function.
func parseDataRequest(w http.ResponseWriter, r *http.Request) (rd *requestData, f format, hasData bool, cleanup func(), ok bool) {
	cleanup, err := parseFormRequest(w, r)
	if err != nil {
		writeFormParseError(w, formatText, err)
		return nil, formatText, false, cleanup, false
	}
	_, hasData = r.PostForm["data"]
	if !hasData {
		return nil, formatText, false, cleanup, true
	}
	data := strings.TrimPrefix(r.PostForm.Get("data"), "\xef\xbb\xbf")
	trimmed := strings.TrimSpace(data)
	if strings.HasPrefix(trimmed, "<?xml") || strings.EqualFold(r.Form.Get("type"), "xml") {
		f = formatXML
		var xr xmlRequest
		if err := xml.Unmarshal([]byte(trimmed), &xr); err != nil {
			writeError(w, formatXML, "xml error")
			return nil, f, true, cleanup, false
		}
		return xr.toRequestData(), f, true, cleanup, true
	}
	f = formatJSON
	var jr jsonRequest
	if err := json.Unmarshal([]byte(data), &jr); err != nil {
		// The original prints "json error ".json_last_error(); 4 is PHP's
		// JSON_ERROR_SYNTAX.
		writeError(w, formatJSON, "json error 4")
		return nil, f, true, cleanup, false
	}
	return jr.toRequestData(), f, true, cleanup, true
}

// ---- response writers (match the original xerror/xsuccess/xdevice/xlogin) ----

func marshalJSON(v any) string {
	// v2: no Encoder type in this package (it lives in jsontext) and
	// Marshal adds no trailing newline, so no TrimSuffix needed.
	// EscapeForHTML(false) preserves the v1 SetEscapeHTML(false) behaviour.
	b, err := json.Marshal(v, jsontext.EscapeForHTML(false))
	if err != nil {
		b, _ = json.Marshal(v, jsontext.EscapeForHTML(false), jsontext.AllowInvalidUTF8(true))
	}
	return string(b)
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func xmlDoc(inner string) string {
	return `<?xml version="1.0"?>` + "\n" + inner
}

func writeError(w http.ResponseWriter, f format, msg string) {
	writeErrorStatus(w, http.StatusOK, f, msg)
}

func writeErrorStatus(w http.ResponseWriter, status int, f format, msg string) {
	w.Header().Set("X-Error", msg)
	var body []byte
	switch f {
	case formatJSON:
		w.Header().Set("Content-Type", "application/json")
		body = []byte(marshalJSON(map[string]string{"error": msg}))
	case formatXML:
		w.Header().Set("Content-Type", "application/rss+xml")
		body = []byte(xmlDoc(`<synccit><error>` + xmlEscape(msg) + `</error></synccit>`))
	default:
		body = []byte("error: " + msg)
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	_, _ = w.Write(body)
}

func writeSuccess(w http.ResponseWriter, f format, msg string) {
	w.Header().Set("X-Success", msg)
	switch f {
	case formatJSON:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(marshalJSON(map[string]string{"success": msg})))
	case formatXML:
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(xmlDoc(`<synccit><success>` + xmlEscape(msg) + `</success></synccit>`)))
	default:
		_, _ = w.Write([]byte("success: " + msg))
	}
}

func writeDevice(w http.ResponseWriter, f format, device, code string) {
	w.Header().Set("X-Success", "device key added")
	switch f {
	case formatJSON:
		w.Header().Set("Content-Type", "application/json")
		body := marshalJSON(struct {
			Success string `json:"success"`
			Device  string `json:"device"`
			Auth    string `json:"auth"`
		}{"device key added", device, code})
		_, _ = w.Write([]byte(body))
	case formatXML:
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(xmlDoc(`<synccit><success>device key added</success><device>` +
			xmlEscape(device) + `</device><auth>` + xmlEscape(code) + `</auth></synccit>`)))
	default:
		_, _ = w.Write([]byte("auth: " + code))
	}
}

func writeLogin(w http.ResponseWriter, f format, token string) {
	w.Header().Set("X-Success", "login hash added")
	switch f {
	case formatJSON:
		w.Header().Set("Content-Type", "application/json")
		body := marshalJSON(struct {
			Success string `json:"success"`
			Login   string `json:"login"`
		}{"login hash added", token})
		_, _ = w.Write([]byte(body))
	case formatXML:
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(xmlDoc(`<synccit><success>login hash added</success><login>` +
			xmlEscape(token) + `</login></synccit>`)))
	}
}

// ---- shared helpers ----

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	rawHost := remoteIP(r)
	peerAddr, err := netip.ParseAddr(rawHost)
	if err != nil {
		return rawHost
	}
	peerAddr = peerAddr.WithZone("").Unmap()
	if len(s.trustedProxies) == 0 || !s.isTrustedProxy(peerAddr) {
		return peerAddr.String()
	}

	var tokens []string
	for _, hv := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(hv, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			tokens = append(tokens, part)
		}
	}
	if len(tokens) > 0 {
		for i := len(tokens) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(tokens[i])
			if err != nil {
				return peerAddr.String()
			}
			addr = addr.WithZone("").Unmap()
			if !s.isTrustedProxy(addr) {
				return addr.String()
			}
		}
		return peerAddr.String()
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.WithZone("").Unmap().String()
		}
	}

	return peerAddr.String()
}

func (s *Server) acquirePWSem(ctx context.Context) bool {
	if s.pwSem == nil {
		return true
	}
	select {
	case s.pwSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) releasePWSem() {
	if s.pwSem != nil {
		<-s.pwSem
	}
}

func hashRateLimitUser(username string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(username)))
	return hex.EncodeToString(sum[:16])
}

func (s *Server) authChecks(r *http.Request, username string) [2]rateCheck {
	ip := s.clientIP(r)
	return [2]rateCheck{
		{key: "ipuser:" + ip + "\x00" + hashRateLimitUser(username), limit: defaultAuthIPUserLimit},
		{key: "ip:" + ip, limit: defaultAuthIPLimit},
	}
}

func (s *Server) authRateLimited(r *http.Request, username string) (bool, time.Duration) {
	if s.authLimiter == nil {
		return false, 0
	}
	checks := s.authChecks(r, username)
	return s.authLimiter.peekLimited(checks[:]...)
}

func (s *Server) reserveAuthAttempt(r *http.Request, username string) (refund func(), ok bool, retryAfter time.Duration) {
	if s.authLimiter == nil {
		return func() {}, true, 0
	}
	checks := s.authChecks(r, username)
	return s.authLimiter.reserve(checks[:]...)
}

func writeTooManyRequests(w http.ResponseWriter, f format, retryAfter time.Duration) {
	secs := max(1, int(math.Ceil(retryAfter.Seconds())))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErrorStatus(w, http.StatusTooManyRequests, f, "too many requests")
}

// verifyPasswordRateLimited acquires pwSem before atomically reserving a
// rate-limit slot, so bursts of valid concurrent logins (capped at pwSem
// concurrency) never trigger spurious 429s, while wrong-password bursts are
// still strictly capped at the rate limit. On a successful legacy PBKDF2 match,
// the row is transparently rehashed to argon2id.
func (s *Server) verifyPasswordRateLimited(r *http.Request, u *store.User, username, password string) (matched, limited bool, retryAfter time.Duration, canceled bool) {
	if !s.acquirePWSem(r.Context()) {
		return false, false, 0, true
	}
	defer s.releasePWSem()

	refund, ok, retry := s.reserveAuthAttempt(r, username)
	if !ok {
		return false, true, retry, false
	}
	okMatch, legacy := auth.VerifyPassword(password, u.PasswordHash)
	if okMatch {
		refund()
		if legacy {
			if h, err := auth.HashPassword(password); err == nil {
				if err := s.store.UpdatePasswordHash(r.Context(), u.ID, h); err != nil {
					s.logger.Warn("update password hash failed", "op", "UpdatePasswordHash", "err", err)
				}
			} else {
				s.logger.Warn("rehash legacy password failed", "op", "HashPassword", "err", err)
			}
		}
		return true, false, 0, false
	}
	return false, false, 0, false
}

func (s *Server) hashPassword(ctx context.Context, password string) (string, error) {
	if !s.acquirePWSem(ctx) {
		return "", ctx.Err()
	}
	defer s.releasePWSem()
	return auth.HashPassword(password)
}

func (s *Server) writeStoreError(w http.ResponseWriter, f format, msg, op string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		writeErrorStatus(w, http.StatusServiceUnavailable, f, "request canceled")
		return
	}
	s.logger.Error(msg, "op", op, "err", err)
	writeError(w, f, "database error")
}

// createAccount implements the shared create mode of both APIs, including
// the registration gate. It always writes a response.
func (s *Server) createAccount(w http.ResponseWriter, r *http.Request, req *requestData, f format) {
	if !s.allowRegistration {
		writeError(w, f, "registration disabled")
		return
	}
	if msg := auth.ValidateAccount(req.Username, req.Password, req.Email); msg != "" {
		writeError(w, f, msg)
		return
	}
	ip := s.clientIP(r)
	refundReg := func() {}
	if s.authLimiter != nil {
		regKey := "reg:" + ip
		var ok bool
		var retryAfter time.Duration
		refundReg, ok, retryAfter = s.authLimiter.reserve(rateCheck{key: regKey, limit: defaultRegIPLimit})
		if !ok {
			writeTooManyRequests(w, f, retryAfter)
			return
		}
	}
	hash, err := s.hashPassword(r.Context(), req.Password)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			refundReg()
			writeErrorStatus(w, http.StatusServiceUnavailable, f, "request canceled")
			return
		}
		s.logger.Error("hash password failed", "op", "HashPassword", "err", err)
		writeError(w, f, "database error")
		return
	}
	_, err = s.store.CreateUser(r.Context(), req.Username, hash, req.Email, s.nowUnix(), req.Dev, ip)
	if err != nil {
		if store.IsUniqueViolation(err) {
			writeError(w, f, "username already exists")
		} else {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				refundReg()
			}
			s.writeStoreError(w, f, "create user failed", "CreateUser", err)
		}
		return
	}
	writeSuccess(w, f, "account created")
}

// addAuthCode generates and stores a device auth code for a user, retrying on
// unique-key collisions.
func (s *Server) addAuthCode(ctx context.Context, userID int64, username, device, dev string) (string, error) {
	var lastErr error
	for range maxAuthCodeRetries {
		code, err := auth.GenerateAuthCode()
		if err != nil {
			return "", err
		}
		err = s.store.InsertAuthCode(ctx, userID, username, code, device, s.nowUnix(), dev)
		if err == nil {
			return code, nil
		}
		if !store.IsUniqueViolation(err) {
			return "", err
		}
		lastErr = err
	}
	return "", lastErr
}
