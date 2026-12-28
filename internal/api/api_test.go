// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/rezhajulio/synccit-go/internal/auth"
	"github.com/rezhajulio/synccit-go/internal/store"
)

func newTestHandler(t testing.TB, allowRegistration bool) (*store.Store, http.Handler) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, NewServer(st, allowRegistration).Handler()
}

func createUser(t testing.TB, st *store.Store, username, password string) int64 {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateUser(context.Background(), username, hash, "", 1000, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// createFastUser creates a user with a valid low-cost argon2id hash so tests
// that execute dozens of real password verifications stay fast under -race.
func createFastUser(t testing.TB, st *store.Store, username, password string) int64 {
	t.Helper()
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte(password), salt, 1, 64, 1, 32)
	hash := fmt.Sprintf("$argon2id$v=%d$m=64,t=1,p=1$%s$%s",
		argon2.Version,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
	id, err := st.CreateUser(context.Background(), username, hash, "", 1000, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func post(t testing.TB, h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func postJSON(t testing.TB, h http.Handler, path, payload string) *httptest.ResponseRecorder {
	t.Helper()
	return post(t, h, path, url.Values{"data": {payload}, "type": {"json"}})
}

func postJSONFromIP(t testing.TB, h http.Handler, path, remoteAddr, payload string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"data": {payload}, "type": {"json"}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type errResp struct {
	Error   string `json:"error"`
	Success string `json:"success"`
	Device  string `json:"device"`
	Auth    string `json:"auth"`
	Login   string `json:"login"`
}

func decodeResp(t *testing.T, rec *httptest.ResponseRecorder) errResp {
	t.Helper()
	var r errResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return r
}

type readItem struct {
	ID           string `json:"id"`
	LastVisit    string `json:"lastvisit"`
	Comments     string `json:"comments"`
	CommentVisit string `json:"commentvisit"`
	Type         string `json:"type"`
}

func decodeRead(t *testing.T, rec *httptest.ResponseRecorder) []readItem {
	t.Helper()
	var items []readItem
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode read %q: %v", rec.Body.String(), err)
	}
	return items
}

// The README scenario: 111111 plain, 222222 comments-only (132), 333333 both
// (313 comments + link), 444444 plain. Reading them plus unknown 555555
// returns the four with the right per-field state.
func TestSyncUpdateReadJSON(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	if err := st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "test device", 1000, "test"); err != nil {
		t.Fatal(err)
	}

	update := `{"username":"james","auth":"9m89x0","dev":"synccit json","mode":"update","links":[
		{"id":"111111"},
		{"id":"222222","comments":"132"},
		{"id":"333333","comments":313,"both":true},
		{"id":"444444"}
	]}`
	rec := postJSON(t, h, "/api.php", update)
	if got := decodeResp(t, rec); got.Success != "4 links updated" {
		t.Fatalf("update success = %q, body %s", got.Success, rec.Body.String())
	}
	if rec.Header().Get("X-API") != "1" || rec.Header().Get("X-Revision") != "12" {
		t.Fatalf("version headers = %q / %q", rec.Header().Get("X-API"), rec.Header().Get("X-Revision"))
	}
	if rec.Header().Get("X-Success") != "4 links updated" {
		t.Fatalf("X-Success = %q", rec.Header().Get("X-Success"))
	}

	read := `{"username":"james","auth":"9m89x0","dev":"synccit json","mode":"read","links":[
		{"id":"111111"},{"id":"222222"},{"id":"333333"},{"id":"444444"},{"id":"555555"}
	]}`
	items := decodeRead(t, postJSON(t, h, "/api.php", read))
	if len(items) != 4 {
		t.Fatalf("read returned %d items, want 4: %+v", len(items), items)
	}
	byID := map[string]readItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if it := byID["111111"]; it.LastVisit == "0" || it.LastVisit == "" || it.Comments != "0" || it.CommentVisit != "0" {
		t.Errorf("111111 (plain) wrong: %+v", it)
	}
	if it := byID["222222"]; it.LastVisit != "0" || it.Comments != "132" || it.CommentVisit == "0" {
		t.Errorf("222222 (comments-only) wrong: %+v", it)
	}
	if it := byID["333333"]; it.LastVisit == "0" || it.Comments != "313" || it.CommentVisit == "0" {
		t.Errorf("333333 (both) wrong: %+v", it)
	}
	if it := byID["444444"]; it.LastVisit == "0" || it.Comments != "0" || it.CommentVisit != "0" {
		t.Errorf("444444 (plain) wrong: %+v", it)
	}

	// Read of a never-touched link returns [].
	rec = postJSON(t, h, "/api", `{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"999999"}]}`)
	if rec.Body.String() != "[]" {
		t.Fatalf("unknown read = %q, want []", rec.Body.String())
	}
	// Read with no links is an error.
	rec = postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"read","links":[]}`)
	if got := decodeResp(t, rec); got.Error != "no links requested" {
		t.Fatalf("empty read error = %q", got.Error)
	}
	// Bad auth.
	rec = postJSON(t, h, "/api.php", `{"username":"james","auth":"zzzzzz","mode":"read","links":[{"id":"111111"}]}`)
	if got := decodeResp(t, rec); got.Error != "not authorized" {
		t.Fatalf("bad auth error = %q", got.Error)
	}
	if rec.Header().Get("X-Error") != "not authorized" {
		t.Fatalf("X-Error = %q", rec.Header().Get("X-Error"))
	}

	// History: all four, paging by offset, filtered by time.
	hist := decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"history","time":0,"offset":0}`))
	if len(hist) != 4 {
		t.Fatalf("history = %d items, want 4", len(hist))
	}
	page := decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"history","time":0,"offset":3}`))
	if len(page) != 1 {
		t.Fatalf("history offset 3 = %d items, want 1", len(page))
	}
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"history","time":9999999999,"offset":0}`)
	if rec.Body.String() != "[]" {
		t.Fatalf("history future = %q, want []", rec.Body.String())
	}
}

func TestCreateGatingAndValidation(t *testing.T) {
	// Registration locked by default.
	_, h := newTestHandler(t, false)
	rec := postJSON(t, h, "/api.php",
		`{"username":"newuser","password":"thebestpasswordever","dev":"demo","email":"n@x.com","mode":"create"}`)
	if got := decodeResp(t, rec); got.Error != "registration disabled" {
		t.Fatalf("locked create = %q, want 'registration disabled'", got.Error)
	}

	// Registration open.
	st, h2 := newTestHandler(t, true)
	rec = postJSON(t, h2, "/api.php",
		`{"username":"newuser","password":"thebestpasswordever","dev":"demo","email":"n@x.com","mode":"create"}`)
	if got := decodeResp(t, rec); got.Success != "account created" {
		t.Fatalf("create = %+v", got)
	}
	rec = postJSON(t, h2, "/api.php",
		`{"username":"newuser","password":"thebestpasswordever","mode":"create"}`)
	if got := decodeResp(t, rec); got.Error != "username already exists" {
		t.Fatalf("duplicate = %q", got.Error)
	}
	cases := []struct{ payload, want string }{
		{`{"username":"ab","password":"longenough","mode":"create"}`, "username needs to be at least 3 characters long"},
		{`{"username":"validname","password":"short","mode":"create"}`, "password needs to be at least 6 characters long"},
		{`{"username":"validname","password":"longenough","email":"nope","mode":"create"}`, "email not valid"},
		{`{"username":"bad name","password":"longenough","mode":"create"}`, "username must consist of letters, numbers, or underscores"},
	}
	for _, c := range cases {
		rec = postJSON(t, h2, "/api.php", c.payload)
		if got := decodeResp(t, rec); got.Error != c.want {
			t.Errorf("payload %s: error = %q, want %q", c.payload, got.Error, c.want)
		}
	}

	// The created account can immediately sync using its password as auth
	// (the checkAuth password fallback).
	u, err := st.GetUserByUsername(context.Background(), "newuser")
	if err != nil {
		t.Fatal(err)
	}
	if u.CreatedBy != "demo" {
		t.Errorf("createdby = %q, want demo", u.CreatedBy)
	}
	rec = postJSON(t, h2, "/api.php",
		`{"username":"newuser","auth":"thebestpasswordever","mode":"update","links":[{"id":"abc123"}]}`)
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("password-fallback update = %+v", got)
	}
}

func TestAddAuthFlow(t *testing.T) {
	st, h := newTestHandler(t, false)
	createUser(t, st, "james", "password123")

	rec := postJSON(t, h, "/api.php",
		`{"username":"nosuch","password":"password123","device":"phone","mode":"addauth"}`)
	if got := decodeResp(t, rec); got.Error != "user not found" {
		t.Fatalf("unknown user addauth = %q", got.Error)
	}
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","password":"wrong-password","device":"phone","mode":"addauth"}`)
	if got := decodeResp(t, rec); got.Error != "username or password incorrect" {
		t.Fatalf("wrong pw addauth = %q", got.Error)
	}
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","password":"password123","device":"my phone","dev":"test","mode":"addauth"}`)
	got := decodeResp(t, rec)
	if got.Success != "device key added" || got.Device != "my phone" || len(got.Auth) != 6 {
		t.Fatalf("addauth = %+v", got)
	}
	if rec.Header().Get("X-Success") != "device key added" {
		t.Fatalf("X-Success = %q", rec.Header().Get("X-Success"))
	}
	// The minted code works for update + read.
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","auth":"`+got.Auth+`","mode":"update","links":[{"id":"xyz789"}]}`)
	if r := decodeResp(t, rec); r.Success != "1 links updated" {
		t.Fatalf("update with new code = %+v", r)
	}
	items := decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"`+got.Auth+`","mode":"read","links":[{"id":"xyz789"}]}`))
	if len(items) != 1 || items[0].ID != "xyz789" {
		t.Fatalf("read with new code = %+v", items)
	}
}

func TestPlaintextRoundTrip(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")

	rec := post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"},
		"links": {"111111,222222"}, "comments": {"222222:42"}, "dev": {"userscript"},
	})
	if rec.Body.String() != "success: 2 links updated" {
		t.Fatalf("plaintext update = %q", rec.Body.String())
	}
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"read"},
		"links": {"111111,222222"},
	})
	body := rec.Body.String()
	if !strings.Contains(body, "111111:") || !strings.Contains(body, ";0:0,\n") {
		t.Fatalf("plaintext read missing 111111 row: %q", body)
	}
	if !strings.Contains(body, "222222:") || !strings.Contains(body, ";42:") {
		t.Fatalf("plaintext read missing 222222 comment count: %q", body)
	}
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"badbad"}, "mode": {"read"}, "links": {"111111"},
	})
	if rec.Body.String() != "error: not authorized" {
		t.Fatalf("plaintext bad auth = %q", rec.Body.String())
	}
	rec = post(t, h, "/api.php", url.Values{"something": {"else"}})
	if rec.Body.String() != "error: no post data" {
		t.Fatalf("plaintext no data = %q", rec.Body.String())
	}
}

func TestXMLRoundTrip(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")

	updateXML := `<?xml version="1.0"?>
<synccit><username>james</username><auth>9m89x0</auth><dev>synccit xml</dev><mode>update</mode>
<links><link><id>777777</id><comments>55</comments><both>true</both></link><link><id>888888</id></link></links></synccit>`
	rec := post(t, h, "/api.php", url.Values{"data": {updateXML}, "type": {"xml"}})
	if ct := rec.Header().Get("Content-Type"); ct != "application/rss+xml" {
		t.Fatalf("xml content type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "<success>2 links updated</success>") {
		t.Fatalf("xml update = %q", rec.Body.String())
	}

	readXML := `<?xml version="1.0"?>
<synccit><username>james</username><auth>9m89x0</auth><mode>read</mode>
<links><link><id>777777</id></link><link><id>888888</id></link></links></synccit>`
	rec = post(t, h, "/api.php", url.Values{"data": {readXML}, "type": {"xml"}})
	body := rec.Body.String()
	if !strings.Contains(body, "<id>777777</id>") || !strings.Contains(body, "<comments>55</comments>") {
		t.Fatalf("xml read = %q", body)
	}
	// XML detection by payload prefix, no type field.
	rec = post(t, h, "/api.php", url.Values{"data": {readXML}})
	if !strings.Contains(rec.Body.String(), "<id>777777</id>") {
		t.Fatalf("xml sniff read = %q", rec.Body.String())
	}
	// Malformed inputs.
	rec = post(t, h, "/api.php", url.Values{"data": {"{not json"}, "type": {"json"}})
	if !strings.Contains(rec.Body.String(), "json error") {
		t.Fatalf("malformed json = %q", rec.Body.String())
	}
	rec = post(t, h, "/api.php", url.Values{"data": {"<?xml version=\"1.0\"?><synccit><unclosed>"}, "type": {"xml"}})
	if !strings.Contains(rec.Body.String(), "<error>xml error</error>") {
		t.Fatalf("malformed xml = %q", rec.Body.String())
	}
}

func TestAccountAPI(t *testing.T) {
	st, h := newTestHandler(t, false)
	createUser(t, st, "james", "password123")

	// No data at all -> plain "error: no post data".
	rec := post(t, h, "/account.php", url.Values{})
	if rec.Body.String() != "error: no post data" {
		t.Fatalf("account no data = %q", rec.Body.String())
	}
	// Login failures.
	rec = postJSON(t, h, "/account.php", `{"username":"ghost","password":"password123","mode":"login"}`)
	if got := decodeResp(t, rec); got.Error != "user not found" {
		t.Fatalf("login ghost = %q", got.Error)
	}
	rec = postJSON(t, h, "/account.php", `{"username":"james","password":"nope-nope","mode":"login"}`)
	if got := decodeResp(t, rec); got.Error != "username or password incorrect" {
		t.Fatalf("login wrong pw = %q", got.Error)
	}
	// Login success.
	rec = postJSON(t, h, "/account.php", `{"username":"james","password":"password123","dev":"acct test","mode":"login"}`)
	got := decodeResp(t, rec)
	if got.Success != "login hash added" || len(got.Login) != 64 {
		t.Fatalf("login = %+v", got)
	}
	if rec.Header().Get("X-Revision") != "1" {
		t.Fatalf("account X-Revision = %q", rec.Header().Get("X-Revision"))
	}
	token := got.Login

	// Devices starts empty.
	rec = postJSON(t, h, "/account.php", `{"username":"james","login":"`+token+`","mode":"devices"}`)
	if rec.Body.String() != "[]" {
		t.Fatalf("devices empty = %q", rec.Body.String())
	}
	// Bad token.
	rec = postJSON(t, h, "/account.php", `{"username":"james","login":"deadbeef","mode":"devices"}`)
	if got := decodeResp(t, rec); got.Error != "not authorized" {
		t.Fatalf("bad token = %q", got.Error)
	}
	// addauth via token (no password).
	rec = postJSON(t, h, "/account",
		`{"username":"james","login":"`+token+`","device":"phone","dev":"acct test","mode":"addauth"}`)
	got = decodeResp(t, rec)
	if got.Success != "device key added" || len(got.Auth) != 6 {
		t.Fatalf("account addauth = %+v", got)
	}
	code := got.Auth

	// Devices lists the new code with createdby.
	rec = postJSON(t, h, "/account.php", `{"username":"james","login":"`+token+`","mode":"devices"}`)
	var devices []struct {
		Auth      string `json:"auth"`
		Device    string `json:"device"`
		Created   string `json:"created"`
		CreatedBy string `json:"createdby"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &devices); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Auth != code || devices[0].Device != "phone" || devices[0].CreatedBy != "acct test" {
		t.Fatalf("devices = %+v", devices)
	}

	// Use the device code on the sync API, then account history shows it
	// with "type":"link".
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","auth":"`+code+`","mode":"update","links":[{"id":"hist01"}]}`)
	if r := decodeResp(t, rec); r.Success != "1 links updated" {
		t.Fatalf("sync update = %+v", r)
	}
	items := decodeRead(t, postJSON(t, h, "/account.php",
		`{"username":"james","login":"`+token+`","mode":"history"}`))
	if len(items) != 1 || items[0].ID != "hist01" || items[0].Type != "link" {
		t.Fatalf("account history = %+v", items)
	}

	// Delete the device; the original answers "N links updated".
	rec = postJSON(t, h, "/account.php",
		`{"username":"james","login":"`+token+`","mode":"delete","devices":[{"id":"`+code+`"}]}`)
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("account delete = %+v", got)
	}
	rec = postJSON(t, h, "/account.php", `{"username":"james","login":"`+token+`","mode":"devices"}`)
	if rec.Body.String() != "[]" {
		t.Fatalf("devices after delete = %q", rec.Body.String())
	}
}

func TestAppsAPI(t *testing.T) {
	st, h := newTestHandler(t, false)
	rec := post(t, h, "/api/apps.php", url.Values{})
	if rec.Body.String() != "[]" {
		t.Fatalf("apps empty = %q", rec.Body.String())
	}
	_ = st.InsertApp(context.Background(), "Android App", "for android", "https://example.com/android", "android")
	_ = st.InsertApp(context.Background(), "iOS App", "for ios", "https://example.com/ios", "ios")

	rec = post(t, h, "/apps", url.Values{})
	var all []appJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &all); err != nil || len(all) != 2 {
		t.Fatalf("apps all = %q err %v", rec.Body.String(), err)
	}
	rec = post(t, h, "/api/apps.php", url.Values{"data": {`{"platform":"android"}`}})
	var filtered []appJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil || len(filtered) != 1 || filtered[0].Name != "Android App" {
		t.Fatalf("apps android = %q err %v", rec.Body.String(), err)
	}
	rec = post(t, h, "/api/apps.php", url.Values{"data": {`{"platform":"all"}`}})
	if err := json.Unmarshal(rec.Body.Bytes(), &all); err != nil || len(all) != 2 {
		t.Fatalf("apps platform=all = %q", rec.Body.String())
	}
}

// Legacy users (PBKDF2-SHA512 rows in the imported format) can still log in
// everywhere a password is checked, and get transparently rehashed to
// argon2id. Vector cross-checked against the original PHP algorithm (see
// internal/auth tests).
const (
	legacyPassword = "correct horse battery staple"
	legacyStored   = "pbkdf2-sha512$10000$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==$3HNFH3QN9wFnS/SoYG7erPNKNHDDe3MAH6wNrnE/EuTdtP1vj5h8NzHesw0gq+SkfcutP1g6HapkbDhZC901dA=="
)

func createLegacyUser(t *testing.T, st *store.Store, username string) {
	t.Helper()
	if _, err := st.CreateUser(context.Background(), username, legacyStored, "", 1000, "import", ""); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyPasswordUpgrade(t *testing.T) {
	st, h := newTestHandler(t, false)

	// Path 1: sync addauth with the legacy password.
	createLegacyUser(t, st, "legacy1")
	rec := postJSON(t, h, "/api.php",
		`{"username":"legacy1","password":"`+legacyPassword+`","device":"phone","mode":"addauth"}`)
	if got := decodeResp(t, rec); got.Success != "device key added" {
		t.Fatalf("legacy addauth = %+v (body %s)", got, rec.Body.String())
	}
	u, err := st.GetUserByUsername(context.Background(), "legacy1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
		t.Fatalf("hash not upgraded after addauth: %q", u.PasswordHash[:20])
	}

	// Path 2: password as auth (checkAuth fallback) on update.
	createLegacyUser(t, st, "legacy2")
	rec = postJSON(t, h, "/api.php",
		`{"username":"legacy2","auth":"`+legacyPassword+`","mode":"update","links":[{"id":"leg001"}]}`)
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("legacy fallback update = %+v", got)
	}
	u, _ = st.GetUserByUsername(context.Background(), "legacy2")
	if !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
		t.Fatalf("hash not upgraded after fallback auth")
	}

	// Path 3: account login.
	createLegacyUser(t, st, "legacy3")
	rec = postJSON(t, h, "/account.php",
		`{"username":"legacy3","password":"`+legacyPassword+`","mode":"login"}`)
	if got := decodeResp(t, rec); got.Success != "login hash added" {
		t.Fatalf("legacy account login = %+v", got)
	}
	u, _ = st.GetUserByUsername(context.Background(), "legacy3")
	if !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
		t.Fatalf("hash not upgraded after account login")
	}

	// Wrong legacy password is still rejected.
	createLegacyUser(t, st, "legacy4")
	rec = postJSON(t, h, "/account.php",
		`{"username":"legacy4","password":"wrong password","mode":"login"}`)
	if got := decodeResp(t, rec); got.Error != "username or password incorrect" {
		t.Fatalf("legacy wrong pw = %+v", got)
	}
}

func TestDuplicateLinksKeepMaxCommentCount(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	if err := st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test"); err != nil {
		t.Fatal(err)
	}

	// Deterministic insertion order + max CommentCount in buildUpdates.
	batch := buildUpdates([]linkInput{
		{ID: "dup001", CommentsPresent: true, Comments: 150},
		{ID: "dup002", CommentsPresent: true, Comments: 50},
		{ID: "dup001", CommentsPresent: true, Comments: 40},
		{ID: "dup002", CommentsPresent: true, Comments: 200},
	})
	sl := batch.slice()
	if len(sl) != 2 || sl[0].LinkID != "dup001" || sl[0].CommentCount != 150 || sl[1].LinkID != "dup002" || sl[1].CommentCount != 200 {
		t.Fatalf("buildUpdates = %+v, want dup001=150, dup002=200 in insertion order", sl)
	}

	// JSON endpoint: higher count followed by lower count keeps higher count.
	rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"update","links":[
		{"id":"dup101","comments":150},
		{"id":"dup101","comments":42},
		{"id":"dup102","comments":10},
		{"id":"dup102","comments":99}
	]}`)
	if got := decodeResp(t, rec); got.Success != "2 links updated" {
		t.Fatalf("json duplicate update = %+v", got)
	}
	items := decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"dup101"},{"id":"dup102"}]}`))
	byID := map[string]readItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if byID["dup101"].Comments != "150" || byID["dup102"].Comments != "99" {
		t.Fatalf("json duplicate read = %+v, want dup101=150 dup102=99", byID)
	}

	// Plaintext endpoint: higher count followed by lower count keeps higher count.
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"},
		"comments": {"dup201:300,dup201:12,dup202:5,dup202:77"},
	})
	if rec.Body.String() != "success: 2 links updated" {
		t.Fatalf("plaintext duplicate update = %q", rec.Body.String())
	}
	items = decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"dup201"},{"id":"dup202"}]}`))
	byID = map[string]readItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if byID["dup201"].Comments != "300" || byID["dup202"].Comments != "77" {
		t.Fatalf("plaintext duplicate read = %+v, want dup201=300 dup202=77", byID)
	}
}

func TestEmptyAndNonNumericComments(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")

	// JSON: empty/whitespace/non-numeric/null/bool/-1 must NOT set lastcommenttime;
	// explicit 0 MUST set lastcommenttime.
	rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"update","links":[
		{"id":"jsn001","comments":""},
		{"id":"jsn002","comments":"abc"},
		{"id":"jsn003","comments":"   "},
		{"id":"jsn004","comments":null},
		{"id":"jsn005","comments":true},
		{"id":"jsn006","comments":"-1"},
		{"id":"jsn007","comments":0}
	]}`)
	if got := decodeResp(t, rec); got.Success != "7 links updated" {
		t.Fatalf("json update = %+v", got)
	}
	items := decodeRead(t, postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"read","links":[
		{"id":"jsn001"},{"id":"jsn002"},{"id":"jsn003"},{"id":"jsn004"},{"id":"jsn005"},{"id":"jsn006"},{"id":"jsn007"}
	]}`))
	byID := map[string]readItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	for _, id := range []string{"jsn001", "jsn002", "jsn003", "jsn004", "jsn005", "jsn006"} {
		it := byID[id]
		if it.LastVisit == "0" || it.Comments != "0" || it.CommentVisit != "0" {
			t.Errorf("JSON %s corrupted comment state: %+v", id, it)
		}
	}
	if it := byID["jsn007"]; it.LastVisit != "0" || it.Comments != "0" || it.CommentVisit == "0" {
		t.Errorf("JSON jsn007 (explicit 0) wrong: %+v", it)
	}

	// XML: empty or non-numeric <comments> must NOT set lastcommenttime.
	xmlPayload := `<?xml version="1.0"?><synccit><username>james</username><auth>9m89x0</auth><mode>update</mode><links>
		<link><id>xml001</id><comments></comments></link>
		<link><id>xml002</id><comments>notanumber</comments></link>
		<link><id>xml003</id><comments>0</comments></link>
	</links></synccit>`
	rec = post(t, h, "/api.php", url.Values{"data": {xmlPayload}, "type": {"xml"}})
	if !strings.Contains(rec.Body.String(), "<success>3 links updated</success>") {
		t.Fatalf("xml update = %q", rec.Body.String())
	}
	items = decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"xml001"},{"id":"xml002"},{"id":"xml003"}]}`))
	byID = map[string]readItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	for _, id := range []string{"xml001", "xml002"} {
		it := byID[id]
		if it.LastVisit == "0" || it.Comments != "0" || it.CommentVisit != "0" {
			t.Errorf("XML %s corrupted comment state: %+v", id, it)
		}
	}
	if it := byID["xml003"]; it.LastVisit != "0" || it.Comments != "0" || it.CommentVisit == "0" {
		t.Errorf("XML xml003 (explicit 0) wrong: %+v", it)
	}

	// Plaintext: non-numeric or negative comments must be skipped.
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"},
		"links": {"pln001"}, "comments": {"pln001:bad,pln002:nope,pln003:-5"},
	})
	if rec.Body.String() != "success: 1 links updated" {
		t.Fatalf("plaintext bad comments = %q", rec.Body.String())
	}
	items = decodeRead(t, postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"pln001"},{"id":"pln002"},{"id":"pln003"}]}`))
	if len(items) != 1 || items[0].ID != "pln001" || items[0].LastVisit == "0" || items[0].CommentVisit != "0" {
		t.Fatalf("plaintext bad comments read = %+v", items)
	}
}

func TestMarshalJSONInvalidUTF8(t *testing.T) {
	raw := marshalJSON(map[string]string{"id": "bad\xff\xfeutf8"})
	if raw == "" {
		t.Fatal("marshalJSON returned empty string on invalid UTF-8")
	}
	if !utf8.ValidString(raw) {
		t.Fatalf("marshalJSON output %q is not valid UTF-8", raw)
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("marshalJSON output %q is not valid JSON: %v", raw, err)
	}
	if !strings.Contains(out["id"], "\ufffd") {
		t.Fatalf("expected U+FFFD replacement in %q", out["id"])
	}
}

func TestCORSAndOptionsPreflight(t *testing.T) {
	_, h := newTestHandler(t, false)

	checkCORS := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "POST, OPTIONS" {
			t.Errorf("Access-Control-Allow-Methods = %q, want POST, OPTIONS", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type" {
			t.Errorf("Access-Control-Allow-Headers = %q, want Content-Type", got)
		}
		if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "X-API, X-Revision, X-Success, X-Error" {
			t.Errorf("Access-Control-Expose-Headers = %q", got)
		}
	}

	req := httptest.NewRequest(http.MethodOptions, "/api.php", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", rec.Code)
	}
	checkCORS(t, rec)

	rec = post(t, h, "/api.php", url.Values{})
	checkCORS(t, rec)
}

func TestMultipartFormDataAndBodyLimit(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")
	_ = st.InsertApp(context.Background(), "Android App", "for android", "https://example.com/android", "android")

	makeMultipart := func(t *testing.T, fields map[string]string) (*bytes.Buffer, string) {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for k, v := range fields {
			if err := mw.WriteField(k, v); err != nil {
				t.Fatal(err)
			}
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		return &buf, mw.FormDataContentType()
	}

	// Valid multipart/form-data request to /api.php.
	body, ct := makeMultipart(t, map[string]string{
		"data": `{"username":"james","auth":"9m89x0","mode":"update","links":[{"id":"mp0001"}]}`,
		"type": "json",
	})
	req := httptest.NewRequest(http.MethodPost, "/api.php", body)
	req.Header.Set("Content-Type", ct)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("multipart /api.php status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("multipart /api.php resp = %+v", got)
	}

	// Valid multipart/form-data request to /api/apps.php.
	body, ct = makeMultipart(t, map[string]string{"data": `{"platform":"android"}`})
	req = httptest.NewRequest(http.MethodPost, "/api/apps.php", body)
	req.Header.Set("Content-Type", ct)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Android App") {
		t.Fatalf("multipart /api/apps.php = %d %s", rec.Code, rec.Body.String())
	}

	// Oversized urlencoded body (> 2 MiB) -> 413 on /api.php.
	big := "data=" + strings.Repeat("a", maxRequestBodyBytes+1024)
	req = httptest.NewRequest(http.MethodPost, "/api.php", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized urlencoded status = %d, want 413 (body=%q)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Error") != "request too large" {
		t.Fatalf("oversized X-Error = %q", rec.Header().Get("X-Error"))
	}

	// Oversized multipart body (> 2 MiB) -> 413 on /api.php.
	body, ct = makeMultipart(t, map[string]string{"data": strings.Repeat("b", maxRequestBodyBytes+1024)})
	req = httptest.NewRequest(http.MethodPost, "/api.php", body)
	req.Header.Set("Content-Type", ct)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized multipart status = %d, want 413 (body=%q)", rec.Code, rec.Body.String())
	}

	// Oversized body (> 2 MiB) -> 413 on /api/apps.php.
	req = httptest.NewRequest(http.MethodPost, "/api/apps.php", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /api/apps.php status = %d, want 413 (body=%q)", rec.Code, rec.Body.String())
	}
	if got := decodeResp(t, rec); got.Error != "request too large" {
		t.Fatalf("oversized /api/apps.php resp = %+v", got)
	}

	// Malformed multipart header -> 400.
	req = httptest.NewRequest(http.MethodPost, "/api.php", strings.NewReader("garbage"))
	req.Header.Set("Content-Type", "multipart/form-data")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed multipart status = %d, want 400 (body=%q)", rec.Code, rec.Body.String())
	}
}

func TestPlaintextUpdateEmptyLinksAndReadEmptyLinks(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")

	// Update with only comments (no links param).
	rec := post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"},
		"comments": {"222222:42"},
	})
	if rec.Body.String() != "success: 1 links updated" {
		t.Fatalf("plaintext comments-only update = %q, want 'success: 1 links updated'", rec.Body.String())
	}

	// Update with empty links param and empty comment link ID skipped.
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"},
		"links": {""}, "comments": {":10,333333:55"},
	})
	if rec.Body.String() != "success: 1 links updated" {
		t.Fatalf("plaintext empty links + empty comment id = %q", rec.Body.String())
	}

	// Read with omitted, empty, or comma-only links returns "no links found".
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"read"},
	})
	if rec.Body.String() != "error: no links found" || rec.Header().Get("X-Error") != "no links found" {
		t.Fatalf("plaintext read omitted links -> %q (X-Error=%q), want 'error: no links found'",
			rec.Body.String(), rec.Header().Get("X-Error"))
	}
	for _, linksVal := range []string{"", ","} {
		rec = post(t, h, "/api.php", url.Values{
			"username": {"james"}, "auth": {"9m89x0"}, "mode": {"read"},
			"links": {linksVal},
		})
		if rec.Body.String() != "error: no links found" || rec.Header().Get("X-Error") != "no links found" {
			t.Fatalf("plaintext read links=%q -> %q (X-Error=%q), want 'error: no links found'",
				linksVal, rec.Body.String(), rec.Header().Get("X-Error"))
		}
	}
}

func TestXMLAutoDetectWhitespaceAndBOM(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")

	xmlWithBOM := "\xef\xbb\xbf \n\t <?xml version=\"1.0\"?>\n" +
		`<synccit><username>james</username><auth>9m89x0</auth><mode>update</mode>` +
		`<links><link><id>bom001</id></link></links></synccit>`
	rec := post(t, h, "/api.php", url.Values{"data": {xmlWithBOM}})
	if ct := rec.Header().Get("Content-Type"); ct != "application/rss+xml" {
		t.Fatalf("BOM XML content-type = %q, want application/rss+xml (body=%q)", ct, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "<success>1 links updated</success>") {
		t.Fatalf("BOM XML body = %q", rec.Body.String())
	}
}

func assertRetryAfterHeader(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	ra := rec.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil || secs < 1 {
		t.Fatalf("Retry-After = %q (err=%v), want positive integer seconds", ra, err)
	}
}

func TestAuthRateLimitingAndPWSem(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	uid := createFastUser(t, st, "james", "password123")
	if err := st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test"); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(st, false)
	h := srv.Handler()

	// Cross-IP non-lockout: 30 failed password attempts for "james" from 1.2.3.4:1000
	// trigger 429 with Retry-After for 1.2.3.4, while "james" from 5.6.7.8:2000 still
	// succeeds on /api.php (password fallback + addauth) and /account.php (login).
	for i := range defaultAuthIPUserLimit {
		rec := postJSONFromIP(t, h, "/api.php", "1.2.3.4:1000",
			`{"username":"james","auth":"wrong","mode":"read","links":[{"id":"111111"}]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("attacker attempt %d: status = %d, want 200", i+1, rec.Code)
		}
	}
	// 31st attempt from attacker IP (case-insensitive username) hits 429 with Retry-After.
	rec := postJSONFromIP(t, h, "/api.php", "1.2.3.4:1000",
		`{"username":"JAMES","auth":"wrong","mode":"read","links":[{"id":"111111"}]}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("31st attempt status = %d, want 429 (body=%q)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Error") != "too many requests" {
		t.Fatalf("429 X-Error = %q", rec.Header().Get("X-Error"))
	}
	assertRetryAfterHeader(t, rec)
	if got := decodeResp(t, rec); got.Error != "too many requests" {
		t.Fatalf("429 body = %+v", got)
	}
	// Attacker IP is also blocked for "james" on /account.php login.
	rec = postJSONFromIP(t, h, "/account.php", "1.2.3.4:1000",
		`{"username":"james","password":"password123","mode":"login"}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attacker account login status = %d, want 429", rec.Code)
	}
	assertRetryAfterHeader(t, rec)

	// Legitimate user from 5.6.7.8:2000 still succeeds on all password auth paths:
	// 1) /api.php password fallback
	rec = postJSONFromIP(t, h, "/api.php", "5.6.7.8:2000",
		`{"username":"james","auth":"password123","mode":"update","links":[{"id":"cross1"}]}`)
	if rec.Code != http.StatusOK || decodeResp(t, rec).Success != "1 links updated" {
		t.Fatalf("cross-IP /api.php password fallback = %d %s", rec.Code, rec.Body.String())
	}
	// 2) /api.php addauth
	rec = postJSONFromIP(t, h, "/api.php", "5.6.7.8:2000",
		`{"username":"james","password":"password123","device":"laptop","mode":"addauth"}`)
	if rec.Code != http.StatusOK || decodeResp(t, rec).Success != "device key added" {
		t.Fatalf("cross-IP /api.php addauth = %d %s", rec.Code, rec.Body.String())
	}
	// 3) /account.php login
	rec = postJSONFromIP(t, h, "/account.php", "5.6.7.8:2000",
		`{"username":"james","password":"password123","mode":"login"}`)
	if rec.Code != http.StatusOK || decodeResp(t, rec).Success != "login hash added" {
		t.Fatalf("cross-IP /account.php login = %d %s", rec.Code, rec.Body.String())
	}

	// Valid device auth code MUST still work even from the rate-limited attacker IP.
	rec = postJSONFromIP(t, h, "/api.php", "1.2.3.4:1000",
		`{"username":"james","auth":"9m89x0","mode":"update","links":[{"id":"ok0001"}]}`)
	if rec.Code != http.StatusOK || decodeResp(t, rec).Success != "1 links updated" {
		t.Fatalf("valid device code from limited IP = %d %s", rec.Code, rec.Body.String())
	}

	// Per-IP limit (defaultAuthIPLimit = 120) across distinct usernames from one IP.
	srvIP := NewServer(st, false)
	hIP := srvIP.Handler()
	for i := range defaultAuthIPLimit {
		user := fmt.Sprintf("ghost_%d", i)
		rec := postJSONFromIP(t, hIP, "/api.php", "9.9.9.9:5000",
			`{"username":"`+user+`","auth":"wrong","mode":"read","links":[{"id":"111111"}]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("per-IP attempt %d: status = %d, want 200", i+1, rec.Code)
		}
	}
	rec = postJSONFromIP(t, hIP, "/api.php", "9.9.9.9:5000",
		`{"username":"brandnewuser","auth":"wrong","mode":"read","links":[{"id":"111111"}]}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("per-IP 121st attempt status = %d, want 429", rec.Code)
	}
	assertRetryAfterHeader(t, rec)

	// Registration rate limiting (reg:<ip>, defaultRegIPLimit = 30) on createAccount.
	srvReg := NewServer(st, true)
	hReg := srvReg.Handler()
	for range defaultRegIPLimit - 1 {
		if _, ok, _ := srvReg.authLimiter.reserve(rateCheck{key: "reg:8.8.8.8", limit: defaultRegIPLimit}); !ok {
			t.Fatal("seed reg reserve failed")
		}
	}
	// 30th registration attempt is allowed (even if username already exists).
	rec = postJSONFromIP(t, hReg, "/api.php", "8.8.8.8:4000",
		`{"username":"james","password":"password123","mode":"create"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("30th registration attempt status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}
	// 31st registration attempt from same IP hits 429 with Retry-After.
	rec = postJSONFromIP(t, hReg, "/api.php", "8.8.8.8:4000",
		`{"username":"newreguser","password":"password123","mode":"create"}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("31st registration attempt status = %d, want 429 (body=%q)", rec.Code, rec.Body.String())
	}
	assertRetryAfterHeader(t, rec)

	// Rate limiter window expiration & pruning.
	now := time.Unix(1000, 0)
	rl := newRateLimiter(time.Minute)
	rl.nowFunc = func() time.Time { return now }
	rl.lastPrune = now
	if _, ok, _ := rl.reserve(rateCheck{key: "k1", limit: 2}); !ok {
		t.Fatal("first reserve(k1) failed")
	}
	if _, ok, _ := rl.reserve(rateCheck{key: "k1", limit: 2}); !ok {
		t.Fatal("second reserve(k1) failed")
	}
	if _, ok, retry := rl.reserve(rateCheck{key: "k1", limit: 2}); ok || retry != time.Minute {
		t.Fatalf("third reserve(k1) = (%v, %v), want (false, 1m)", ok, retry)
	}
	now = now.Add(time.Minute + time.Second)
	if refund, ok, _ := rl.reserve(rateCheck{key: "k2", limit: 2}); !ok {
		t.Fatal("rateLimiter did not allow after window elapsed")
	} else {
		refund()
	}
	if _, stillPresent := rl.buckets["k1"]; stillPresent {
		t.Fatal("rateLimiter did not prune expired bucket k1")
	}

	// Password semaphore respects canceled context instead of hanging, and
	// refunds the rate-limit reservation on cancellation.
	srv3 := NewServer(st, false)
	for range cap(srv3.pwSem) {
		srv3.pwSem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/account.php",
		strings.NewReader(url.Values{"data": {`{"username":"james","password":"password123","mode":"login"}`}}.Encode())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv3.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("canceled pwSem status = %d, want 503", rec.Code)
	}
	if len(srv3.authLimiter.buckets) != 0 {
		t.Fatalf("canceled login should refund rate-limit buckets, got %d", len(srv3.authLimiter.buckets))
	}
	for range cap(srv3.pwSem) {
		<-srv3.pwSem
	}
}

func TestRateLimiterConcurrentBurstBlocked(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	createFastUser(t, st, "james", "password123")
	srv := NewServer(st, false)
	h := srv.Handler()

	// Fire 60 simultaneous wrong-password logins from one IP; atomic
	// check-and-reserve must admit exactly 30 and reject 30 with HTTP 429.
	const burst = 60
	var okCount, limitedCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postJSONFromIP(t, h, "/account.php", "198.51.100.7:1234",
				`{"username":"james","password":"wrong","mode":"login"}`)
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusTooManyRequests:
				limitedCount.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := okCount.Load(); got != defaultAuthIPUserLimit {
		t.Fatalf("concurrent burst admitted %d attempts, want exactly %d", got, defaultAuthIPUserLimit)
	}
	if got := limitedCount.Load(); got != burst-defaultAuthIPUserLimit {
		t.Fatalf("concurrent burst rejected %d attempts with 429, want %d", got, burst-defaultAuthIPUserLimit)
	}
}

func TestRateLimiterConcurrentValidBurstSucceeds(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	createFastUser(t, st, "james", "password123")
	srv := NewServer(st, false)
	h := srv.Handler()

	// Fire 40 simultaneous VALID logins from one IP (> defaultAuthIPUserLimit=30).
	// Because rate-limit reservation happens after acquiring pwSem, in-flight
	// valid logins never exceed cap(pwSem) and all 40 must succeed with HTTP 200.
	const burst = 40
	var okCount, limitedCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postJSONFromIP(t, h, "/account.php", "198.51.100.8:1234",
				`{"username":"james","password":"password123","mode":"login"}`)
			switch rec.Code {
			case http.StatusOK:
				if got := decodeResp(t, rec); got.Success != "login hash added" {
					t.Errorf("unexpected login body: %+v", got)
				}
				okCount.Add(1)
			case http.StatusTooManyRequests:
				limitedCount.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := okCount.Load(); got != burst {
		t.Fatalf("concurrent valid logins succeeded = %d, want %d (429s = %d)", got, burst, limitedCount.Load())
	}
}

func TestRateLimiterBoundedKeySize(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	srv := NewServer(st, false)
	h := srv.Handler()

	hugeUser := strings.Repeat("a", 512*1024)
	rec := postJSONFromIP(t, h, "/account.php", "198.51.100.9:1234",
		`{"username":"`+hugeUser+`","password":"wrong","mode":"login"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("huge username login status = %d, want 200", rec.Code)
	}
	srv.authLimiter.mu.Lock()
	defer srv.authLimiter.mu.Unlock()
	if len(srv.authLimiter.buckets) == 0 {
		t.Fatal("expected rate-limiter buckets to be recorded for failed login")
	}
	for k := range srv.authLimiter.buckets {
		if len(k) > 128 {
			t.Fatalf("rate-limiter bucket key length = %d (>128 bytes); raw huge username leaked into map key", len(k))
		}
	}
}

func TestSuccessfulPasswordAuthNeverTripsRateLimit(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	createFastUser(t, st, "james", "password123")
	srv := NewServer(st, false)
	h := srv.Handler()

	// >35 consecutive successful password-fallback sync requests from the same IP.
	for i := range 40 {
		rec := postJSONFromIP(t, h, "/api.php", "203.0.113.10:5555",
			fmt.Sprintf(`{"username":"james","auth":"password123","mode":"update","links":[{"id":"pw%04d"}]}`, i))
		if rec.Code != http.StatusOK {
			t.Fatalf("password-fallback sync %d: status = %d, want 200 (body=%q)", i+1, rec.Code, rec.Body.String())
		}
		if got := decodeResp(t, rec); got.Success != "1 links updated" {
			t.Fatalf("password-fallback sync %d: resp = %+v", i+1, got)
		}
	}

	// >35 consecutive successful account.php logins from the same IP.
	for i := range 40 {
		rec := postJSONFromIP(t, h, "/account.php", "203.0.113.10:5555",
			`{"username":"james","password":"password123","mode":"login"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("account login %d: status = %d, want 200 (body=%q)", i+1, rec.Code, rec.Body.String())
		}
		if got := decodeResp(t, rec); got.Success != "login hash added" {
			t.Fatalf("account login %d: resp = %+v", i+1, got)
		}
	}
}

func TestRateLimiterCapacityFailClosed(t *testing.T) {
	now := time.Unix(2000, 0)
	rl := newRateLimiter(time.Minute)
	rl.nowFunc = func() time.Time { return now }
	rl.lastPrune = now

	// Block an attacker key first.
	attackerKey := "ipuser:1.2.3.4\x00" + hashRateLimitUser("james")
	for range defaultAuthIPUserLimit {
		if _, ok, _ := rl.reserve(rateCheck{key: attackerKey, limit: defaultAuthIPUserLimit}); !ok {
			t.Fatal("seed reserve(attackerKey) failed")
		}
	}
	if _, ok, _ := rl.reserve(rateCheck{key: attackerKey, limit: defaultAuthIPUserLimit}); ok {
		t.Fatal("attackerKey should be limited before capacity fill")
	}

	// Fill authLimiter up to maxRateLimiterBuckets with one sooner-expiring bucket
	// (+15s) and the rest at +1m so we also verify capacity Retry-After uses nextExpiry.
	rl.buckets["flood:soon"] = rateBucket{count: 1, resetAt: now.Add(15 * time.Second)}
	for i := 0; len(rl.buckets) < maxRateLimiterBuckets; i++ {
		rl.buckets[fmt.Sprintf("flood:%d", i)] = rateBucket{count: 1, resetAt: now.Add(time.Minute)}
	}
	if len(rl.buckets) != maxRateLimiterBuckets {
		t.Fatalf("bucket count = %d, want %d", len(rl.buckets), maxRateLimiterBuckets)
	}

	// Attempting to reserve additional unknown keys MUST NOT wipe/reset
	// existing buckets, MUST keep attackerKey blocked, and MUST fail closed for
	// unknown keys until a bucket expires (reporting nextExpiry as Retry-After).
	if _, ok, retry := rl.reserve(rateCheck{key: "flood:overflow", limit: defaultAuthIPLimit}); ok || retry != 15*time.Second {
		t.Fatalf("overflow reserve = (%v, %v), want (false, 15s)", ok, retry)
	}
	if len(rl.buckets) != maxRateLimiterBuckets {
		t.Fatalf("bucket count after overflow reserve = %d, want %d (must not clear)", len(rl.buckets), maxRateLimiterBuckets)
	}
	if b, ok := rl.buckets[attackerKey]; !ok || b.count != defaultAuthIPUserLimit {
		t.Fatalf("attackerKey bucket = (%+v, %v), want count=%d intact", b, ok, defaultAuthIPUserLimit)
	}
	if _, ok, retry := rl.reserve(rateCheck{key: attackerKey, limit: defaultAuthIPUserLimit}); ok || retry != time.Minute {
		t.Fatalf("attackerKey reserve at capacity = (%v, %v), want (false, 1m)", ok, retry)
	}
	if _, ok, retry := rl.reserve(rateCheck{key: "ip:99.99.99.99", limit: defaultAuthIPLimit}); ok || retry != 15*time.Second {
		t.Fatalf("unknown key reserve at capacity = (%v, %v), want (false, 15s)", ok, retry)
	}

	// Once the full window expires, pruning frees capacity and new keys are allowed again.
	now = now.Add(time.Minute + time.Second)
	if refund, ok, _ := rl.reserve(rateCheck{key: "ip:99.99.99.99", limit: defaultAuthIPLimit}); !ok {
		t.Fatal("unknown key should be allowed after window expires and buckets prune")
	} else {
		refund()
	}
	if len(rl.buckets) != 0 {
		t.Fatalf("expected all expired buckets pruned, got %d remaining", len(rl.buckets))
	}

	// Regression for stale-late nextExpiry: cap-1 buckets expiring in 5s, plus one
	// reserve refilling to capacity (resetAt = +60s). Next check must compute the
	// true minimum nextExpiry (5s, not 60s), and 6s later must prune and admit.
	for i := range maxRateLimiterBuckets - 1 {
		rl.buckets[fmt.Sprintf("soon:%d", i)] = rateBucket{count: 1, resetAt: now.Add(5 * time.Second)}
	}
	if _, ok, _ := rl.reserve(rateCheck{key: "cap:last", limit: defaultAuthIPLimit}); !ok {
		t.Fatal("refill-to-capacity reserve should succeed")
	}
	if _, ok, retry := rl.reserve(rateCheck{key: "cap:extra", limit: defaultAuthIPLimit}); ok || retry != 5*time.Second {
		t.Fatalf("refill-to-capacity overflow = (%v, %v), want (false, 5s)", ok, retry)
	}
	now = now.Add(6 * time.Second)
	if refund, ok, _ := rl.reserve(rateCheck{key: "cap:extra", limit: defaultAuthIPLimit}); !ok {
		t.Fatal("expected admission 6s later after 65535 5s buckets expired")
	} else {
		refund()
	}
}

func TestInputAndBatchLimits(t *testing.T) {
	st, h := newTestHandler(t, false)
	uid := createUser(t, st, "james", "password123")
	_ = st.InsertAuthCode(context.Background(), uid, "james", "9m89x0", "browser", 1000, "test")

	// Login to test account API limits too.
	rec := postJSON(t, h, "/account.php", `{"username":"james","password":"password123","mode":"login"}`)
	token := decodeResp(t, rec).Login

	// Oversized device name on sync addauth and account addauth.
	longDevice := strings.Repeat("d", maxDeviceLen+1)
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","password":"password123","device":"`+longDevice+`","mode":"addauth"}`)
	if got := decodeResp(t, rec); got.Error != "device name too long" {
		t.Fatalf("sync addauth long device = %+v", got)
	}
	rec = postJSON(t, h, "/account.php",
		`{"username":"james","login":"`+token+`","device":"`+longDevice+`","mode":"addauth"}`)
	if got := decodeResp(t, rec); got.Error != "device name too long" {
		t.Fatalf("account addauth long device = %+v", got)
	}

	// Too many links on JSON update and read (> 5000) return HTTP 413.
	var lb strings.Builder
	lb.WriteString(`{"username":"james","auth":"9m89x0","mode":"update","links":[`)
	for i := range maxLinksPerRequest + 1 {
		if i > 0 {
			lb.WriteByte(',')
		}
		fmt.Fprintf(&lb, `{"id":"l%05d"}`, i)
	}
	lb.WriteString(`]}`)
	rec = postJSON(t, h, "/api.php", lb.String())
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too many links update status = %d, want 413", rec.Code)
	}
	if rec.Header().Get("X-Error") != "too many links" {
		t.Fatalf("too many links update X-Error = %q", rec.Header().Get("X-Error"))
	}
	if got := decodeResp(t, rec); got.Error != "too many links" {
		t.Fatalf("too many links update = %+v", got)
	}

	readTooMany := strings.Replace(lb.String(), `"mode":"update"`, `"mode":"read"`, 1)
	rec = postJSON(t, h, "/api.php", readTooMany)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too many links read status = %d, want 413", rec.Code)
	}
	if rec.Header().Get("X-Error") != "too many links" {
		t.Fatalf("too many links read X-Error = %q", rec.Header().Get("X-Error"))
	}
	if got := decodeResp(t, rec); got.Error != "too many links" {
		t.Fatalf("too many links read = %+v", got)
	}

	// Too many links on plaintext update and read (> 5000) return HTTP 413.
	plainIDs := make([]string, maxLinksPerRequest+1)
	for i := range plainIDs {
		plainIDs[i] = fmt.Sprintf("p%05d", i)
	}
	joinedPlainIDs := strings.Join(plainIDs, ",")
	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"},
		"links": {joinedPlainIDs},
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("plaintext too many links update status = %d, want 413", rec.Code)
	}
	if rec.Header().Get("X-Error") != "too many links" || rec.Body.String() != "error: too many links" {
		t.Fatalf("plaintext too many links update = %q (X-Error=%q)", rec.Body.String(), rec.Header().Get("X-Error"))
	}

	rec = post(t, h, "/api.php", url.Values{
		"username": {"james"}, "auth": {"9m89x0"}, "mode": {"read"},
		"links": {joinedPlainIDs},
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("plaintext too many links read status = %d, want 413", rec.Code)
	}
	if rec.Header().Get("X-Error") != "too many links" || rec.Body.String() != "error: too many links" {
		t.Fatalf("plaintext too many links read = %q (X-Error=%q)", rec.Body.String(), rec.Header().Get("X-Error"))
	}

	// Too many devices on account delete (> 500) returns HTTP 413.
	var db strings.Builder
	db.WriteString(`{"username":"james","login":"` + token + `","mode":"delete","devices":[`)
	for i := range maxDevicesPerRequest + 1 {
		if i > 0 {
			db.WriteByte(',')
		}
		fmt.Fprintf(&db, `{"id":"d%05d"}`, i)
	}
	db.WriteString(`]}`)
	rec = postJSON(t, h, "/account.php", db.String())
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too many devices delete status = %d, want 413", rec.Code)
	}
	if rec.Header().Get("X-Error") != "too many devices" {
		t.Fatalf("too many devices delete X-Error = %q", rec.Header().Get("X-Error"))
	}
	if got := decodeResp(t, rec); got.Error != "too many devices" {
		t.Fatalf("too many devices delete = %+v", got)
	}

	// Oversized dev is truncated safely without splitting UTF-8, and >64-byte link ID is skipped.
	longDev := strings.Repeat("é", 100) // 200 UTF-8 bytes
	longLinkID := strings.Repeat("x", maxLinkIDLen+1)
	rec = postJSON(t, h, "/api.php",
		`{"username":"james","auth":"9m89x0","dev":"`+longDev+`","mode":"update","links":[{"id":"`+longLinkID+`"},{"id":"valid1"}]}`)
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("long link id filter = %+v", got)
	}
	links, err := st.ReadLinks(context.Background(), uid, []string{"valid1"})
	if err != nil || len(links) != 1 {
		t.Fatalf("ReadLinks valid1 = %+v, err %v", links, err)
	}
	if len(links[0].Developers) > maxDevLen || !utf8.ValidString(links[0].Developers) {
		t.Fatalf("truncated dev invalid: len=%d valid=%v", len(links[0].Developers), utf8.ValidString(links[0].Developers))
	}
}

// mockStore is a fault-injecting in-memory Store for testing API error paths,
// structured logging, context propagation, and semaphore cancellation without SQLite.
type mockStore struct {
	ping                  func(ctx context.Context) error
	pingErr               error
	getUserByUsername     func(ctx context.Context, username string) (*store.User, error)
	createUser            func(ctx context.Context, username, passwordHash, email string, created int64, createdBy, lastIP string) (int64, error)
	updatePasswordHash    func(ctx context.Context, userID int64, hash string) error
	insertAuthCode        func(ctx context.Context, userID int64, username, code, description string, created int64, createdBy string) error
	findAuthCode          func(ctx context.Context, username, code string) (*store.AuthCode, error)
	listAuthCodesByUserID func(ctx context.Context, userID int64) ([]*store.AuthCode, error)
	deleteAuthCodes       func(ctx context.Context, userID int64, username string, codes []string) (int64, error)
	recordLogin           func(ctx context.Context, userID int64, token string, now int64, lastIP string) error
	findLoginSession      func(ctx context.Context, username, token string) (*store.LoginSession, error)
	touchAuthCodeUsage    func(ctx context.Context, authCodeID, userID, now int64, lastIP string) error
	touchLoginUsage       func(ctx context.Context, loginID, userID, now int64, lastIP string) error
	touchUserActivity     func(ctx context.Context, userID, now int64, lastIP string) error
	upsertLinks           func(ctx context.Context, userID int64, dev, device string, updates []store.LinkUpdate, now int64) error
	readLinks             func(ctx context.Context, userID int64, ids []string) ([]*store.Link, error)
	historyLinks          func(ctx context.Context, userID, since, offset int64) ([]*store.Link, error)
	recentLinks           func(ctx context.Context, userID int64) ([]*store.Link, error)
	listApps              func(ctx context.Context, platform string) ([]*store.App, error)
}

var _ Store = (*mockStore)(nil)

func (m *mockStore) Ping(ctx context.Context) error {
	if m.ping != nil {
		return m.ping(ctx)
	}
	return m.pingErr
}

func (m *mockStore) GetUserByUsername(ctx context.Context, username string) (*store.User, error) {
	if m.getUserByUsername != nil {
		return m.getUserByUsername(ctx, username)
	}
	return nil, store.ErrNotFound
}

func (m *mockStore) CreateUser(ctx context.Context, username, passwordHash, email string, created int64, createdBy, lastIP string) (int64, error) {
	if m.createUser != nil {
		return m.createUser(ctx, username, passwordHash, email, created, createdBy, lastIP)
	}
	return 1, nil
}

func (m *mockStore) UpdatePasswordHash(ctx context.Context, userID int64, hash string) error {
	if m.updatePasswordHash != nil {
		return m.updatePasswordHash(ctx, userID, hash)
	}
	return nil
}

func (m *mockStore) InsertAuthCode(ctx context.Context, userID int64, username, code, description string, created int64, createdBy string) error {
	if m.insertAuthCode != nil {
		return m.insertAuthCode(ctx, userID, username, code, description, created, createdBy)
	}
	return nil
}

func (m *mockStore) FindAuthCode(ctx context.Context, username, code string) (*store.AuthCode, error) {
	if m.findAuthCode != nil {
		return m.findAuthCode(ctx, username, code)
	}
	return nil, store.ErrNotFound
}

func (m *mockStore) ListAuthCodesByUserID(ctx context.Context, userID int64) ([]*store.AuthCode, error) {
	if m.listAuthCodesByUserID != nil {
		return m.listAuthCodesByUserID(ctx, userID)
	}
	return nil, nil
}

func (m *mockStore) DeleteAuthCodes(ctx context.Context, userID int64, username string, codes []string) (int64, error) {
	if m.deleteAuthCodes != nil {
		return m.deleteAuthCodes(ctx, userID, username, codes)
	}
	return int64(len(codes)), nil
}

func (m *mockStore) RecordLogin(ctx context.Context, userID int64, token string, now int64, lastIP string) error {
	if m.recordLogin != nil {
		return m.recordLogin(ctx, userID, token, now, lastIP)
	}
	return nil
}

func (m *mockStore) FindLoginSession(ctx context.Context, username, token string) (*store.LoginSession, error) {
	if m.findLoginSession != nil {
		return m.findLoginSession(ctx, username, token)
	}
	return nil, store.ErrNotFound
}

func (m *mockStore) TouchAuthCodeUsage(ctx context.Context, authCodeID, userID, now int64, lastIP string) error {
	if m.touchAuthCodeUsage != nil {
		return m.touchAuthCodeUsage(ctx, authCodeID, userID, now, lastIP)
	}
	return nil
}

func (m *mockStore) TouchLoginUsage(ctx context.Context, loginID, userID, now int64, lastIP string) error {
	if m.touchLoginUsage != nil {
		return m.touchLoginUsage(ctx, loginID, userID, now, lastIP)
	}
	return nil
}

func (m *mockStore) TouchUserActivity(ctx context.Context, userID, now int64, lastIP string) error {
	if m.touchUserActivity != nil {
		return m.touchUserActivity(ctx, userID, now, lastIP)
	}
	return nil
}

func (m *mockStore) UpsertLinks(ctx context.Context, userID int64, dev, device string, updates []store.LinkUpdate, now int64) error {
	if m.upsertLinks != nil {
		return m.upsertLinks(ctx, userID, dev, device, updates, now)
	}
	return nil
}

func (m *mockStore) ReadLinks(ctx context.Context, userID int64, ids []string) ([]*store.Link, error) {
	if m.readLinks != nil {
		return m.readLinks(ctx, userID, ids)
	}
	return nil, nil
}

func (m *mockStore) HistoryLinks(ctx context.Context, userID, since, offset int64) ([]*store.Link, error) {
	if m.historyLinks != nil {
		return m.historyLinks(ctx, userID, since, offset)
	}
	return nil, nil
}

func (m *mockStore) RecentLinks(ctx context.Context, userID int64) ([]*store.Link, error) {
	if m.recentLinks != nil {
		return m.recentLinks(ctx, userID)
	}
	return nil, nil
}

func (m *mockStore) ListApps(ctx context.Context, platform string) ([]*store.App, error) {
	if m.listApps != nil {
		return m.listApps(ctx, platform)
	}
	return nil, nil
}

func makeFastHash(password string) string {
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte(password), salt, 1, 64, 1, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=64,t=1,p=1$%s$%s",
		argon2.Version,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

type logRecord struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
	Op    string `json:"op"`
	Err   string `json:"err"`
}

func decodeLogRecords(t *testing.T, buf *bytes.Buffer) []logRecord {
	t.Helper()
	var out []logRecord
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec logRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func assertLogged(t *testing.T, buf *bytes.Buffer, wantLevel, wantOp, wantErrSubstr string) {
	t.Helper()
	recs := decodeLogRecords(t, buf)
	for _, r := range recs {
		if r.Level == wantLevel && r.Op == wantOp && strings.Contains(r.Err, wantErrSubstr) {
			return
		}
	}
	t.Fatalf("missing expected log (level=%s op=%s err~=%q); got:\n%s", wantLevel, wantOp, wantErrSubstr, buf.String())
}

func TestMockStoreDatabaseErrorsAndLogging(t *testing.T) {
	errDB := errors.New("db outage")
	fastHash := makeFastHash("password123")
	fixedNow := time.Unix(1_700_000_000, 0)

	newMockServer := func(ms *mockStore, allowReg bool) (*bytes.Buffer, http.Handler) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))
		srv := NewServer(ms, allowReg, WithLogger(logger), WithClock(func() time.Time { return fixedNow }))
		return &buf, srv.Handler()
	}

	validAuthCode := func(ctx context.Context, username, code string) (*store.AuthCode, error) {
		return &store.AuthCode{ID: 10, UserID: 1, Username: "james", AuthHash: "9m89x0", Description: "browser", LastUsed: fixedNow.Unix()}, nil
	}
	validSession := func(ctx context.Context, username, token string) (*store.LoginSession, error) {
		return &store.LoginSession{ID: 20, UserID: 1, LastLogin: fixedNow.Unix()}, nil
	}
	validUser := func(ctx context.Context, username string) (*store.User, error) {
		return &store.User{ID: 1, Username: "james", PasswordHash: fastHash, LastActivity: fixedNow.Unix()}, nil
	}

	t.Run("checkAuth_FindAuthCode_error_does_not_mask_or_fallback", func(t *testing.T) {
		getUserCalled := false
		buf, h := newMockServer(&mockStore{
			findAuthCode: func(ctx context.Context, username, code string) (*store.AuthCode, error) {
				return nil, errDB
			},
			getUserByUsername: func(ctx context.Context, username string) (*store.User, error) {
				getUserCalled = true
				return nil, store.ErrNotFound
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"111111"}]}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		if getUserCalled {
			t.Fatal("GetUserByUsername should not be called when FindAuthCode fails with DB error")
		}
		assertLogged(t, buf, "ERROR", "FindAuthCode", "db outage")
	})

	t.Run("checkAuth_GetUserByUsername_error_does_not_mask", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: func(ctx context.Context, username, code string) (*store.AuthCode, error) {
				return nil, store.ErrNotFound
			},
			getUserByUsername: func(ctx context.Context, username string) (*store.User, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"password123","mode":"read","links":[{"id":"111111"}]}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "GetUserByUsername", "db outage")
	})

	t.Run("syncAddAuth_GetUserByUsername_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			getUserByUsername: func(ctx context.Context, username string) (*store.User, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","password":"password123","device":"phone","mode":"addauth"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "GetUserByUsername", "db outage")
	})

	t.Run("syncAddAuth_InsertAuthCode_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			getUserByUsername: validUser,
			insertAuthCode: func(ctx context.Context, userID int64, username, code, description string, created int64, createdBy string) error {
				return errDB
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","password":"password123","device":"phone","mode":"addauth"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "InsertAuthCode", "db outage")
	})

	t.Run("handleSync_UpsertLinks_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: validAuthCode,
			upsertLinks: func(ctx context.Context, userID int64, dev, device string, updates []store.LinkUpdate, now int64) error {
				return errDB
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"update","links":[{"id":"111111"}]}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "UpsertLinks", "db outage")
	})

	t.Run("handleSync_ReadLinks_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: validAuthCode,
			readLinks: func(ctx context.Context, userID int64, ids []string) ([]*store.Link, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"read","links":[{"id":"111111"}]}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "ReadLinks", "db outage")
	})

	t.Run("handleSync_HistoryLinks_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: validAuthCode,
			historyLinks: func(ctx context.Context, userID, since, offset int64) ([]*store.Link, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"history","time":0,"offset":0}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "HistoryLinks", "db outage")
	})

	t.Run("handleSyncPlain_UpsertLinks_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: validAuthCode,
			upsertLinks: func(ctx context.Context, userID int64, dev, device string, updates []store.LinkUpdate, now int64) error {
				return errDB
			},
		}, false)
		rec := post(t, h, "/api.php", url.Values{
			"username": {"james"}, "auth": {"9m89x0"}, "mode": {"update"}, "links": {"111111"},
		})
		if rec.Body.String() != "error: database error" {
			t.Fatalf("body = %q, want 'error: database error'", rec.Body.String())
		}
		assertLogged(t, buf, "ERROR", "UpsertLinks", "db outage")
	})

	t.Run("handleSyncPlain_ReadLinks_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: validAuthCode,
			readLinks: func(ctx context.Context, userID int64, ids []string) ([]*store.Link, error) {
				return nil, errDB
			},
		}, false)
		rec := post(t, h, "/api.php", url.Values{
			"username": {"james"}, "auth": {"9m89x0"}, "mode": {"read"}, "links": {"111111"},
		})
		if rec.Body.String() != "error: database error" {
			t.Fatalf("body = %q, want 'error: database error'", rec.Body.String())
		}
		assertLogged(t, buf, "ERROR", "ReadLinks", "db outage")
	})

	t.Run("handleAccount_FindLoginSession_error_not_masked_as_not_authorized", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findLoginSession: func(ctx context.Context, username, token string) (*store.LoginSession, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php", `{"username":"james","login":"tok","mode":"devices"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "FindLoginSession", "db outage")
	})

	t.Run("handleAccount_RecentLinks_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findLoginSession: validSession,
			recentLinks: func(ctx context.Context, userID int64) ([]*store.Link, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php", `{"username":"james","login":"tok","mode":"history"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "RecentLinks", "db outage")
	})

	t.Run("handleAccount_ListAuthCodesByUserID_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findLoginSession: validSession,
			listAuthCodesByUserID: func(ctx context.Context, userID int64) ([]*store.AuthCode, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php", `{"username":"james","login":"tok","mode":"devices"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "ListAuthCodesByUserID", "db outage")
	})

	t.Run("handleAccount_addAuthCode_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findLoginSession: validSession,
			insertAuthCode: func(ctx context.Context, userID int64, username, code, description string, created int64, createdBy string) error {
				return errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php", `{"username":"james","login":"tok","device":"phone","mode":"addauth"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "InsertAuthCode", "db outage")
	})

	t.Run("handleAccount_DeleteAuthCodes_error_warns_and_preserves_wire_response", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findLoginSession: validSession,
			deleteAuthCodes: func(ctx context.Context, userID int64, username string, codes []string) (int64, error) {
				return 0, errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php",
			`{"username":"james","login":"tok","mode":"delete","devices":[{"id":"aaa111"},{"id":"bbb222"}]}`)
		if got := decodeResp(t, rec); got.Success != "2 links updated" {
			t.Fatalf("delete success = %q, want '2 links updated'", got.Success)
		}
		assertLogged(t, buf, "WARN", "DeleteAuthCodes", "db outage")
	})

	t.Run("accountLogin_GetUserByUsername_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			getUserByUsername: func(ctx context.Context, username string) (*store.User, error) {
				return nil, errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php", `{"username":"james","password":"password123","mode":"login"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "GetUserByUsername", "db outage")
	})

	t.Run("accountLogin_RecordLogin_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			getUserByUsername: validUser,
			recordLogin: func(ctx context.Context, userID int64, token string, now int64, lastIP string) error {
				return errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php", `{"username":"james","password":"password123","mode":"login"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "RecordLogin", "db outage")
	})

	t.Run("createAccount_CreateUser_error", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			createUser: func(ctx context.Context, username, passwordHash, email string, created int64, createdBy, lastIP string) (int64, error) {
				return 0, errDB
			},
		}, true)
		rec := postJSON(t, h, "/api.php", `{"username":"newuser","password":"password123","mode":"create"}`)
		if got := decodeResp(t, rec); got.Error != "database error" {
			t.Fatalf("error = %q, want 'database error'", got.Error)
		}
		assertLogged(t, buf, "ERROR", "CreateUser", "db outage")
	})

	t.Run("handleApps_ListApps_error_logs_and_returns_empty_array", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			listApps: func(ctx context.Context, platform string) ([]*store.App, error) {
				return nil, errDB
			},
		}, false)
		rec := post(t, h, "/api/apps.php", url.Values{})
		if rec.Code != http.StatusOK || rec.Body.String() != "[]" {
			t.Fatalf("apps error response = %d %q, want 200 []", rec.Code, rec.Body.String())
		}
		assertLogged(t, buf, "ERROR", "ListApps", "db outage")
	})

	t.Run("legacy_rehash_UpdatePasswordHash_error_logs_warn_and_succeeds", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			getUserByUsername: func(ctx context.Context, username string) (*store.User, error) {
				return &store.User{ID: 1, Username: "legacy", PasswordHash: legacyStored}, nil
			},
			updatePasswordHash: func(ctx context.Context, userID int64, hash string) error {
				return errDB
			},
		}, false)
		rec := postJSON(t, h, "/account.php",
			`{"username":"legacy","password":"`+legacyPassword+`","mode":"login"}`)
		if got := decodeResp(t, rec); got.Success != "login hash added" {
			t.Fatalf("legacy login with rehash failure = %+v", got)
		}
		assertLogged(t, buf, "WARN", "UpdatePasswordHash", "db outage")
	})

	t.Run("touch_errors_log_warn_and_never_fail_requests", func(t *testing.T) {
		buf, h := newMockServer(&mockStore{
			findAuthCode: func(ctx context.Context, username, code string) (*store.AuthCode, error) {
				if code == "9m89x0" {
					return &store.AuthCode{ID: 10, UserID: 1, Username: "james", AuthHash: "9m89x0", Description: "browser", LastUsed: 0}, nil
				}
				return nil, store.ErrNotFound
			},
			getUserByUsername: func(ctx context.Context, username string) (*store.User, error) {
				return &store.User{ID: 1, Username: "james", PasswordHash: fastHash, LastActivity: 0}, nil
			},
			findLoginSession: func(ctx context.Context, username, token string) (*store.LoginSession, error) {
				return &store.LoginSession{ID: 20, UserID: 1, LastLogin: 0}, nil
			},
			touchAuthCodeUsage: func(ctx context.Context, authCodeID, userID, now int64, lastIP string) error {
				return errors.New("touch authcode err")
			},
			touchUserActivity: func(ctx context.Context, userID, now int64, lastIP string) error {
				return errors.New("touch user err")
			},
			touchLoginUsage: func(ctx context.Context, loginID, userID, now int64, lastIP string) error {
				return errors.New("touch login err")
			},
		}, false)

		rec := postJSON(t, h, "/api.php", `{"username":"james","auth":"9m89x0","mode":"update","links":[{"id":"111111"}]}`)
		if got := decodeResp(t, rec); got.Success != "1 links updated" {
			t.Fatalf("authcode touch fail = %+v", got)
		}
		assertLogged(t, buf, "WARN", "TouchAuthCodeUsage", "touch authcode err")
		buf.Reset()

		rec = postJSON(t, h, "/api.php", `{"username":"james","auth":"password123","mode":"update","links":[{"id":"222222"}]}`)
		if got := decodeResp(t, rec); got.Success != "1 links updated" {
			t.Fatalf("user touch fail = %+v", got)
		}
		assertLogged(t, buf, "WARN", "TouchUserActivity", "touch user err")
		buf.Reset()

		rec = postJSON(t, h, "/account.php", `{"username":"james","login":"tok","mode":"devices"}`)
		if rec.Body.String() != "[]" {
			t.Fatalf("login touch fail = %q", rec.Body.String())
		}
		assertLogged(t, buf, "WARN", "TouchLoginUsage", "touch login err")
	})

	t.Run("request_context_propagated_to_store_and_pwSem_cancellation", func(t *testing.T) {
		type ctxKey struct{}
		var gotVal any
		ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "req-trace-123"))

		ms := &mockStore{
			getUserByUsername: func(c context.Context, username string) (*store.User, error) {
				gotVal = c.Value(ctxKey{})
				// Cancel right after user lookup so acquirePWSem hits <-ctx.Done().
				cancel()
				return &store.User{ID: 1, Username: "james", PasswordHash: fastHash}, nil
			},
		}
		srv := NewServer(ms, false, WithLogger(slog.New(slog.DiscardHandler)), WithLogger(nil), WithClock(nil))
		for range cap(srv.pwSem) {
			srv.pwSem <- struct{}{}
		}
		defer func() {
			for range cap(srv.pwSem) {
				<-srv.pwSem
			}
		}()

		req := httptest.NewRequest(http.MethodPost, "/account.php",
			strings.NewReader(url.Values{"data": {`{"username":"james","password":"password123","mode":"login"}`}}.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if gotVal != "req-trace-123" {
			t.Fatalf("store ctx value = %v, want req-trace-123", gotVal)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("pwSem cancel status = %d, want 503", rec.Code)
		}
		if len(srv.authLimiter.buckets) != 0 {
			t.Fatalf("pwSem cancel left %d rate-limit buckets, want 0", len(srv.authLimiter.buckets))
		}
	})
}

func TestWithClockDeterministicTimestampsAndThrottling(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	ctx := context.Background()
	cur := time.Unix(1_700_000_000, 0)
	srv := NewServer(st, true,
		WithClock(func() time.Time { return cur }),
		WithLogger(slog.New(slog.DiscardHandler)),
	)
	h := srv.Handler()

	// 1. Account creation uses injected clock for user.Created.
	rec := postJSONFromIP(t, h, "/api.php", "10.0.0.1:1111",
		`{"username":"alice","password":"password123","dev":"cli","mode":"create"}`)
	if got := decodeResp(t, rec); got.Success != "account created" {
		t.Fatalf("create = %+v", got)
	}
	u, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.Created != 1_700_000_000 {
		t.Fatalf("user.Created = %d, want 1700000000", u.Created)
	}

	// 2. addauth uses injected clock for authcode.Created.
	cur = cur.Add(60 * time.Second) // 1700000060
	rec = postJSONFromIP(t, h, "/api.php", "10.0.0.2:2222",
		`{"username":"alice","password":"password123","device":"laptop","dev":"app","mode":"addauth"}`)
	addResp := decodeResp(t, rec)
	if addResp.Success != "device key added" {
		t.Fatalf("addauth = %+v", addResp)
	}
	code := addResp.Auth
	ac, err := st.FindAuthCode(ctx, "alice", code)
	if err != nil {
		t.Fatal(err)
	}
	if ac.Created != 1_700_000_060 || ac.LastUsed != 0 {
		t.Fatalf("authcode after addauth = %+v, want Created=1700000060 LastUsed=0", ac)
	}

	// 3. First sync with auth code writes exact lastvisit AND touches lastused/lastactivity/lastip.
	cur = cur.Add(120 * time.Second) // 1700000180
	tFirstSync := cur.Unix()
	rec = postJSONFromIP(t, h, "/api.php", "10.0.1.1:3333",
		`{"username":"alice","auth":"`+code+`","mode":"update","links":[{"id":"clk001"}]}`)
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("first sync = %+v", got)
	}
	items := decodeRead(t, postJSONFromIP(t, h, "/api.php", "10.0.1.1:3333",
		`{"username":"alice","auth":"`+code+`","mode":"read","links":[{"id":"clk001"}]}`))
	if len(items) != 1 || items[0].LastVisit != strconv.FormatInt(tFirstSync, 10) {
		t.Fatalf("read lastvisit = %+v, want %d", items, tFirstSync)
	}
	ac, _ = st.FindAuthCode(ctx, "alice", code)
	u, _ = st.GetUserByUsername(ctx, "alice")
	if ac.LastUsed != tFirstSync || u.LastActivity != tFirstSync || u.LastIP != "10.0.1.1" {
		t.Fatalf("after first authcode sync: ac.LastUsed=%d u.LastActivity=%d u.LastIP=%q, want %d / %d / 10.0.1.1",
			ac.LastUsed, u.LastActivity, u.LastIP, tFirstSync, tFirstSync)
	}

	// 4. Sync 10 minutes later from a different IP does NOT touch (throttled).
	cur = cur.Add(10 * time.Minute)
	rec = postJSONFromIP(t, h, "/api.php", "10.0.1.2:3333",
		`{"username":"alice","auth":"`+code+`","mode":"read","links":[{"id":"clk001"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("10m sync status = %d", rec.Code)
	}
	ac, _ = st.FindAuthCode(ctx, "alice", code)
	u, _ = st.GetUserByUsername(ctx, "alice")
	if ac.LastUsed != tFirstSync || u.LastActivity != tFirstSync || u.LastIP != "10.0.1.1" {
		t.Fatalf("10m later should be throttled: ac.LastUsed=%d u.LastActivity=%d u.LastIP=%q",
			ac.LastUsed, u.LastActivity, u.LastIP)
	}

	// 5. Sync 2 hours later DOES touch lastused/lastactivity/lastip.
	cur = cur.Add(2 * time.Hour)
	tLater := cur.Unix()
	rec = postJSONFromIP(t, h, "/api.php", "10.0.1.3:3333",
		`{"username":"alice","auth":"`+code+`","mode":"read","links":[{"id":"clk001"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("2h sync status = %d", rec.Code)
	}
	ac, _ = st.FindAuthCode(ctx, "alice", code)
	u, _ = st.GetUserByUsername(ctx, "alice")
	if ac.LastUsed != tLater || u.LastActivity != tLater || u.LastIP != "10.0.1.3" {
		t.Fatalf("2h later should touch: ac.LastUsed=%d u.LastActivity=%d u.LastIP=%q, want %d / %d / 10.0.1.3",
			ac.LastUsed, u.LastActivity, u.LastIP, tLater, tLater)
	}

	// 6. Password fallback in checkAuth throttles TouchUserActivity: first use updates,
	// 10 min later does NOT write, 2 hours later updates.
	createFastUser(t, st, "bob", "password123")
	tBob1 := cur.Unix()
	rec = postJSONFromIP(t, h, "/api.php", "10.0.2.1:4444",
		`{"username":"bob","auth":"password123","mode":"update","links":[{"id":"bob001"}]}`)
	if got := decodeResp(t, rec); got.Success != "1 links updated" {
		t.Fatalf("bob first fallback sync = %+v", got)
	}
	bob, _ := st.GetUserByUsername(ctx, "bob")
	if bob.LastActivity != tBob1 || bob.LastIP != "10.0.2.1" {
		t.Fatalf("bob after first fallback: LastActivity=%d LastIP=%q, want %d / 10.0.2.1",
			bob.LastActivity, bob.LastIP, tBob1)
	}

	cur = cur.Add(10 * time.Minute)
	rec = postJSONFromIP(t, h, "/api.php", "10.0.2.2:4444",
		`{"username":"bob","auth":"password123","mode":"read","links":[{"id":"bob001"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob 10m sync status = %d", rec.Code)
	}
	bob, _ = st.GetUserByUsername(ctx, "bob")
	if bob.LastActivity != tBob1 || bob.LastIP != "10.0.2.1" {
		t.Fatalf("bob 10m later should be throttled: LastActivity=%d LastIP=%q", bob.LastActivity, bob.LastIP)
	}

	cur = cur.Add(2 * time.Hour)
	tBob2 := cur.Unix()
	rec = postJSONFromIP(t, h, "/api.php", "10.0.2.3:4444",
		`{"username":"bob","auth":"password123","mode":"read","links":[{"id":"bob001"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob 2h sync status = %d", rec.Code)
	}
	bob, _ = st.GetUserByUsername(ctx, "bob")
	if bob.LastActivity != tBob2 || bob.LastIP != "10.0.2.3" {
		t.Fatalf("bob 2h later should touch: LastActivity=%d LastIP=%q, want %d / 10.0.2.3",
			bob.LastActivity, bob.LastIP, tBob2)
	}

	// 7. accountLogin atomically updates user.lastlogin, user.lastactivity, user.lastip,
	// and subsequent account API calls throttle TouchLoginUsage (10m no-op, 2h updates).
	cur = cur.Add(30 * time.Second)
	tLogin := cur.Unix()
	rec = postJSONFromIP(t, h, "/account.php", "10.0.3.1:5555",
		`{"username":"bob","password":"password123","mode":"login"}`)
	loginResp := decodeResp(t, rec)
	if loginResp.Success != "login hash added" {
		t.Fatalf("accountLogin = %+v", loginResp)
	}
	token := loginResp.Login
	bob, _ = st.GetUserByUsername(ctx, "bob")
	sess, err := st.FindLoginSession(ctx, "bob", token)
	if err != nil {
		t.Fatal(err)
	}
	if bob.LastLogin != tLogin || bob.LastActivity != tLogin || bob.LastIP != "10.0.3.1" || sess.LastLogin != tLogin {
		t.Fatalf("after login: bob=(%d,%d,%q) sess.LastLogin=%d, want %d / 10.0.3.1",
			bob.LastLogin, bob.LastActivity, bob.LastIP, sess.LastLogin, tLogin)
	}

	// 10 minutes later: throttled (no write).
	cur = cur.Add(10 * time.Minute)
	rec = postJSONFromIP(t, h, "/account.php", "10.0.3.2:5555",
		`{"username":"bob","login":"`+token+`","mode":"devices"}`)
	if rec.Body.String() != "[]" {
		t.Fatalf("account devices 10m = %q", rec.Body.String())
	}
	bob, _ = st.GetUserByUsername(ctx, "bob")
	sess, _ = st.FindLoginSession(ctx, "bob", token)
	if sess.LastLogin != tLogin || bob.LastActivity != tLogin || bob.LastIP != "10.0.3.1" {
		t.Fatalf("account 10m later should be throttled: sess.LastLogin=%d bob=(%d,%q)",
			sess.LastLogin, bob.LastActivity, bob.LastIP)
	}

	// 2 hours later: updates sess.LastLogin, bob.LastActivity, bob.LastIP.
	cur = cur.Add(2 * time.Hour)
	tAccountLater := cur.Unix()
	rec = postJSONFromIP(t, h, "/account.php", "10.0.3.3:5555",
		`{"username":"bob","login":"`+token+`","mode":"devices"}`)
	if rec.Body.String() != "[]" {
		t.Fatalf("account devices 2h = %q", rec.Body.String())
	}
	bob, _ = st.GetUserByUsername(ctx, "bob")
	sess, _ = st.FindLoginSession(ctx, "bob", token)
	if sess.LastLogin != tAccountLater || bob.LastActivity != tAccountLater || bob.LastIP != "10.0.3.3" {
		t.Fatalf("account 2h later should touch: sess.LastLogin=%d bob=(%d,%q), want %d / 10.0.3.3",
			sess.LastLogin, bob.LastActivity, bob.LastIP, tAccountLater)
	}
}

func TestHealthz(t *testing.T) {
	t.Run("ok_GET_and_HEAD", func(t *testing.T) {
		_, h := newTestHandler(t, false)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("GET /healthz Content-Type = %q, want application/json", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET /healthz Cache-Control = %q, want no-store", cc)
		}
		if body := rec.Body.String(); body != `{"status":"ok"}` {
			t.Fatalf("GET /healthz body = %q, want %q", body, `{"status":"ok"}`)
		}

		headRec := httptest.NewRecorder()
		headReq := httptest.NewRequest(http.MethodHead, "/healthz", nil)
		h.ServeHTTP(headRec, headReq)
		if headRec.Code != http.StatusOK {
			t.Fatalf("HEAD /healthz status = %d, want 200", headRec.Code)
		}
		if ct := headRec.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("HEAD /healthz Content-Type = %q, want application/json", ct)
		}
		if cc := headRec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("HEAD /healthz Cache-Control = %q, want no-store", cc)
		}
		if headRec.Body.Len() != 0 {
			t.Fatalf("HEAD /healthz body = %q, want empty", headRec.Body.String())
		}
	})

	t.Run("ping_error_returns_503_and_logs", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))
		ms := &mockStore{pingErr: errors.New("sqlite unavailable")}
		h := NewServer(ms, false, WithLogger(logger)).Handler()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET /healthz error status = %d, want 503", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("GET /healthz error Content-Type = %q, want application/json", ct)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET /healthz error Cache-Control = %q, want no-store", cc)
		}
		if body := rec.Body.String(); body != `{"status":"error"}` {
			t.Fatalf("GET /healthz error body = %q, want %q", body, `{"status":"error"}`)
		}
		assertLogged(t, &buf, "ERROR", "ping", "sqlite unavailable")
		recs := decodeLogRecords(t, &buf)
		if len(recs) != 1 || recs[0].Msg != "health check failed" {
			t.Fatalf("unexpected log records: %+v", recs)
		}

		headRec := httptest.NewRecorder()
		headReq := httptest.NewRequest(http.MethodHead, "/healthz", nil)
		h.ServeHTTP(headRec, headReq)
		if headRec.Code != http.StatusServiceUnavailable {
			t.Fatalf("HEAD /healthz error status = %d, want 503", headRec.Code)
		}
		if cc := headRec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("HEAD /healthz error Cache-Control = %q, want no-store", cc)
		}
		if headRec.Body.Len() != 0 {
			t.Fatalf("HEAD /healthz error body = %q, want empty", headRec.Body.String())
		}
	})
}

func TestTrustedProxiesClientIPAndRateLimitIsolation(t *testing.T) {
	ctx := context.Background()

	postWithHeaders := func(t *testing.T, h http.Handler, path, remoteAddr string, headers http.Header, payload string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"data": {payload}, "type": {"json"}}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, vals := range headers {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	t.Run("untrusted_peer_ignores_forwarded_headers_for_lastip_and_ratelimit", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "untrusted.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })

		srv := NewServer(st, true,
			WithLogger(slog.New(slog.DiscardHandler)),
			WithTrustedProxies([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}),
		)
		h := srv.Handler()

		hdr := http.Header{
			"X-Forwarded-For": {"203.0.113.50"},
			"X-Real-Ip":       {"203.0.113.51"},
		}
		rec := postWithHeaders(t, h, "/api.php", "198.51.100.7:4321", hdr,
			`{"username":"alice","password":"password123","dev":"test","mode":"create"}`)
		if got := decodeResp(t, rec); got.Success != "account created" {
			t.Fatalf("create = %+v", got)
		}
		u, err := st.GetUserByUsername(ctx, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if u.LastIP != "198.51.100.7" {
			t.Fatalf("untrusted peer LastIP = %q, want 198.51.100.7", u.LastIP)
		}

		// Failed logins from the same untrusted peer with rotating spoofed XFF
		// headers must still hit the peer's rate limit.
		createFastUser(t, st, "target", "correctpass")
		for i := range defaultAuthIPUserLimit {
			spoofHdr := http.Header{
				"X-Forwarded-For": {fmt.Sprintf("203.0.113.%d", i+1)},
				"X-Real-Ip":       {fmt.Sprintf("203.0.113.%d", i+100)},
			}
			rec := postWithHeaders(t, h, "/account.php", "198.51.100.9:5000", spoofHdr,
				`{"username":"target","password":"wrong","mode":"login"}`)
			if rec.Code != http.StatusOK {
				t.Fatalf("attempt %d status = %d, want 200", i+1, rec.Code)
			}
		}
		blocked := postWithHeaders(t, h, "/account.php", "198.51.100.9:5000",
			http.Header{"X-Forwarded-For": {"203.0.113.250"}},
			`{"username":"target","password":"wrong","mode":"login"}`)
		if blocked.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for untrusted peer spoofing XFF, got %d (%s)", blocked.Code, blocked.Body.String())
		}
	})

	t.Run("trusted_proxy_clientIP_extraction_cases", func(t *testing.T) {
		proxies := []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("fe80::/10"),
		}
		srv := NewServer(&mockStore{}, false, WithTrustedProxies(proxies))
		// Mutate caller slice after construction to confirm defensive cloning.
		proxies[0] = netip.MustParsePrefix("192.0.2.0/24")

		cases := []struct {
			name       string
			remoteAddr string
			headers    http.Header
			want       string
		}{
			{
				name:       "single_hop_xff",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Forwarded-For": {"203.0.113.5"}},
				want:       "203.0.113.5",
			},
			{
				name:       "multi_hop_with_spoofed_prefix",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Forwarded-For": {"1.1.1.1, 203.0.113.5, 10.0.0.2"}},
				want:       "203.0.113.5",
			},
			{
				name:       "multiple_xff_header_lines",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Forwarded-For": {"1.1.1.1", "203.0.113.9, 10.0.0.2"}},
				want:       "203.0.113.9",
			},
			{
				name:       "trailing_comma_xff",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Forwarded-For": {"203.0.113.5, "}},
				want:       "203.0.113.5",
			},
			{
				name:       "leading_repeated_and_trailing_commas_xff",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Forwarded-For": {", 203.0.113.5, , 10.0.0.2,"}},
				want:       "203.0.113.5",
			},
			{
				name:       "all_trusted_xff_returns_peer",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Forwarded-For": {"10.0.0.1, 10.0.0.2"}},
				want:       "127.0.0.1",
			},
			{
				name:       "malformed_rightmost_hop_falls_back_to_peer",
				remoteAddr: "127.0.0.1:1234",
				headers: http.Header{
					"X-Forwarded-For": {"1.1.1.1, garbage"},
					"X-Real-Ip":       {"203.0.113.77"},
				},
				want: "127.0.0.1",
			},
			{
				name:       "x_real_ip_fallback_when_xff_absent",
				remoteAddr: "127.0.0.1:1234",
				headers:    http.Header{"X-Real-Ip": {"203.0.113.88"}},
				want:       "203.0.113.88",
			},
			{
				name:       "x_real_ip_fallback_when_xff_blank",
				remoteAddr: "127.0.0.1:1234",
				headers: http.Header{
					"X-Forwarded-For": {"   "},
					"X-Real-Ip":       {"203.0.113.89"},
				},
				want: "203.0.113.89",
			},
			{
				name:       "x_real_ip_fallback_when_xff_only_commas",
				remoteAddr: "127.0.0.1:1234",
				headers: http.Header{
					"X-Forwarded-For": {" , , "},
					"X-Real-Ip":       {"203.0.113.90"},
				},
				want: "203.0.113.90",
			},
			{
				name:       "ipv4_mapped_ipv6_peer_matches_ipv4_trusted_proxy",
				remoteAddr: "[::ffff:127.0.0.1]:1234",
				headers:    http.Header{"X-Forwarded-For": {"203.0.113.42"}},
				want:       "203.0.113.42",
			},
			{
				name:       "zoned_ipv6_peer_matches_trusted_prefix_with_zoned_xff",
				remoteAddr: "[fe80::1%eth0]:1234",
				headers:    http.Header{"X-Forwarded-For": {"2001:db8::1%eth0"}},
				want:       "2001:db8::1",
			},
			{
				name:       "zoned_ipv6_peer_skips_zoned_trusted_hop_in_xff",
				remoteAddr: "[fe80::1%eth0]:1234",
				headers:    http.Header{"X-Forwarded-For": {"2001:db8::1%eth0, fe80::2%eth0"}},
				want:       "2001:db8::1",
			},
			{
				name:       "zoned_ipv6_peer_all_trusted_zoned_xff_returns_peer_without_zone",
				remoteAddr: "[fe80::1%eth0]:1234",
				headers:    http.Header{"X-Forwarded-For": {"fe80::2%eth0"}},
				want:       "fe80::1",
			},
			{
				name:       "zoned_ipv6_x_real_ip_normalized_without_zone",
				remoteAddr: "[fe80::1%eth0]:1234",
				headers:    http.Header{"X-Real-Ip": {"2001:db8::9%eth0"}},
				want:       "2001:db8::9",
			},
			{
				name:       "untrusted_zoned_ipv6_peer_normalized_without_zone",
				remoteAddr: "[2001:db8::5%eth0]:1234",
				headers:    http.Header{"X-Forwarded-For": {"203.0.113.5"}},
				want:       "2001:db8::5",
			},
			{
				name:       "untrusted_peer_even_if_xff_present",
				remoteAddr: "198.51.100.2:1234",
				headers:    http.Header{"X-Forwarded-For": {"203.0.113.5"}},
				want:       "198.51.100.2",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/api.php", nil)
				req.RemoteAddr = tc.remoteAddr
				for k, vals := range tc.headers {
					for _, v := range vals {
						req.Header.Add(k, v)
					}
				}
				if got := srv.clientIP(req); got != tc.want {
					t.Fatalf("clientIP() = %q, want %q", got, tc.want)
				}
			})
		}

		// Verify WithTrustedProxies normalizes IPv4-mapped IPv6 prefixes >= /96,
		// strips zones, and skips invalid or < /96 IPv4-mapped IPv6 prefixes.
		mappedSrv := NewServer(&mockStore{}, false, WithTrustedProxies([]netip.Prefix{
			{},
			netip.MustParsePrefix("::ffff:10.0.0.1/64"),
			netip.MustParsePrefix("::ffff:127.0.0.1/128"),
			netip.PrefixFrom(netip.MustParseAddr("fe80::1%eth0"), 10),
		}))
		req := httptest.NewRequest(http.MethodPost, "/api.php", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		req.Header.Set("X-Forwarded-For", "203.0.113.55")
		if got := mappedSrv.clientIP(req); got != "203.0.113.55" {
			t.Fatalf("mapped trusted prefix clientIP() = %q, want 203.0.113.55", got)
		}
		reqShort := httptest.NewRequest(http.MethodPost, "/api.php", nil)
		reqShort.RemoteAddr = "10.0.0.1:9999"
		reqShort.Header.Set("X-Forwarded-For", "203.0.113.56")
		if got := mappedSrv.clientIP(reqShort); got != "10.0.0.1" {
			t.Fatalf("<96 mapped prefix should be skipped; clientIP() = %q, want 10.0.0.1", got)
		}
		reqZoned := httptest.NewRequest(http.MethodPost, "/api.php", nil)
		reqZoned.RemoteAddr = "[fe80::5%eth0]:9999"
		reqZoned.Header.Set("X-Forwarded-For", "2001:db8::2%eth0")
		if got := mappedSrv.clientIP(reqZoned); got != "2001:db8::2" {
			t.Fatalf("zoned trusted prefix clientIP() = %q, want 2001:db8::2", got)
		}
	})

	t.Run("lastip_recorded_on_create_and_login_and_ratelimit_isolated", func(t *testing.T) {
		st, err := store.Open(filepath.Join(t.TempDir(), "trusted.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })

		srv := NewServer(st, true,
			WithLogger(slog.New(slog.DiscardHandler)),
			WithTrustedProxies([]netip.Prefix{
				netip.MustParsePrefix("127.0.0.1/32"),
				netip.MustParsePrefix("10.0.0.0/8"),
			}),
		)
		h := srv.Handler()

		// 1. Account creation via trusted proxy records forwarded client IP as lastip.
		rec := postWithHeaders(t, h, "/api.php", "127.0.0.1:5000",
			http.Header{"X-Forwarded-For": {"203.0.113.5"}},
			`{"username":"proxied","password":"password123","dev":"test","mode":"create"}`)
		if got := decodeResp(t, rec); got.Success != "account created" {
			t.Fatalf("create = %+v", got)
		}
		u, err := st.GetUserByUsername(ctx, "proxied")
		if err != nil {
			t.Fatal(err)
		}
		if u.LastIP != "203.0.113.5" {
			t.Fatalf("create LastIP = %q, want 203.0.113.5", u.LastIP)
		}

		// 2. Login via trusted proxy chain records forwarded client IP as lastip.
		rec = postWithHeaders(t, h, "/account.php", "127.0.0.1:5001",
			http.Header{"X-Forwarded-For": {"1.1.1.1, 203.0.113.6, 10.0.0.2"}},
			`{"username":"proxied","password":"password123","mode":"login"}`)
		if got := decodeResp(t, rec); got.Success != "login hash added" {
			t.Fatalf("login = %+v", got)
		}
		u, err = st.GetUserByUsername(ctx, "proxied")
		if err != nil {
			t.Fatal(err)
		}
		if u.LastIP != "203.0.113.6" {
			t.Fatalf("login LastIP = %q, want 203.0.113.6", u.LastIP)
		}

		// 3. Rate-limit isolation behind the same trusted proxy:
		// 30 failed password logins from 203.0.113.10 hit 429, while 203.0.113.20
		// through the same proxy 127.0.0.1 still succeeds.
		createFastUser(t, st, "victim", "secretpass1")
		for i := range defaultAuthIPUserLimit {
			rec := postWithHeaders(t, h, "/account.php", "127.0.0.1:6000",
				http.Header{"X-Forwarded-For": {"203.0.113.10"}},
				`{"username":"victim","password":"wrong","mode":"login"}`)
			if rec.Code != http.StatusOK {
				t.Fatalf("client A attempt %d status = %d, want 200", i+1, rec.Code)
			}
		}

		recBlocked := postWithHeaders(t, h, "/account.php", "127.0.0.1:6000",
			http.Header{"X-Forwarded-For": {"203.0.113.10"}},
			`{"username":"victim","password":"secretpass1","mode":"login"}`)
		if recBlocked.Code != http.StatusTooManyRequests {
			t.Fatalf("client A after 30 failures status = %d, want 429", recBlocked.Code)
		}

		recOther := postWithHeaders(t, h, "/account.php", "127.0.0.1:6000",
			http.Header{"X-Forwarded-For": {"203.0.113.20"}},
			`{"username":"victim","password":"secretpass1","mode":"login"}`)
		if recOther.Code != http.StatusOK {
			t.Fatalf("client B through same proxy status = %d, want 200 (%s)", recOther.Code, recOther.Body.String())
		}
		if got := decodeResp(t, recOther); got.Success != "login hash added" {
			t.Fatalf("client B login = %+v, want login hash added", got)
		}
		victim, err := st.GetUserByUsername(ctx, "victim")
		if err != nil {
			t.Fatal(err)
		}
		if victim.LastIP != "203.0.113.20" {
			t.Fatalf("victim LastIP = %q, want 203.0.113.20", victim.LastIP)
		}
	})
}
