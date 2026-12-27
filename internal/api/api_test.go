// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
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
	id, err := st.CreateUser(username, hash, "", 1000, "test", "")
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
	id, err := st.CreateUser(username, hash, "", 1000, "test", "")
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
	if err := st.InsertAuthCode(uid, "james", "9m89x0", "test device", 1000, "test"); err != nil {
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
	u, err := st.GetUserByUsername("newuser")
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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")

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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")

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
	_ = st.InsertApp("Android App", "for android", "https://example.com/android", "android")
	_ = st.InsertApp("iOS App", "for ios", "https://example.com/ios", "ios")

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
	if _, err := st.CreateUser(username, legacyStored, "", 1000, "import", ""); err != nil {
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
	u, err := st.GetUserByUsername("legacy1")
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
	u, _ = st.GetUserByUsername("legacy2")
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
	u, _ = st.GetUserByUsername("legacy3")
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
	if err := st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test"); err != nil {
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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")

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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")
	_ = st.InsertApp("Android App", "for android", "https://example.com/android", "android")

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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")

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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")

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
	if err := st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test"); err != nil {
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
	_ = st.InsertAuthCode(uid, "james", "9m89x0", "browser", 1000, "test")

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
	links, err := st.ReadLinks(uid, []string{"valid1"})
	if err != nil || len(links) != 1 {
		t.Fatalf("ReadLinks valid1 = %+v, err %v", links, err)
	}
	if len(links[0].Developers) > maxDevLen || !utf8.ValidString(links[0].Developers) {
		t.Fatalf("truncated dev invalid: len=%d valid=%v", len(links[0].Developers), utf8.ValidString(links[0].Developers))
	}
}

