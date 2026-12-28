// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package api

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/rezhajulio/synccit-go/internal/auth"
	"github.com/rezhajulio/synccit-go/internal/store"
)

// handleAccount implements the account API (account.php, X-Revision: 1):
// JSON and XML only, authenticated by login token instead of device code.
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-API", "1")
	w.Header().Set("X-Revision", "1")

	req, f, hasData, cleanup, ok := parseDataRequest(w, r)
	defer cleanup()
	if !ok {
		return
	}
	if !hasData {
		// The original calls xerror("no post data") with no mode: plain text.
		writeError(w, formatText, "no post data")
		return
	}

	switch req.Mode {
	case "create":
		s.createAccount(w, r, req, f)
		return
	case "login":
		s.accountLogin(w, r, req, f)
		return
	}

	token := req.Login
	if token == "" {
		token = req.Auth
	}
	sess, err := s.store.FindLoginSession(r.Context(), req.Username, token)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, f, "not authorized")
		return
	}
	if err != nil {
		s.writeStoreError(w, f, "find login session failed", "FindLoginSession", err)
		return
	}
	now := s.nowUnix()
	if sess.LastLogin == 0 || now-sess.LastLogin >= activityTouchInterval {
		if touchErr := s.store.TouchLoginUsage(r.Context(), sess.ID, sess.UserID, now, s.clientIP(r)); touchErr != nil {
			s.logger.Warn("touch login usage failed", "op", "TouchLoginUsage", "err", touchErr)
		}
	}

	switch req.Mode {
	case "delete":
		if len(req.Devices) > maxDevicesPerRequest {
			writeErrorStatus(w, http.StatusRequestEntityTooLarge, f, "too many devices")
			return
		}
		if _, err := s.store.DeleteAuthCodes(r.Context(), sess.UserID, req.Username, req.Devices); err != nil {
			// The original ignores delete errors in the wire response; log at Warn.
			s.logger.Warn("delete auth codes failed", "op", "DeleteAuthCodes", "err", err)
		}
		// Yes, the original really does answer "N links updated" for a
		// device delete — copy-paste quirk preserved for compatibility.
		writeSuccess(w, f, fmt.Sprintf("%d links updated", len(req.Devices)))
	case "history":
		links, err := s.store.RecentLinks(r.Context(), sess.UserID)
		if err != nil {
			s.writeStoreError(w, f, "recent links failed", "RecentLinks", err)
			return
		}
		writeAccountHistory(w, f, links)
	case "devices":
		codes, err := s.store.ListAuthCodesByUserID(r.Context(), sess.UserID)
		if err != nil {
			s.writeStoreError(w, f, "list auth codes failed", "ListAuthCodesByUserID", err)
			return
		}
		writeDevices(w, f, codes)
	case "addauth":
		if len(req.Device) > maxDeviceLen {
			writeError(w, f, "device name too long")
			return
		}
		// Account-API addauth is authorized by the login token; no password.
		code, err := s.addAuthCode(r.Context(), sess.UserID, req.Username, req.Device, req.Dev)
		if err != nil {
			s.writeStoreError(w, f, "add auth code failed", "InsertAuthCode", err)
			return
		}
		writeDevice(w, f, req.Device, code)
	default:
		// The original falls through with an empty response.
	}
}

// accountLogin implements mode=login: verify username+password and mint a
// login token stored in logincodes.
func (s *Server) accountLogin(w http.ResponseWriter, r *http.Request, req *requestData, f format) {
	if limited, retryAfter := s.authRateLimited(r, req.Username); limited {
		writeTooManyRequests(w, f, retryAfter)
		return
	}
	u, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if errors.Is(err, store.ErrNotFound) {
		if _, ok, retryAfter := s.reserveAuthAttempt(r, req.Username); !ok {
			writeTooManyRequests(w, f, retryAfter)
			return
		}
		writeError(w, f, "user not found")
		return
	}
	if err != nil {
		s.writeStoreError(w, f, "get user failed", "GetUserByUsername", err)
		return
	}
	matched, limited, retryAfter, canceled := s.verifyPasswordRateLimited(r, u, req.Username, req.Password)
	if canceled {
		writeErrorStatus(w, http.StatusServiceUnavailable, f, "request canceled")
		return
	}
	if limited {
		writeTooManyRequests(w, f, retryAfter)
		return
	}
	if !matched {
		writeError(w, f, "username or password incorrect")
		return
	}
	token, err := auth.GenerateLoginToken()
	if err != nil {
		s.logger.Error("generate login token failed", "op", "GenerateLoginToken", "err", err)
		writeError(w, f, "database error")
		return
	}
	if err := s.store.RecordLogin(r.Context(), u.ID, token, s.nowUnix(), s.clientIP(r)); err != nil {
		s.writeStoreError(w, f, "record login failed", "RecordLogin", err)
		return
	}
	writeLogin(w, f, token)
}

type historyJSON struct {
	ID           string `json:"id"`
	LastVisit    string `json:"lastvisit"`
	Comments     string `json:"comments"`
	CommentVisit string `json:"commentvisit"`
	Type         string `json:"type"`
}

func writeAccountHistory(w http.ResponseWriter, f format, links []*store.Link) {
	if len(links) == 0 {
		if f == formatXML {
			w.Header().Set("Content-Type", "application/rss+xml")
			_, _ = w.Write([]byte(xmlDoc(`<synccit><links></links></synccit>`)))
		} else {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
		}
		return
	}
	if f == formatXML {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(xmlDoc(linksXML(links))))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	out := make([]historyJSON, 0, len(links))
	for _, l := range links {
		j := toLinkJSON(l)
		out = append(out, historyJSON{j.ID, j.LastVisit, j.Comments, j.CommentVisit, "link"})
	}
	_, _ = w.Write([]byte(marshalJSON(out)))
}

type deviceJSON struct {
	Auth      string `json:"auth"`
	Device    string `json:"device"`
	Created   string `json:"created"`
	CreatedBy string `json:"createdby"`
}

func writeDevices(w http.ResponseWriter, f format, codes []*store.AuthCode) {
	if f == formatXML {
		w.Header().Set("Content-Type", "application/rss+xml")
		if len(codes) == 0 {
			_, _ = w.Write([]byte(xmlDoc(`<synccit><devices></devices></synccit>`)))
			return
		}
		var b strings.Builder
		b.WriteString("<synccit><devices>")
		for _, c := range codes {
			createdBy := c.CreatedBy
			if createdBy == "" {
				createdBy = "synccit.com"
			}
			b.WriteString("<device><auth>" + xmlEscape(c.AuthHash) + "</auth><device>" +
				xmlEscape(c.Description) + "</device><created>" + strconv.FormatInt(c.Created, 10) +
				"</created><createdby>" + xmlEscape(createdBy) + "</createdby></device>")
		}
		b.WriteString("</devices></synccit>")
		_, _ = w.Write([]byte(xmlDoc(b.String())))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if len(codes) == 0 {
		_, _ = w.Write([]byte("[]"))
		return
	}
	out := make([]deviceJSON, 0, len(codes))
	for _, c := range codes {
		createdBy := c.CreatedBy
		if createdBy == "" {
			createdBy = "synccit.com"
		}
		out = append(out, deviceJSON{
			Auth:      c.AuthHash,
			Device:    c.Description,
			Created:   strconv.FormatInt(c.Created, 10),
			CreatedBy: createdBy,
		})
	}
	_, _ = w.Write([]byte(marshalJSON(out)))
}

// ---- apps API ----

type appJSON struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Link        string `json:"link"`
	Platform    string `json:"platform"`
}

// handleApps implements apps.php: JSON only, optional platform filter taken
// from the `data` POST field.
func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	cleanup, err := parseFormRequest(w, r)
	defer cleanup()
	if err != nil {
		writeFormParseError(w, formatJSON, err)
		return
	}
	platform := ""
	if data := r.PostForm.Get("data"); data != "" {
		var payload struct {
			Platform string `json:"platform"`
		}
		if err := json.Unmarshal([]byte(data), &payload); err == nil {
			platform = payload.Platform
		}
	}
	apps, err := s.store.ListApps(r.Context(), platform)
	if err != nil {
		s.logger.Error("list apps failed", "op", "ListApps", "err", err)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
		return
	}
	out := make([]appJSON, 0, len(apps))
	for _, a := range apps {
		out = append(out, appJSON{a.Name, a.Description, a.Link, a.Platform})
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(marshalJSON(out)))
}
