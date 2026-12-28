// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/rezhajulio/synccit-go/internal/store"
)

// authIdentity is the result of a successful sync-API checkAuth().
type authIdentity struct {
	userID int64
	device string
}

// checkAuth mirrors the original: try the device auth code first, then fall
// back to the account password (device becomes "none").
func (s *Server) checkAuth(w http.ResponseWriter, r *http.Request, username, authStr string, f format) (authIdentity, bool) {
	ac, err := s.store.FindAuthCode(r.Context(), username, authStr)
	if err == nil {
		now := s.nowUnix()
		if ac.LastUsed == 0 || now-ac.LastUsed >= activityTouchInterval {
			if touchErr := s.store.TouchAuthCodeUsage(r.Context(), ac.ID, ac.UserID, now, s.clientIP(r)); touchErr != nil {
				s.logger.Warn("touch auth code usage failed", "op", "TouchAuthCodeUsage", "err", touchErr)
			}
		}
		return authIdentity{userID: ac.UserID, device: ac.Description}, true
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.writeStoreError(w, f, "find auth code failed", "FindAuthCode", err)
		return authIdentity{}, false
	}
	if limited, retryAfter := s.authRateLimited(r, username); limited {
		writeTooManyRequests(w, f, retryAfter)
		return authIdentity{}, false
	}
	u, err := s.store.GetUserByUsername(r.Context(), username)
	if errors.Is(err, store.ErrNotFound) {
		if _, ok, retryAfter := s.reserveAuthAttempt(r, username); !ok {
			writeTooManyRequests(w, f, retryAfter)
			return authIdentity{}, false
		}
		writeError(w, f, "not authorized")
		return authIdentity{}, false
	}
	if err != nil {
		s.writeStoreError(w, f, "get user failed", "GetUserByUsername", err)
		return authIdentity{}, false
	}
	matched, limited, retryAfter, canceled := s.verifyPasswordRateLimited(r, u, username, authStr)
	if canceled {
		writeErrorStatus(w, http.StatusServiceUnavailable, f, "request canceled")
		return authIdentity{}, false
	}
	if limited {
		writeTooManyRequests(w, f, retryAfter)
		return authIdentity{}, false
	}
	if matched {
		now := s.nowUnix()
		if u.LastActivity == 0 || now-u.LastActivity >= activityTouchInterval {
			if touchErr := s.store.TouchUserActivity(r.Context(), u.ID, now, s.clientIP(r)); touchErr != nil {
				s.logger.Warn("touch user activity failed", "op", "TouchUserActivity", "err", touchErr)
			}
		}
		return authIdentity{userID: u.ID, device: "none"}, true
	}
	writeError(w, f, "not authorized")
	return authIdentity{}, false
}

// syncAddAuth implements mode=addauth on the sync API: authenticate with the
// account password and mint a new device auth code.
func (s *Server) syncAddAuth(w http.ResponseWriter, r *http.Request, req *requestData, f format) {
	if len(req.Device) > maxDeviceLen {
		writeError(w, f, "device name too long")
		return
	}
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
	code, err := s.addAuthCode(r.Context(), u.ID, u.Username, req.Device, req.Dev)
	if err != nil {
		s.writeStoreError(w, f, "add auth code failed", "InsertAuthCode", err)
		return
	}
	writeDevice(w, f, req.Device, code)
}

type updateBatch struct {
	byID  map[string]*store.LinkUpdate
	order []string
}

func newUpdateBatch() *updateBatch {
	return &updateBatch{byID: make(map[string]*store.LinkUpdate)}
}

func (b *updateBatch) getOrCreate(id string) *store.LinkUpdate {
	if u, ok := b.byID[id]; ok {
		return u
	}
	u := &store.LinkUpdate{LinkID: id}
	b.byID[id] = u
	b.order = append(b.order, id)
	return u
}

func (b *updateBatch) setComment(u *store.LinkUpdate, count int64) {
	if u.HasComment {
		u.CommentCount = max(u.CommentCount, count)
	} else {
		u.HasComment = true
		u.CommentCount = count
	}
}

func (b *updateBatch) slice() []store.LinkUpdate {
	out := make([]store.LinkUpdate, 0, len(b.order))
	for _, id := range b.order {
		out = append(out, *b.byID[id])
	}
	return out
}

func (b *updateBatch) len() int {
	return len(b.order)
}

// buildUpdates folds parsed link inputs into an ordered update batch like the
// PHP code: a present comments value > -1 is a comment update (plus a link
// mark when `both` is set); anything else is a link mark only. Duplicate link
// entries keep the maximum comment count.
func buildUpdates(links []linkInput) *updateBatch {
	batch := newUpdateBatch()
	for _, l := range links {
		if len(l.ID) > maxLinkIDLen {
			continue
		}
		u := batch.getOrCreate(l.ID)
		if l.CommentsPresent && l.Comments > -1 {
			batch.setComment(u, l.Comments)
			if l.Both {
				u.MarkLink = true
			}
		} else {
			u.MarkLink = true
		}
	}
	return batch
}

type linkJSON struct {
	ID           string `json:"id"`
	LastVisit    string `json:"lastvisit"`
	Comments     string `json:"comments"`
	CommentVisit string `json:"commentvisit"`
}

func toLinkJSON(l *store.Link) linkJSON {
	return linkJSON{
		ID:           l.LinkID,
		LastVisit:    strconv.FormatInt(l.LastVisit, 10),
		Comments:     strconv.FormatInt(l.LastCommentCount, 10),
		CommentVisit: strconv.FormatInt(l.LastCommentTime, 10),
	}
}

func linksXML(links []*store.Link) string {
	var b strings.Builder
	b.WriteString("<synccit><links>")
	for _, l := range links {
		j := toLinkJSON(l)
		b.WriteString("<link><id>" + xmlEscape(j.ID) + "</id><lastvisit>" + j.LastVisit +
			"</lastvisit><comments>" + j.Comments + "</comments><commentvisit>" + j.CommentVisit +
			"</commentvisit></link>")
	}
	b.WriteString("</links></synccit>")
	return b.String()
}

// writeLinks writes read/history output in the requested format, including
// the original empty-result behavior per format.
func writeLinks(w http.ResponseWriter, f format, links []*store.Link) {
	if len(links) == 0 {
		switch f {
		case formatJSON:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
		case formatXML:
			w.Header().Set("Content-Type", "application/rss+xml")
			_, _ = w.Write([]byte(xmlDoc(`<synccit><links></links></synccit>`)))
		default:
			writeError(w, formatText, "no links found")
		}
		return
	}
	switch f {
	case formatJSON:
		w.Header().Set("Content-Type", "application/json")
		out := make([]linkJSON, 0, len(links))
		for _, l := range links {
			out = append(out, toLinkJSON(l))
		}
		_, _ = w.Write([]byte(marshalJSON(out)))
	case formatXML:
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(xmlDoc(linksXML(links))))
	default:
		var b strings.Builder
		for _, l := range links {
			fmt.Fprintf(&b, "%s:%d;%d:%d,\n", l.LinkID, l.LastVisit, l.LastCommentCount, l.LastCommentTime)
		}
		_, _ = w.Write([]byte(b.String()))
	}
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-API", "1")
	w.Header().Set("X-Revision", "12")

	req, f, hasData, cleanup, ok := parseDataRequest(w, r)
	defer cleanup()
	if !ok {
		return
	}
	if !hasData {
		s.handleSyncPlain(w, r)
		return
	}

	switch req.Mode {
	case "create":
		s.createAccount(w, r, req, f)
		return
	case "addauth":
		s.syncAddAuth(w, r, req, f)
		return
	}

	identity, authed := s.checkAuth(w, r, req.Username, req.Auth, f)
	if !authed {
		return
	}

	switch req.Mode {
	case "update":
		if len(req.Links) > maxLinksPerRequest {
			writeErrorStatus(w, http.StatusRequestEntityTooLarge, f, "too many links")
			return
		}
		batch := buildUpdates(req.Links)
		if err := s.store.UpsertLinks(r.Context(), identity.userID, req.Dev, identity.device, batch.slice(), s.nowUnix()); err != nil {
			s.writeStoreError(w, f, "upsert links failed", "UpsertLinks", err)
			return
		}
		// The original counts map entries, including ids the insert loop
		// skips for being too short.
		writeSuccess(w, f, fmt.Sprintf("%d links updated", batch.len()))
	case "history":
		links, err := s.store.HistoryLinks(r.Context(), identity.userID, req.Time, req.Offset)
		if err != nil {
			s.writeStoreError(w, f, "history links failed", "HistoryLinks", err)
			return
		}
		writeLinks(w, f, links)
	default: // "read" and anything else
		if len(req.Links) == 0 {
			writeError(w, f, "no links requested")
			return
		}
		if len(req.Links) > maxLinksPerRequest {
			writeErrorStatus(w, http.StatusRequestEntityTooLarge, f, "too many links")
			return
		}
		ids := make([]string, 0, len(req.Links))
		for _, l := range req.Links {
			if len(l.ID) > maxLinkIDLen {
				continue
			}
			ids = append(ids, l.ID)
		}
		links, err := s.store.ReadLinks(r.Context(), identity.userID, ids)
		if err != nil {
			s.writeStoreError(w, f, "read links failed", "ReadLinks", err)
			return
		}
		writeLinks(w, f, links)
	}
}

// splitPlainList mirrors the PHP plaintext parsing: a value without a comma
// is a one-element list (even when empty).
func splitPlainList(v string) []string {
	if !strings.Contains(v, ",") {
		return []string{v}
	}
	return strings.Split(v, ",")
}

func (s *Server) handleSyncPlain(w http.ResponseWriter, r *http.Request) {
	_, hasUser := r.PostForm["username"]
	_, hasAuth := r.PostForm["auth"]
	mode := r.PostForm.Get("mode")
	if !hasUser || !hasAuth || mode == "" {
		writeError(w, formatText, "no post data")
		return
	}
	username := r.PostForm.Get("username")
	authStr := r.PostForm.Get("auth")
	dev := "unknown"
	if _, ok := r.PostForm["dev"]; ok {
		dev = truncateBytes(r.PostForm.Get("dev"), maxDevLen)
	}

	identity, authed := s.checkAuth(w, r, username, authStr, formatText)
	if !authed {
		return
	}

	if mode == "update" {
		batch := newUpdateBatch()
		// Deliberately skip empty "" link IDs here (a fix over PHP's
		// explode(",", "") phantom-link artifact).
		if linksVal := r.PostForm.Get("links"); linksVal != "" {
			rawLinks := splitPlainList(linksVal)
			if len(rawLinks) > maxLinksPerRequest {
				writeErrorStatus(w, http.StatusRequestEntityTooLarge, formatText, "too many links")
				return
			}
			for _, id := range rawLinks {
				if id == "" || len(id) > maxLinkIDLen {
					continue
				}
				u := batch.getOrCreate(id)
				u.MarkLink = true
			}
		}
		if _, present := r.PostForm["comments"]; present {
			if commentsVal := r.PostForm.Get("comments"); commentsVal != "" {
				rawComments := splitPlainList(commentsVal)
				if len(rawComments) > maxLinksPerRequest {
					writeErrorStatus(w, http.StatusRequestEntityTooLarge, formatText, "too many links")
					return
				}
				for _, c := range rawComments {
					parts := strings.Split(c, ":")
					if len(parts) != 2 {
						continue
					}
					id := parts[0]
					if id == "" || len(id) > maxLinkIDLen {
						continue
					}
					n, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
					if err != nil || n < 0 {
						continue
					}
					if _, exists := batch.byID[id]; !exists && batch.len() >= maxLinksPerRequest {
						writeErrorStatus(w, http.StatusRequestEntityTooLarge, formatText, "too many links")
						return
					}
					u := batch.getOrCreate(id)
					batch.setComment(u, n)
				}
			}
		}
		if err := s.store.UpsertLinks(r.Context(), identity.userID, dev, identity.device, batch.slice(), s.nowUnix()); err != nil {
			s.writeStoreError(w, formatText, "upsert links failed", "UpsertLinks", err)
			return
		}
		writeSuccess(w, formatText, fmt.Sprintf("%d links updated", batch.len()))
		return
	}

	linksVal := r.PostForm.Get("links")
	if linksVal == "" {
		writeError(w, formatText, "no links found")
		return
	}
	rawLinks := splitPlainList(linksVal)
	if len(rawLinks) > maxLinksPerRequest {
		writeErrorStatus(w, http.StatusRequestEntityTooLarge, formatText, "too many links")
		return
	}
	ids := make([]string, 0, len(rawLinks))
	for _, id := range rawLinks {
		if id == "" || len(id) > maxLinkIDLen {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		writeError(w, formatText, "no links found")
		return
	}
	links, err := s.store.ReadLinks(r.Context(), identity.userID, ids)
	if err != nil {
		s.writeStoreError(w, formatText, "read links failed", "ReadLinks", err)
		return
	}
	writeLinks(w, formatText, links)
}
