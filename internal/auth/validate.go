// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package auth

import (
	"regexp"
	"strings"
)

// Maximum field lengths enforced to prevent DoS and oversized database rows.
const (
	MaxUsernameLen = 64
	MaxPasswordLen = 1024
	MaxEmailLen    = 254
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

// ValidateAccount applies the original createAccount() validation rules and
// error strings, in the original order (each failed check replaces the
// previous error, as in the PHP code), plus upper length bounds. It returns ""
// when valid.
func ValidateAccount(username, password, email string) string {
	errMsg := ""
	if email != "" && (len(email) > MaxEmailLen || len(strings.Split(email, "@")) != 2) {
		errMsg = "email not valid"
	}
	if len(username) < 3 {
		errMsg = "username needs to be at least 3 characters long"
	} else if len(username) > MaxUsernameLen {
		errMsg = "username is too long"
	}
	if len(password) < 6 {
		errMsg = "password needs to be at least 6 characters long"
	} else if len(password) > MaxPasswordLen {
		errMsg = "password is too long"
	}
	if len(username) <= MaxUsernameLen && !usernamePattern.MatchString(username) {
		errMsg = "username must consist of letters, numbers, or underscores"
	}
	return errMsg
}

// ValidatePassword applies the original password length rule plus a maximum
// length bound.
func ValidatePassword(password string) string {
	if len(password) < 6 {
		return "password needs to be at least 6 characters long"
	}
	if len(password) > MaxPasswordLen {
		return "password is too long"
	}
	return ""
}
