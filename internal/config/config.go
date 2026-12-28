// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Config holds runtime configuration for the synccit server and CLI.
type Config struct {
	DBPath            string
	Addr              string
	AllowRegistration bool
	TrustedProxies    []netip.Prefix
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDR
// prefixes into normalized netip.Prefix values. Empty or whitespace-only input
// returns nil, nil.
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	var prefixes []netip.Prefix
	for _, token := range strings.Split(raw, ",") {
		part := strings.TrimSpace(token)
		if part == "" {
			continue
		}

		if strings.Contains(part, "%") {
			return nil, fmt.Errorf("invalid trusted proxy %q: IPv6 zone IDs are not supported", part)
		}

		if p, err := netip.ParsePrefix(part); err == nil {
			if p.Addr().Is4In6() && p.Bits() < 96 {
				return nil, fmt.Errorf("invalid trusted proxy %q: IPv4-mapped IPv6 prefix length must be >= 96", part)
			}
			if p != p.Masked() {
				return nil, fmt.Errorf("invalid trusted proxy %q: CIDR must not have host bits set (use %s)", part, p.Masked())
			}
			if p.Addr().Is4In6() {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			}
			prefixes = append(prefixes, p)
			continue
		}

		if addr, err := netip.ParseAddr(part); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				prefixes = append(prefixes, netip.PrefixFrom(addr, 32))
			} else {
				prefixes = append(prefixes, netip.PrefixFrom(addr, 128))
			}
			continue
		}

		return nil, fmt.Errorf("invalid trusted proxy %q: must be an IP address or CIDR", part)
	}

	return prefixes, nil
}

// FromEnv builds a Config from SYNCCIT_* environment variables, falling back
// to the defaults from the project brief: DB "./synccit.db", address ":8080",
// registration disabled, and no trusted proxies.
func FromEnv() (Config, error) {
	cfg := Config{
		DBPath: "./synccit.db",
		Addr:   ":8080",
	}
	if v := os.Getenv("SYNCCIT_DB"); v != "" {
		cfg.DBPath = v
	}
	if v := os.Getenv("SYNCCIT_ADDR"); v != "" {
		cfg.Addr = v
	}
	if v := os.Getenv("SYNCCIT_ALLOW_REGISTRATION"); strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return Config{}, fmt.Errorf("invalid SYNCCIT_ALLOW_REGISTRATION %q: %w", v, err)
		}
		cfg.AllowRegistration = b
	}
	if v := os.Getenv("SYNCCIT_TRUSTED_PROXIES"); v != "" {
		proxies, err := ParseTrustedProxies(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SYNCCIT_TRUSTED_PROXIES: %w", err)
		}
		cfg.TrustedProxies = proxies
	}
	return cfg, nil
}
