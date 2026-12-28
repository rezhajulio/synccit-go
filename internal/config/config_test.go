// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func clearSynccitEnv(t *testing.T) {
	t.Helper()
	t.Setenv("SYNCCIT_DB", "")
	t.Setenv("SYNCCIT_ADDR", "")
	t.Setenv("SYNCCIT_ALLOW_REGISTRATION", "")
	t.Setenv("SYNCCIT_TRUSTED_PROXIES", "")
}

func TestFromEnvDefaults(t *testing.T) {
	clearSynccitEnv(t)

	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv() unexpected error: %v", err)
	}
	if cfg.DBPath != "./synccit.db" {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, "./synccit.db")
	}
	if cfg.Addr != ":8080" {
		t.Errorf("Addr = %q, want %q", cfg.Addr, ":8080")
	}
	if cfg.AllowRegistration {
		t.Errorf("AllowRegistration = true, want false")
	}
	if cfg.TrustedProxies != nil {
		t.Errorf("TrustedProxies = %v, want nil", cfg.TrustedProxies)
	}
}

func TestFromEnvOverrides(t *testing.T) {
	clearSynccitEnv(t)
	t.Setenv("SYNCCIT_DB", "/var/lib/synccit/data.db")
	t.Setenv("SYNCCIT_ADDR", "127.0.0.1:9090")

	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv() unexpected error: %v", err)
	}
	if cfg.DBPath != "/var/lib/synccit/data.db" {
		t.Errorf("DBPath = %q, want %q", cfg.DBPath, "/var/lib/synccit/data.db")
	}
	if cfg.Addr != "127.0.0.1:9090" {
		t.Errorf("Addr = %q, want %q", cfg.Addr, "127.0.0.1:9090")
	}
}

func TestFromEnvAllowRegistration(t *testing.T) {
	validCases := []struct {
		raw  string
		want bool
	}{
		{"true", true},
		{"TRUE", true},
		{"True", true},
		{"1", true},
		{"t", true},
		{" false ", false},
		{"false", false},
		{"FALSE", false},
		{"0", false},
		{"f", false},
		{" true ", true},
		{"   ", false},
	}

	for _, tc := range validCases {
		t.Run("valid_"+tc.raw, func(t *testing.T) {
			clearSynccitEnv(t)
			t.Setenv("SYNCCIT_ALLOW_REGISTRATION", tc.raw)

			cfg, err := FromEnv()
			if err != nil {
				t.Fatalf("FromEnv() with SYNCCIT_ALLOW_REGISTRATION=%q unexpected error: %v", tc.raw, err)
			}
			if cfg.AllowRegistration != tc.want {
				t.Errorf("AllowRegistration = %v, want %v", cfg.AllowRegistration, tc.want)
			}
		})
	}

	invalidCases := []string{"yes", "maybe", "2"}
	for _, raw := range invalidCases {
		t.Run("invalid_"+raw, func(t *testing.T) {
			clearSynccitEnv(t)
			t.Setenv("SYNCCIT_ALLOW_REGISTRATION", raw)

			_, err := FromEnv()
			if err == nil {
				t.Fatalf("FromEnv() with SYNCCIT_ALLOW_REGISTRATION=%q expected error, got nil", raw)
			}
			if !strings.Contains(err.Error(), "SYNCCIT_ALLOW_REGISTRATION") {
				t.Errorf("error = %q, want mention of SYNCCIT_ALLOW_REGISTRATION", err.Error())
			}
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	mustPrefix := func(s string) netip.Prefix {
		t.Helper()
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatalf("netip.ParsePrefix(%q) failed: %v", s, err)
		}
		return p
	}

	validCases := []struct {
		name string
		raw  string
		want []netip.Prefix
	}{
		{
			name: "empty",
			raw:  "",
			want: nil,
		},
		{
			name: "whitespace_only",
			raw:  "   \t\n ",
			want: nil,
		},
		{
			name: "commas_only",
			raw:  " , , ",
			want: nil,
		},
		{
			name: "single_ipv4",
			raw:  "127.0.0.1",
			want: []netip.Prefix{mustPrefix("127.0.0.1/32")},
		},
		{
			name: "single_ipv6",
			raw:  "::1",
			want: []netip.Prefix{mustPrefix("::1/128")},
		},
		{
			name: "cidrs",
			raw:  "10.0.0.0/8,172.16.0.0/12,fd00::/8",
			want: []netip.Prefix{
				mustPrefix("10.0.0.0/8"),
				mustPrefix("172.16.0.0/12"),
				mustPrefix("fd00::/8"),
			},
		},
		{
			name: "ipv4_mapped_ipv6",
			raw:  "::ffff:127.0.0.1, ::ffff:10.0.0.0/104",
			want: []netip.Prefix{
				mustPrefix("127.0.0.1/32"),
				mustPrefix("10.0.0.0/8"),
			},
		},
		{
			name: "multiple_with_whitespace_and_empty_segments",
			raw:  " 127.0.0.1 , , ::1 , 10.0.0.0/8 , ",
			want: []netip.Prefix{
				mustPrefix("127.0.0.1/32"),
				mustPrefix("::1/128"),
				mustPrefix("10.0.0.0/8"),
			},
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTrustedProxies(tc.raw)
			if err != nil {
				t.Fatalf("ParseTrustedProxies(%q) unexpected error: %v", tc.raw, err)
			}
			if tc.want == nil {
				if got != nil {
					t.Errorf("ParseTrustedProxies(%q) = %v, want nil", tc.raw, got)
				}
				return
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("ParseTrustedProxies(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}

	invalidCases := []struct {
		name        string
		raw         string
		wantSubstrs []string
	}{
		{"not_an_ip", "not-an-ip", nil},
		{"invalid_cidr_bits", "10.0.0.1/99", nil},
		{"valid_then_invalid", "127.0.0.1, not-an-ip", nil},
		{"invalid_ipv6_cidr_bits", "fd00::/129", nil},
		{"ipv6_zone_id_addr", "fe80::1%eth0", []string{"IPv6 zone IDs are not supported"}},
		{"ipv6_zone_id_cidr", "fe80::1%eth0/64", []string{"IPv6 zone IDs are not supported"}},
		{"ipv4_cidr_host_bits_set", "10.0.0.1/8", []string{"host bits set", "10.0.0.0/8"}},
		{"ipv6_cidr_host_bits_set", "2001:db8::1/32", []string{"host bits set", "2001:db8::/32"}},
		{"ipv4_mapped_ipv6_cidr_host_bits_set", "::ffff:10.20.30.40/104", []string{"host bits set", "::ffff:10.0.0.0/104"}},
		{"ipv4_mapped_ipv6_prefix_too_short", "::ffff:10.0.0.0/95", []string{"IPv4-mapped IPv6 prefix length must be >= 96"}},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			got, err := ParseTrustedProxies(tc.raw)
			if err == nil {
				t.Fatalf("ParseTrustedProxies(%q) = %v, expected error", tc.raw, got)
			}
			if !strings.Contains(err.Error(), "invalid trusted proxy") {
				t.Errorf("error = %q, want prefix 'invalid trusted proxy'", err.Error())
			}
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error = %q, want substring %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestFromEnvTrustedProxies(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		clearSynccitEnv(t)
		t.Setenv("SYNCCIT_TRUSTED_PROXIES", "127.0.0.1, ::1, 10.0.0.0/8, ::ffff:172.16.0.0/108")

		cfg, err := FromEnv()
		if err != nil {
			t.Fatalf("FromEnv() unexpected error: %v", err)
		}
		want := []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
		}
		if !slices.Equal(cfg.TrustedProxies, want) {
			t.Errorf("TrustedProxies = %v, want %v", cfg.TrustedProxies, want)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		clearSynccitEnv(t)
		t.Setenv("SYNCCIT_TRUSTED_PROXIES", "127.0.0.1,10.0.0.1/99")

		_, err := FromEnv()
		if err == nil {
			t.Fatal("FromEnv() expected error for invalid SYNCCIT_TRUSTED_PROXIES, got nil")
		}
		if !strings.Contains(err.Error(), "SYNCCIT_TRUSTED_PROXIES") {
			t.Errorf("error = %q, want mention of SYNCCIT_TRUSTED_PROXIES", err.Error())
		}
	})
}
