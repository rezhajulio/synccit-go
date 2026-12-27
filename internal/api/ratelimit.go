// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package api

import (
	"sync"
	"time"
)

const (
	defaultAuthIPUserLimit = 30
	defaultAuthIPLimit     = 120
	defaultRegIPLimit      = 30
	defaultAuthRateWindow  = time.Minute
	maxRateLimiterBuckets  = 65536
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

type rateCheck struct {
	key   string
	limit int
}

// rateLimiter is a lightweight fixed-window in-memory rate limiter with
// automatic periodic pruning of expired buckets.
type rateLimiter struct {
	mu         sync.Mutex
	window     time.Duration
	buckets    map[string]rateBucket
	lastPrune  time.Time
	nextExpiry time.Time
	nowFunc    func() time.Time
}

func newRateLimiter(window time.Duration) *rateLimiter {
	now := time.Now()
	return &rateLimiter{
		window:    window,
		buckets:   make(map[string]rateBucket),
		lastPrune: now,
		nowFunc:   time.Now,
	}
}

func (rl *rateLimiter) now() time.Time {
	if rl.nowFunc != nil {
		return rl.nowFunc()
	}
	return time.Now()
}

func (rl *rateLimiter) pruneLocked(now time.Time) {
	needPrune := now.Sub(rl.lastPrune) >= rl.window ||
		(len(rl.buckets) >= maxRateLimiterBuckets && !now.Before(rl.nextExpiry))
	if !needPrune {
		return
	}
	var minReset time.Time
	for k, b := range rl.buckets {
		if !now.Before(b.resetAt) {
			delete(rl.buckets, k)
			continue
		}
		if minReset.IsZero() || b.resetAt.Before(minReset) {
			minReset = b.resetAt
		}
	}
	rl.lastPrune = now
	if len(rl.buckets) >= maxRateLimiterBuckets {
		rl.nextExpiry = minReset
	} else {
		rl.nextExpiry = time.Time{}
	}
}

// limited reports whether any checked key has reached its window limit, or
// cannot be admitted because the bucket table is at capacity (fail-closed,
// never clearing existing buckets). When limited, it returns the remaining
// duration until retry is allowed.
func (rl *rateLimiter) limited(checks ...rateCheck) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.pruneLocked(now)

	atCapacity := len(rl.buckets) >= maxRateLimiterBuckets
	var retryAfter time.Duration
	isLimited := false

	for _, c := range checks {
		if c.key == "" {
			continue
		}
		b, ok := rl.buckets[c.key]
		if ok && now.Before(b.resetAt) {
			if b.count >= c.limit {
				isLimited = true
				if rem := b.resetAt.Sub(now); rem > retryAfter {
					retryAfter = rem
				}
			}
			continue
		}
		if atCapacity {
			isLimited = true
			if rl.window > retryAfter {
				retryAfter = rl.window
			}
		}
	}
	return isLimited, retryAfter
}

// record increments the counter for each non-empty key, pruning expired
// buckets when needed. At capacity, existing buckets are updated in place
// while new keys are ignored rather than wiping the table.
func (rl *rateLimiter) record(keys ...string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.pruneLocked(now)

	for _, k := range keys {
		if k == "" {
			continue
		}
		b, ok := rl.buckets[k]
		if ok && now.Before(b.resetAt) {
			b.count++
			rl.buckets[k] = b
			continue
		}
		if ok || len(rl.buckets) < maxRateLimiterBuckets {
			rl.buckets[k] = rateBucket{count: 1, resetAt: now.Add(rl.window)}
		}
	}
}
