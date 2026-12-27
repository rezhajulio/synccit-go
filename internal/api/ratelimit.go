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

type reservedSlot struct {
	key     string
	resetAt time.Time
}

// rateLimiter is a lightweight fixed-window in-memory rate limiter with
// automatic periodic pruning of expired buckets and atomic check-and-reserve.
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

func (rl *rateLimiter) checkLocked(now time.Time, checks []rateCheck) (isLimited bool, retryAfter time.Duration) {
	capRetry := rl.window
	if !rl.nextExpiry.IsZero() {
		if rem := rl.nextExpiry.Sub(now); rem > 0 {
			capRetry = rem
		}
	}

	newBuckets := 0
	for _, c := range checks {
		if c.key == "" {
			continue
		}
		b, exists := rl.buckets[c.key]
		if exists && now.Before(b.resetAt) {
			if b.count >= c.limit {
				isLimited = true
				if rem := b.resetAt.Sub(now); rem > retryAfter {
					retryAfter = rem
				}
			}
			continue
		}
		if !exists {
			newBuckets++
		}
	}
	if !isLimited && newBuckets > 0 && len(rl.buckets)+newBuckets > maxRateLimiterBuckets {
		isLimited = true
		if capRetry > retryAfter {
			retryAfter = capRetry
		}
	}
	return isLimited, retryAfter
}

// peekLimited performs a read-only rate-limit check so already-throttled
// callers are rejected immediately before waiting on pwSem or querying SQLite.
func (rl *rateLimiter) peekLimited(checks ...rateCheck) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.pruneLocked(now)
	return rl.checkLocked(now, checks)
}

// reserve atomically checks all rate limits and increments every checked
// bucket while holding the limiter lock, preventing concurrent bursts from
// bypassing the window cap. Callers should invoke the returned refund func
// when the attempt turns out not to be a failure (e.g. valid password, DB
// error, or canceled context).
//
// When the bucket table is at capacity after pruning, existing active buckets
// remain intact and any check requiring a new bucket fails closed rather than
// clearing the table.
func (rl *rateLimiter) reserve(checks ...rateCheck) (refund func(), ok bool, retryAfter time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	rl.pruneLocked(now)

	if isLimited, retry := rl.checkLocked(now, checks); isLimited {
		return func() {}, false, retry
	}

	reserved := make([]reservedSlot, 0, len(checks))
	for _, c := range checks {
		if c.key == "" {
			continue
		}
		b, exists := rl.buckets[c.key]
		if exists && now.Before(b.resetAt) {
			b.count++
			rl.buckets[c.key] = b
			reserved = append(reserved, reservedSlot{key: c.key, resetAt: b.resetAt})
			continue
		}
		resetAt := now.Add(rl.window)
		rl.buckets[c.key] = rateBucket{count: 1, resetAt: resetAt}
		reserved = append(reserved, reservedSlot{key: c.key, resetAt: resetAt})
	}

	var refunded bool
	refundFn := func() {
		rl.mu.Lock()
		defer rl.mu.Unlock()
		if refunded {
			return
		}
		refunded = true
		for _, slot := range reserved {
			b, exists := rl.buckets[slot.key]
			if !exists || !b.resetAt.Equal(slot.resetAt) {
				continue
			}
			if b.count <= 1 {
				delete(rl.buckets, slot.key)
			} else {
				b.count--
				rl.buckets[slot.key] = b
			}
		}
		if len(rl.buckets) < maxRateLimiterBuckets {
			rl.nextExpiry = time.Time{}
		}
	}
	return refundFn, true, 0
}
