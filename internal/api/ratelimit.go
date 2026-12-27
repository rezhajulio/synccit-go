// SPDX-License-Identifier: GPL-3.0-or-later
// Port of synccit by James Wilson / drakeapps (https://github.com/drakeapps/synccit), GPL-3.0-or-later.

package api

import (
	"sync"
	"time"
)

const (
	defaultAuthRateLimit  = 30
	defaultAuthRateWindow = time.Minute
	maxRateLimiterBuckets = 65536
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

// rateLimiter is a lightweight fixed-window in-memory rate limiter with
// automatic periodic pruning of expired buckets.
type rateLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	buckets   map[string]rateBucket
	lastPrune time.Time
	nowFunc   func() time.Time
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	now := time.Now()
	return &rateLimiter{
		limit:     limit,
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

// allow checks and records one attempt against all provided non-empty keys.
// If any key has already reached its window limit, allow returns false without
// incrementing the other keys.
func (rl *rateLimiter) allow(keys ...string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	if now.Sub(rl.lastPrune) >= rl.window || len(rl.buckets) >= maxRateLimiterBuckets {
		for k, b := range rl.buckets {
			if !now.Before(b.resetAt) {
				delete(rl.buckets, k)
			}
		}
		rl.lastPrune = now
		// Hard cap in case of extreme key-cardinality flooding within one window.
		if len(rl.buckets) >= maxRateLimiterBuckets {
			clear(rl.buckets)
		}
	}

	for _, k := range keys {
		if k == "" {
			continue
		}
		if b, ok := rl.buckets[k]; ok && now.Before(b.resetAt) && b.count >= rl.limit {
			return false
		}
	}

	for _, k := range keys {
		if k == "" {
			continue
		}
		b, ok := rl.buckets[k]
		if !ok || !now.Before(b.resetAt) {
			rl.buckets[k] = rateBucket{count: 1, resetAt: now.Add(rl.window)}
		} else {
			b.count++
			rl.buckets[k] = b
		}
	}
	return true
}
