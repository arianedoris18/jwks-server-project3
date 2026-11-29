package main

import (
	"sync"
	"time"
)

// RateLimiter limits requests within a one-second window.
type RateLimiter struct {
	mu       sync.Mutex
	requests []time.Time
}

// Allow returns true if another request is permitted.
func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-time.Second)

	// Remove requests outside the current window.
	for len(rl.requests) > 0 &&
		!rl.requests[0].After(cutoff) {

		rl.requests = rl.requests[1:]
	}

	// Reject requests exceeding the limit.
	if len(rl.requests) >= 10 {
		return false
	}

	rl.requests = append(rl.requests, now)

	return true
}
