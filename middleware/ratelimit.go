package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// RateLimiter implements a simple token bucket rate limiter
type RateLimiter struct {
	mu       sync.RWMutex
	clients  map[string]*clientBucket
	rate     int           // requests per window
	window   time.Duration // time window
	cleanup  time.Duration // cleanup interval
}

type clientBucket struct {
	tokens    int
	lastReset time.Time
}

// NewRateLimiter creates a new rate limiter
func NewRateLimiter(rate int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		clients: make(map[string]*clientBucket),
		rate:    rate,
		window:  window,
		cleanup: 10 * time.Minute,
	}

	// Start cleanup goroutine
	go rl.cleanupLoop()

	return rl
}

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(rl.cleanup)
	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		for key, bucket := range rl.clients {
			if now.Sub(bucket.lastReset) > rl.window*2 {
				delete(rl.clients, key)
			}
		}
		rl.mu.Unlock()
	}
}

// Allow checks if a request from the given key should be allowed
func (rl *RateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	bucket, exists := rl.clients[key]

	if !exists || now.Sub(bucket.lastReset) >= rl.window {
		// Reset bucket
		rl.clients[key] = &clientBucket{
			tokens:    rl.rate - 1,
			lastReset: now,
		}
		return true
	}

	if bucket.tokens > 0 {
		bucket.tokens--
		return true
	}

	return false
}

// Remaining returns the number of remaining requests for a key
func (rl *RateLimiter) Remaining(key string) int {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	bucket, exists := rl.clients[key]
	if !exists {
		return rl.rate
	}

	if time.Now().Sub(bucket.lastReset) >= rl.window {
		return rl.rate
	}

	return bucket.tokens
}

// RateLimitMiddleware creates a Gin middleware for rate limiting
func RateLimitMiddleware(rl *RateLimiter) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Use IP address as the key
		key := c.ClientIP()

		if !rl.Allow(key) {
			c.Header("Retry-After", "60")
			c.Header("X-RateLimit-Limit", string(rune(rl.rate)))
			c.Header("X-RateLimit-Remaining", "0")

			// Check if it's an API request
			if c.GetHeader("Accept") == "application/json" || c.GetHeader("Content-Type") == "application/json" {
				c.JSON(http.StatusTooManyRequests, gin.H{
					"error":       "Rate limit exceeded",
					"retry_after": 60,
				})
			} else {
				c.HTML(http.StatusTooManyRequests, "login.html", gin.H{
					"title": "Rate Limited - IAM Demo",
					"error": "Too many requests. Please wait a moment and try again.",
				})
			}
			c.Abort()
			return
		}

		c.Header("X-RateLimit-Remaining", string(rune(rl.Remaining(key))))
		c.Next()
	}
}

// LoginRateLimiter provides stricter rate limiting for login attempts
type LoginRateLimiter struct {
	mu         sync.RWMutex
	attempts   map[string]*loginAttempts
	maxFails   int
	lockoutDur time.Duration
}

type loginAttempts struct {
	failures   int
	lastFail   time.Time
	lockedOut  bool
	lockoutEnd time.Time
}

// NewLoginRateLimiter creates a rate limiter specifically for login attempts
func NewLoginRateLimiter(maxFailures int, lockoutDuration time.Duration) *LoginRateLimiter {
	return &LoginRateLimiter{
		attempts:   make(map[string]*loginAttempts),
		maxFails:   maxFailures,
		lockoutDur: lockoutDuration,
	}
}

// RecordFailure records a failed login attempt
func (lr *LoginRateLimiter) RecordFailure(key string) {
	lr.mu.Lock()
	defer lr.mu.Unlock()

	attempts, exists := lr.attempts[key]
	if !exists {
		lr.attempts[key] = &loginAttempts{
			failures: 1,
			lastFail: time.Now(),
		}
		return
	}

	// Reset if last failure was too long ago
	if time.Since(attempts.lastFail) > lr.lockoutDur*2 {
		attempts.failures = 1
		attempts.lastFail = time.Now()
		attempts.lockedOut = false
		return
	}

	attempts.failures++
	attempts.lastFail = time.Now()

	if attempts.failures >= lr.maxFails {
		attempts.lockedOut = true
		attempts.lockoutEnd = time.Now().Add(lr.lockoutDur)
	}
}

// RecordSuccess resets the failure count for successful login
func (lr *LoginRateLimiter) RecordSuccess(key string) {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	delete(lr.attempts, key)
}

// IsLocked checks if a key is currently locked out
func (lr *LoginRateLimiter) IsLocked(key string) (bool, time.Duration) {
	lr.mu.RLock()
	defer lr.mu.RUnlock()

	attempts, exists := lr.attempts[key]
	if !exists {
		return false, 0
	}

	if !attempts.lockedOut {
		return false, 0
	}

	remaining := time.Until(attempts.lockoutEnd)
	if remaining <= 0 {
		return false, 0
	}

	return true, remaining
}

// GetAttempts returns the current failure count for a key
func (lr *LoginRateLimiter) GetAttempts(key string) int {
	lr.mu.RLock()
	defer lr.mu.RUnlock()

	if attempts, exists := lr.attempts[key]; exists {
		return attempts.failures
	}
	return 0
}
