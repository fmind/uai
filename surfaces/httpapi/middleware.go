package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpsec"
)

// MaxIdempotencyKeyBytes caps Idempotency-Key header length.
const MaxIdempotencyKeyBytes = 256

// DefaultMaxIdempotencyBytes caps total buffered body bytes in MemoryIdempotencyStore.
const DefaultMaxIdempotencyBytes int64 = 64 << 20

// IdempotencyEntry stores a cached write response tied to a body SHA-256 digest.
type IdempotencyEntry struct {
	BodySHA256     string
	Status         int
	Body           []byte
	PrivateNoStore bool
	ExpiresAt      time.Time
}

// IdempotencyStore persists principal-scoped Idempotency-Key records.
type IdempotencyStore interface {
	Lookup(ctx context.Context, scopedKey string) (IdempotencyEntry, bool, error)
	Store(ctx context.Context, scopedKey string, entry IdempotencyEntry) error
}

// MemoryIdempotencyStore is a bounded single-instance in-memory IdempotencyStore.
// Multi-replica deployments must supply a shared backing IdempotencyStore.
type MemoryIdempotencyStore struct {
	mu                   sync.Mutex
	maxEntries           int
	maxPerPrincipal      int
	maxTotalBytes        int64
	maxBytesPerPrincipal int64
	ttl                  time.Duration
	totalBytes           int64
	entries              map[string]IdempotencyEntry
	principalCounts      map[string]int
	principalBytes       map[string]int64
}

// NewMemoryIdempotencyStore creates a bounded in-memory IdempotencyStore.
func NewMemoryIdempotencyStore(maxEntries int, ttl time.Duration) *MemoryIdempotencyStore {
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	perPrincipal := maxEntries
	maxBytesPerPrincipal := DefaultMaxIdempotencyBytes
	if maxEntries >= 4 {
		perPrincipal = max(1, maxEntries/4)
		maxBytesPerPrincipal = max(1, DefaultMaxIdempotencyBytes/4)
	}
	return &MemoryIdempotencyStore{
		maxEntries:           maxEntries,
		maxPerPrincipal:      perPrincipal,
		maxTotalBytes:        DefaultMaxIdempotencyBytes,
		maxBytesPerPrincipal: maxBytesPerPrincipal,
		ttl:                  ttl,
		entries:              make(map[string]IdempotencyEntry),
		principalCounts:      make(map[string]int),
		principalBytes:       make(map[string]int64),
	}
}

// Lookup returns a non-expired cached entry for scopedKey.
func (m *MemoryIdempotencyStore) Lookup(_ context.Context, scopedKey string) (IdempotencyEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[scopedKey]
	if !ok {
		return IdempotencyEntry{}, false, nil
	}
	if time.Now().After(e.ExpiresAt) {
		m.deleteLocked(scopedKey)
		return IdempotencyEntry{}, false, nil
	}
	return e, true, nil
}

// Store saves entry under scopedKey while enforcing TTL, per-principal entry
// and byte caps, and global total entry and byte ceilings.
func (m *MemoryIdempotencyStore) Store(_ context.Context, scopedKey string, entry IdempotencyEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	principal := principalFromScopedKey(scopedKey)
	entryBytes := int64(len(entry.Body))
	if _, exists := m.entries[scopedKey]; exists {
		m.deleteLocked(scopedKey)
	}
	if m.wouldExceedLimitsLocked(principal, entryBytes) {
		m.sweepExpiredLocked(now)
	}
	if m.wouldExceedLimitsLocked(principal, entryBytes) {
		return uai.RateLimitedError("idempotency cache capacity reached", time.Second)
	}
	entry.ExpiresAt = now.Add(m.ttl)
	m.entries[scopedKey] = entry
	m.principalCounts[principal]++
	m.principalBytes[principal] += entryBytes
	m.totalBytes += entryBytes
	return nil
}

func (m *MemoryIdempotencyStore) wouldExceedLimitsLocked(principal string, entryBytes int64) bool {
	return len(m.entries) >= m.maxEntries ||
		m.principalCounts[principal] >= m.maxPerPrincipal ||
		m.totalBytes+entryBytes > m.maxTotalBytes ||
		m.principalBytes[principal]+entryBytes > m.maxBytesPerPrincipal
}

func (m *MemoryIdempotencyStore) sweepExpiredLocked(now time.Time) {
	for k, v := range m.entries {
		if now.After(v.ExpiresAt) {
			m.deleteLocked(k)
		}
	}
}

func (m *MemoryIdempotencyStore) deleteLocked(scopedKey string) {
	old, ok := m.entries[scopedKey]
	if !ok {
		return
	}
	delete(m.entries, scopedKey)
	oldBytes := int64(len(old.Body))
	m.totalBytes = max(0, m.totalBytes-oldBytes)
	principal := principalFromScopedKey(scopedKey)
	if m.principalCounts[principal] > 1 {
		m.principalCounts[principal]--
		m.principalBytes[principal] = max(0, m.principalBytes[principal]-oldBytes)
	} else {
		delete(m.principalCounts, principal)
		delete(m.principalBytes, principal)
	}
}

func principalFromScopedKey(scopedKey string) string {
	var parts []string
	if err := json.Unmarshal([]byte(scopedKey), &parts); err == nil && len(parts) > 0 {
		return parts[0]
	}
	p, _, _ := strings.Cut(scopedKey, "\x00")
	return p
}

// RateLimitInfo describes the IETF RateLimit and RateLimit-Policy header values.
type RateLimitInfo struct {
	Limit      int
	Remaining  int
	ResetSecs  int
	WindowSecs int
}

// RateLimiter enforces per-principal or per-IP inbound request quotas.
type RateLimiter interface {
	Allow(ctx context.Context, subject string) (RateLimitInfo, bool)
}

// DefaultMaxRateLimitBuckets bounds MemoryRateLimiter map entries to prevent OOM DoS.
const DefaultMaxRateLimitBuckets = 10000

// MemoryRateLimiter implements a bounded fixed-window in-memory RateLimiter.
type MemoryRateLimiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxBuckets int
	buckets    map[string]rateBucket
}

type rateBucket struct {
	count   int
	resetAt time.Time
}

// NewMemoryRateLimiter creates a bounded fixed-window per-subject RateLimiter.
func NewMemoryRateLimiter(limit int, window time.Duration) *MemoryRateLimiter {
	if limit <= 0 {
		limit = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	return &MemoryRateLimiter{
		limit:      limit,
		window:     window,
		maxBuckets: DefaultMaxRateLimitBuckets,
		buckets:    make(map[string]rateBucket),
	}
}

// Allow checks and increments the quota bucket for subject, sweeping expired
// entries and failing closed when the bounded table is full.
func (m *MemoryRateLimiter) Allow(_ context.Context, subject string) (RateLimitInfo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	b, ok := m.buckets[subject]
	if !ok || now.After(b.resetAt) {
		if !ok && !m.ensureCapacityLocked(now) {
			windowSecs := max(1, int(m.window.Seconds()))
			return RateLimitInfo{Limit: m.limit, Remaining: 0, ResetSecs: windowSecs, WindowSecs: windowSecs}, false
		}
		b = rateBucket{count: 0, resetAt: now.Add(m.window)}
	}
	resetSecs := max(1, int(time.Until(b.resetAt).Seconds()))
	windowSecs := max(1, int(m.window.Seconds()))
	if b.count >= m.limit {
		return RateLimitInfo{Limit: m.limit, Remaining: 0, ResetSecs: resetSecs, WindowSecs: windowSecs}, false
	}
	b.count++
	m.buckets[subject] = b
	return RateLimitInfo{Limit: m.limit, Remaining: m.limit - b.count, ResetSecs: resetSecs, WindowSecs: windowSecs}, true
}

func (m *MemoryRateLimiter) ensureCapacityLocked(now time.Time) bool {
	if len(m.buckets) < m.maxBuckets {
		return true
	}
	for k, v := range m.buckets {
		if now.After(v.resetAt) {
			delete(m.buckets, k)
		}
	}
	return len(m.buckets) < m.maxBuckets
}

func (s *server) preAuthRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject := "ip:" + httpsec.ClientIP(r, s.cfg.TrustedProxies)
		info, ok := s.cfg.PreAuthRateLimiter.Allow(r.Context(), subject)
		w.Header().Set("Ratelimit-Policy", fmt.Sprintf(`"preauth";q=%d;w=%d`, info.Limit, info.WindowSecs))
		w.Header().Set("Ratelimit", fmt.Sprintf(`"preauth";r=%d;t=%d`, info.Remaining, info.ResetSecs))
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(info.ResetSecs))
			s.writeProblem(w, uai.RateLimitedError("rate limit exceeded", time.Duration(info.ResetSecs)*time.Second))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject := httpsec.ClientIP(r, s.cfg.TrustedProxies)
		if p, ok := httpsec.PrincipalFromContext(r.Context()); ok && p.ID != "" {
			subject = "principal:" + p.ID
		}
		info, ok := s.cfg.RateLimiter.Allow(r.Context(), subject)
		w.Header().Set("Ratelimit-Policy", fmt.Sprintf(`"default";q=%d;w=%d`, info.Limit, info.WindowSecs))
		w.Header().Set("Ratelimit", fmt.Sprintf(`"default";r=%d;t=%d`, info.Remaining, info.ResetSecs))
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(info.ResetSecs))
			s.writeProblem(w, uai.RateLimitedError("rate limit exceeded", time.Duration(info.ResetSecs)*time.Second))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) idempotencyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.URL.Query().Get("dry_run"), "true") {
			next.ServeHTTP(w, r)
			return
		}
		scopedKey, bodyHash, err := s.prepareIdempotencyRequest(w, r)
		if err != nil {
			s.writeProblem(w, err)
			return
		}
		if !s.acquireInFlight(scopedKey) {
			s.writeProblem(w, uai.ConflictError("request with this Idempotency-Key is already in progress"))
			return
		}
		defer s.releaseInFlight(scopedKey)

		entry, found, err := s.cfg.IdempotencyStore.Lookup(r.Context(), scopedKey)
		if err != nil {
			s.writeProblem(w, uai.RuntimeError("idempotency store lookup failed", err))
			return
		}
		if found {
			s.replayIdempotencyEntry(w, entry, bodyHash)
			return
		}

		rec := &captureWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if rec.status >= 200 && rec.status < 300 {
			privateNoStore := strings.Contains(strings.ToLower(w.Header().Get("Cache-Control")), "no-store")
			if storeErr := s.cfg.IdempotencyStore.Store(r.Context(), scopedKey, IdempotencyEntry{
				BodySHA256:     bodyHash,
				Status:         rec.status,
				Body:           rec.buf.Bytes(),
				PrivateNoStore: privateNoStore,
			}); storeErr != nil && s.cfg.Logger != nil {
				s.cfg.Logger.ErrorContext(r.Context(), "persist idempotency entry failed", "err", storeErr)
			}
		}
	})
}

func (s *server) prepareIdempotencyRequest(w http.ResponseWriter, r *http.Request) (scopedKey, bodyHash string, err error) {
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		return "", "", uai.UsageError("Idempotency-Key header is required for state-creating POST")
	}
	if len(key) > MaxIdempotencyKeyBytes {
		return "", "", uai.UsageError("Idempotency-Key exceeds 256 byte limit")
	}
	rawBody, err := readBoundedBody(w, r.Body, s.cfg.MaxRequestBodyBytes)
	if err != nil {
		return "", "", err
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))
	hasher := sha256.New()
	_, _ = hasher.Write(rawBody)
	q := r.URL.Query()
	_, _ = hasher.Write([]byte("\x00fields=" + strings.TrimSpace(q.Get("fields")) + "\x00max_bytes=" + strings.TrimSpace(q.Get("max_bytes"))))
	principalID := "anonymous"
	if p, ok := httpsec.PrincipalFromContext(r.Context()); ok && p.ID != "" {
		principalID = p.ID
	}
	scopedKey = encodeIdempotencyKey(principalID, r.Method, r.URL.Path, key)
	return scopedKey, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (s *server) replayIdempotencyEntry(w http.ResponseWriter, entry IdempotencyEntry, bodyHash string) {
	if entry.BodySHA256 != bodyHash {
		s.writeProblem(w, uai.ConflictError("Idempotency-Key reused with different request payload"))
		return
	}
	if entry.PrivateNoStore {
		httpsec.SetPrivateNoStore(w)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(entry.Status)
	_, _ = w.Write(entry.Body)
}

func encodeIdempotencyKey(principal, method, reqPath, key string) string {
	b, err := json.Marshal([]string{principal, method, reqPath, key})
	if err != nil {
		return principal + "\x00" + method + "\x00" + reqPath + "\x00" + key
	}
	return string(b)
}

func (s *server) acquireInFlight(scopedKey string) bool {
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if _, busy := s.inFlight[scopedKey]; busy {
		return false
	}
	s.inFlight[scopedKey] = struct{}{}
	return true
}

func (s *server) releaseInFlight(scopedKey string) {
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	delete(s.inFlight, scopedKey)
}

type captureWriter struct {
	http.ResponseWriter

	status int
	buf    bytes.Buffer
}

func (c *captureWriter) WriteHeader(status int) {
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}

func (c *captureWriter) Write(p []byte) (int, error) {
	_, _ = c.buf.Write(p)
	return c.ResponseWriter.Write(p)
}

func (c *captureWriter) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}
