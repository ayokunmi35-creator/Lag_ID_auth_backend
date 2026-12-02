package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

// Store defines the persistence contract required by the HTTP API handlers.
type Store interface {
	ConsumeSignInCodeAndCreateSession(ctx context.Context, p domain.SignInParams) (*domain.Device, *domain.Account, error)
	UpsertPendingSignup(ctx context.Context, acct domain.Account, signupTokenHash string, signupExpiresAt, now time.Time) error
	CompleteSignupAndCreateSession(ctx context.Context, p domain.CompleteSignupParams) (*domain.Device, *domain.Account, error)
	AuthenticatePasswordAndCreateSession(ctx context.Context, p domain.PasswordSignInParams) (*domain.Device, *domain.Account, error)
	GetSessionContext(ctx context.Context, tokenHash string) (*domain.SessionContext, error)
	RevokeSessionAndDevice(ctx context.Context, tokenHash string, now time.Time) error
	GetConsentRequestByID(ctx context.Context, requestID string) (*domain.ConsentRequest, error)
	IssueConsentNonce(ctx context.Context, actorLagID string, nonce domain.ConsentNonce, now time.Time) error
	DecideConsentRequest(ctx context.Context, p domain.DecideConsentParams) (*domain.ConsentRequest, error)
	CreateOfflineChallenge(ctx context.Context, lagID, deviceID, browserSessionID, serviceID string, expiresAt, now time.Time, genChallenge func() (string, error)) (*domain.OfflineChallenge, error)
	VerifyAndConsumeOfflineChallenge(ctx context.Context, lagID, deviceID, challenge, responseCode string, now time.Time) (*domain.OfflineChallenge, error)
	RecordAuditEvent(ctx context.Context, ev domain.AuditEvent) error
}

// IdentityVerifier validates a LagID against the external identity registry (Identiko).
type IdentityVerifier interface {
	LookupByLagID(ctx context.Context, lagID string) (*domain.Account, error)
}

// RateLimiter restricts repeated sensitive operations per key within a window.
type RateLimiter interface {
	Allow(key string, now time.Time) bool
}

// Config controls server timeouts, credential lifetimes, and QR host metadata.
// NOTE: Populate these from environment variables in main.go (e.g. AUTH_HOST, SESSION_TTL).
type Config struct {
 DemoMode bool
 DemoCodes map[string]string
	SessionTTL          time.Duration
	SignupTokenTTL      time.Duration
	NonceTTL            time.Duration
	OfflineChallengeTTL time.Duration
	RequestTimeout      time.Duration
	AuthHost            string // Optional: populated from AUTH_HOST env var when issuing HTTPS QR payloads.
}

func DefaultConfig() Config {
	return Config{
		SessionTTL:          24 * time.Hour,
		SignupTokenTTL:      10 * time.Minute,
		NonceTTL:            2 * time.Minute,
		OfflineChallengeTTL: 2 * time.Minute,
		RequestTimeout:      12 * time.Second,
	}
}

type Api struct {
	Store            Store
	IdentityVerifier IdentityVerifier
	SignInLimiter    RateLimiter
	OfflineLimiter   RateLimiter
 PortalLimiter RateLimiter
	Clock            func() time.Time
	Rand             io.Reader
	Config           Config
}

func (a *Api) now() time.Time {
	if a.Clock != nil {
		return a.Clock().UTC()
	}
	return time.Now().UTC()
}

func (a *Api) rng() io.Reader {
	if a.Rand != nil {
		return a.Rand
	}
	return rand.Reader
}

func (a *Api) cfg() Config {
	def := DefaultConfig()
	c := a.Config
	if c.SessionTTL <= 0 {
		c.SessionTTL = def.SessionTTL
	}
	if c.SignupTokenTTL <= 0 {
		c.SignupTokenTTL = def.SignupTokenTTL
	}
	if c.NonceTTL <= 0 {
		c.NonceTTL = def.NonceTTL
	}
	if c.OfflineChallengeTTL <= 0 || c.OfflineChallengeTTL > 2*time.Minute {
		// Section 5 requires offline challenges to expire within two minutes.
		c.OfflineChallengeTTL = def.OfflineChallengeTTL
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = def.RequestTimeout
	}
	return c
}

func (a *Api) Server(port int16) *http.Server {
	c := a.cfg()
	return &http.Server{
		Addr:              fmt.Sprintf(":%d", port),
		Handler:           a.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       c.RequestTimeout,
		WriteTimeout:      c.RequestTimeout,
		IdleTimeout:       60 * time.Second,
	}
}

func (a *Api) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.greeting_handler)
 mux.HandleFunc("GET /health",func(w http.ResponseWriter,r *http.Request){if a.Store==nil{w.WriteHeader(http.StatusServiceUnavailable);return};writeJSON(w,http.StatusOK,map[string]string{"status":"ok"})})

	// Mobile app contract endpoints (Sections 1-4, 6) and two-step signup
	mux.HandleFunc("POST /api/auth/signup/start", a.withSensitiveHeaders(a.signupStartHandler))
	mux.HandleFunc("POST /api/auth/signup/complete", a.withSensitiveHeaders(a.signupCompleteHandler))
	mux.HandleFunc("POST /api/auth/sign-in", a.withSensitiveHeaders(a.signInHandler))
	mux.HandleFunc("GET /api/consent/requests/{id}", a.withSensitiveHeaders(a.getConsentRequestHandler))
	mux.HandleFunc("POST /api/consent/requests/{id}/challenge", a.withSensitiveHeaders(a.createConsentChallengeHandler))
	mux.HandleFunc("POST /api/consent/requests/{id}/decision", a.withSensitiveHeaders(a.consentDecisionHandler))
	mux.HandleFunc("POST /api/auth/logout", a.withSensitiveHeaders(a.logoutHandler))

	mux.HandleFunc("POST /api/portal/requests", a.withSensitiveHeaders(a.portalCreateHandler))
 mux.HandleFunc("GET /api/portal/requests/{id}/status", a.withSensitiveHeaders(a.portalStatusHandler))
 mux.HandleFunc("POST /api/portal/requests/{id}/cancel", a.withSensitiveHeaders(a.portalCancelHandler))
 mux.HandleFunc("POST /api/portal/requests/{id}/redeem", a.withSensitiveHeaders(a.portalRedeemHandler))
 // Browser-portal offline login endpoints (Section 5)
	mux.HandleFunc("POST /api/offline/challenges", a.withSensitiveHeaders(a.offlineUnavailable))
	mux.HandleFunc("POST /api/offline/verify", a.withSensitiveHeaders(a.offlineUnavailable))

	// Fallback for unmatched routes or methods (returns JSON 404 instead of matching GET /).
	mux.HandleFunc("/", a.notFoundHandler)

	return mux
}

func (a *Api) greeting_handler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("Hello World"))
}

func (a *Api) notFoundHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
}

// MemoryRateLimiter is a thread-safe, stdlib-only sliding-window rate limiter.
type MemoryRateLimiter struct {
	mu      sync.Mutex
	maxHits int
	window  time.Duration
	hits    map[string][]time.Time
}

func NewMemoryRateLimiter(maxHits int, window time.Duration) *MemoryRateLimiter {
	return &MemoryRateLimiter{
		maxHits: maxHits,
		window:  window,
		hits:    make(map[string][]time.Time),
	}
}

func (m *MemoryRateLimiter) Allow(key string, now time.Time) bool {
	if m == nil || m.maxHits <= 0 || m.window <= 0 {
		return true
	}
	cutoff := now.Add(-m.window)

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.hits) > 4096 {
		for k, times := range m.hits {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(m.hits, k)
			}
		}
	}

	existing := m.hits[key]
	pruned := existing[:0]
	for _, ts := range existing {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	if len(pruned) >= m.maxHits {
		m.hits[key] = pruned
		return false
	}
	pruned = append(pruned, now)
	m.hits[key] = pruned
	return true
}

func(a *Api) offlineUnavailable(w http.ResponseWriter,r *http.Request){writeDomainError(w,domain.ErrServiceUnavailable)}
