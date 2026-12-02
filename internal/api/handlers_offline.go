package api

import (
	"net/http"
 "context"
	"strings"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type createOfflineChallengeRequest struct {
	LagID            string `json:"lag_id"`
	DeviceID         string `json:"device_id"`

}

type createOfflineChallengeResponse struct {
	Challenge   string `json:"challenge"`
	ExpiresAt   string `json:"expires_at"`
	MaxAttempts int    `json:"max_attempts"`
}

type verifyOfflineChallengeRequest struct {
	LagID     string `json:"lag_id"`
	DeviceID  string `json:"device_id"`
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

// verifyOfflineChallengeResponse intentionally discloses no profile fields (Section 5).
type verifyOfflineChallengeResponse struct {
 Verified bool `json:"verified"`
 Subject string `json:"subject"`
 ServiceID string `json:"service_id"`
}
type boundOfflineStore interface {
 VerifyBoundOffline(context.Context,string,string,string,string,time.Time,domain.PortalBinding,string)(*domain.OfflineChallenge,error)
}

// createOfflineChallengeHandler issues a 6-digit OCRA challenge for browser-side offline login (Section 5).
func (a *Api) createOfflineChallengeHandler(w http.ResponseWriter, r *http.Request) {
 svc,b,authErr:=a.authenticatePortalService(r);if authErr!=nil{writeDomainError(w,authErr);return};if !svc.Allows(domain.ScopeLogin){writeDomainError(w,domain.ErrForbidden);return}
	now := a.now()
	if a.OfflineLimiter != nil && !a.OfflineLimiter.Allow("issue:"+clientIPKey(r), now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	var req createOfflineChallengeRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := domain.ValidateLagID(req.LagID); err != nil {
		writeDomainError(w, err)
		return
	}
	if strings.TrimSpace(req.DeviceID) == "" {
		writeDomainError(w, domain.ErrMalformedInput)
		return
	}

	credKey := "issue:" + req.LagID + ":" + req.DeviceID
	if a.OfflineLimiter != nil && !a.OfflineLimiter.Allow(credKey, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	expiresAt := now.Add(a.cfg().OfflineChallengeTTL)
	ch, err := a.Store.CreateOfflineChallenge(
		r.Context(),
		req.LagID,
		req.DeviceID,
		b.BrowserSessionHash,
		b.ServiceID,
		expiresAt,
		now,
		func() (string, error) {
			return domain.GenerateSixDigitChallenge(a.rng())
		},
	)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, createOfflineChallengeResponse{
		Challenge:   ch.Challenge,
		ExpiresAt:   ch.ExpiresAt.UTC().Format(time.RFC3339),
		MaxAttempts: ch.MaxAttempts,
	})
}

// verifyOfflineChallengeHandler verifies a 6-digit OCRA-1:HOTP-SHA256-6:QN06 response (Section 5).
func (a *Api) verifyOfflineChallengeHandler(w http.ResponseWriter, r *http.Request) {
 svc,b,authErr:=a.authenticatePortalService(r);if authErr!=nil{writeDomainError(w,authErr);return};if !svc.Allows(domain.ScopeLogin){writeDomainError(w,domain.ErrForbidden);return}
	now := a.now()
	if a.OfflineLimiter != nil && !a.OfflineLimiter.Allow("verify:"+clientIPKey(r), now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	var req verifyOfflineChallengeRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeDomainError(w, err)
		return
	}

	if err := domain.ValidateLagID(req.LagID); err != nil {
		writeDomainError(w, err)
		return
	}
	if strings.TrimSpace(req.DeviceID) == "" {
		writeDomainError(w, domain.ErrMalformedInput)
		return
	}
	if err := domain.ValidateSixDigitChallenge(req.Challenge); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidateSixDigitChallenge(req.Code); err != nil {
		writeDomainError(w, err)
		return
	}

	credKey := "verify:" + req.LagID + ":" + req.DeviceID
	if a.OfflineLimiter != nil && !a.OfflineLimiter.Allow(credKey, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	store,ok:=a.Store.(boundOfflineStore);if !ok{writeDomainError(w,domain.ErrServiceUnavailable);return}
 candidate,err:=domain.GenerateRandomHex(a.rng(),domain.SecretKeyByteLen);if err!=nil{writeDomainError(w,err);return}
 ch, err := store.VerifyBoundOffline(r.Context(), req.LagID, req.DeviceID, req.Challenge, req.Code, now,b,candidate)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, verifyOfflineChallengeResponse{
		Verified:         true,
		Subject: ch.Subject,
		ServiceID:        ch.ServiceID,
	})
}
