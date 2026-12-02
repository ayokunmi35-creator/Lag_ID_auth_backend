package api

import (
	"net/http"
 "crypto/subtle"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type signupStartRequest struct {
	LagID string `json:"lag_id"`
 DemoCode string `json:"demo_code"`
}

type signupCompleteRequest struct {
	LagID       string `json:"lag_id"`
	SignupToken string `json:"signup_token"`
	Username    string `json:"username"`
	Password    string `json:"password"`
}

// signupStartHandler implements Pass 1 of signup:
// POST /api/auth/signup/start
// Validates the LagID via Identiko, creates/updates an incomplete account, and returns a short-lived signup_token.
func (a *Api) signupStartHandler(w http.ResponseWriter, r *http.Request) {
	now := a.now()
	if a.SignInLimiter != nil && !a.SignInLimiter.Allow("ip:"+clientIPKey(r), now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	var req signupStartRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidateLagID(req.LagID); err != nil {
		writeDomainError(w, err)
		return
	}
	if a.SignInLimiter != nil && !a.SignInLimiter.Allow("signup:"+req.LagID, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	if !a.Config.DemoMode || len(a.Config.DemoCodes[req.LagID]) != 64 || len(req.DemoCode) != 64 || subtle.ConstantTimeCompare([]byte(a.Config.DemoCodes[req.LagID]), []byte(req.DemoCode)) != 1 {
 writeDomainError(w, domain.ErrInvalidCredentials)
 return
 }
 if a.IdentityVerifier == nil {
		writeDomainError(w, domain.ErrServiceUnavailable)
		return
	}

	acct, err := a.IdentityVerifier.LookupByLagID(r.Context(), req.LagID)
	if err != nil {
		_ = a.Store.RecordAuditEvent(r.Context(), domain.AuditEvent{
			EventType:  "SIGNUP_STARTED",
			LagID:      &req.LagID,
			Outcome:    "FAILURE",
			DetailJSON: "{}",
			CreatedAt:  now,
		})
		writeDomainError(w, err)
		return
	}

	rawSignupToken, err := domain.GenerateRandomHex(a.rng(), domain.SecretKeyByteLen)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	expiresAt := now.Add(a.cfg().SignupTokenTTL)

	if err := a.Store.UpsertPendingSignup(r.Context(), *acct, domain.HashSHA256Hex(rawSignupToken), expiresAt, now); err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, domain.SignupStartResult{
		LagID:       acct.LagID,
		SignupToken: rawSignupToken,
		ExpiresAt:   expiresAt.UTC().Format(time.RFC3339),
		Profile:     acct.ToProfile(),
	})
}

// signupCompleteHandler implements Pass 2 of signup:
// POST /api/auth/signup/complete
// Verifies the pending signup_token for lag_id, stores username + hashed password,
// provisions device keys, and issues an active bearer session.
func (a *Api) signupCompleteHandler(w http.ResponseWriter, r *http.Request) {
	now := a.now()
	if a.SignInLimiter != nil && !a.SignInLimiter.Allow("ip:"+clientIPKey(r), now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	var req signupCompleteRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidateLagID(req.LagID); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidateSignupToken(req.SignupToken); err != nil {
		writeDomainError(w, err)
		return
	}
	normalizedUsername, err := domain.ValidateUsername(req.Username)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidatePassword(req.Password); err != nil {
		writeDomainError(w, err)
		return
	}

	if a.SignInLimiter != nil && !a.SignInLimiter.Allow("signup:"+req.LagID, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	passwordHash, err := domain.HashPassword(req.Password)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	rawToken, err := domain.GenerateRandomHex(a.rng(), domain.SecretKeyByteLen)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	onlineKeyHex, offlineKeyHex, err := domain.GenerateDeviceKeyPair(a.rng())
	if err != nil {
		writeDomainError(w, err)
		return
	}
	deviceSuffix, err := domain.GenerateRandomHex(a.rng(), 8)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	device, account, err := a.Store.CompleteSignupAndCreateSession(r.Context(), domain.CompleteSignupParams{
		LagID:            req.LagID,
		SignupTokenHash:  domain.HashSHA256Hex(req.SignupToken),
		Username:         normalizedUsername,
		PasswordHash:     passwordHash,
		DeviceID:         "DEV-" + deviceSuffix,
		TokenHash:        domain.HashSHA256Hex(rawToken),
		OnlineKeyHex:     onlineKeyHex,
		OfflineKeyHex:    offlineKeyHex,
		SessionExpiresAt: now.Add(a.cfg().SessionTTL),
		Now:              now,
	})
	if err != nil {
		_ = a.Store.RecordAuditEvent(r.Context(), domain.AuditEvent{
			EventType:  "SIGNUP_COMPLETED",
			LagID:      &req.LagID,
			Outcome:    "FAILURE",
			DetailJSON: "{}",
			CreatedAt:  now,
		})
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, domain.SignInResult{
		Token:      rawToken,
		DeviceID:   device.DeviceID,
		OnlineKey:  onlineKeyHex,
		OfflineKey: offlineKeyHex,
		Profile:    account.ToProfile(),
	})
}
