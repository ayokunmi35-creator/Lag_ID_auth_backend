package api

import (
	"net/http"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type signInRequest struct {
	LagID      string `json:"lag_id"`
	SignInCode string `json:"sign_in_code"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

type logoutResponse struct {
	OK bool `json:"ok"`
}

// signInHandler implements POST /api/auth/sign-in.
// Supports both one-time sign-in codes ({lag_id, sign_in_code}) and password login
// ({username, password} or {lag_id, password}).
func (a *Api) signInHandler(w http.ResponseWriter, r *http.Request) {
	now := a.now()
	ipKey := "ip:" + clientIPKey(r)
	if a.SignInLimiter != nil && !a.SignInLimiter.Allow(ipKey, now) {
		writeDomainError(w, domain.ErrRateLimited)
		return
	}

	var req signInRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeDomainError(w, err)
		return
	}

	hasCode := req.SignInCode != ""
	hasPassword := req.Password != ""
	if hasCode == hasPassword {
		// Require exactly one credential mode (sign_in_code OR password).
		writeDomainError(w, domain.ErrMalformedInput)
		return
	}

	if hasCode {
		if req.Username != "" {
			writeDomainError(w, domain.ErrMalformedInput)
			return
		}
		a.signInWithCode(w, r, req.LagID, req.SignInCode, now)
		return
	}

	a.signInWithPassword(w, r, req.Username, req.LagID, req.Password, now)
}

func (a *Api) signInWithCode(w http.ResponseWriter, r *http.Request, lagID, signInCode string, now time.Time) {
	normalizedCode, err := domain.ValidateSignInInput(lagID, signInCode)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if a.SignInLimiter != nil && !a.SignInLimiter.Allow("lag:"+lagID, now) {
		writeDomainError(w, domain.ErrRateLimited)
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

	device, account, err := a.Store.ConsumeSignInCodeAndCreateSession(r.Context(), domain.SignInParams{
		LagID:            lagID,
		CodeHash:         domain.HashSHA256Hex(normalizedCode),
		TokenHash:        domain.HashSHA256Hex(rawToken),
		OnlineKeyHex:     onlineKeyHex,
		OfflineKeyHex:    offlineKeyHex,
		SessionExpiresAt: now.Add(a.cfg().SessionTTL),
		Now:              now,
	})
	if err != nil {
		_ = a.Store.RecordAuditEvent(r.Context(), domain.AuditEvent{
			EventType:  "SIGN_IN",
			LagID:      &lagID,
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

func (a *Api) signInWithPassword(w http.ResponseWriter, r *http.Request, username, lagID, password string, now time.Time) {
	if (username == "" && lagID == "") || (username != "" && lagID != "") {
		writeDomainError(w, domain.ErrMalformedInput)
		return
	}

	var normalizedUsername string
	var err error
	var rateKey string
	var auditLagID *string

	if username != "" {
		normalizedUsername, err = domain.ValidateUsername(username)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		rateKey = "user:" + normalizedUsername
	} else {
		if err := domain.ValidateLagID(lagID); err != nil {
			writeDomainError(w, err)
			return
		}
		rateKey = "lag:" + lagID
		auditLagID = &lagID
	}

	if err := domain.ValidatePassword(password); err != nil {
		writeDomainError(w, err)
		return
	}

	if a.SignInLimiter != nil && !a.SignInLimiter.Allow(rateKey, now) {
		writeDomainError(w, domain.ErrRateLimited)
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

	device, account, err := a.Store.AuthenticatePasswordAndCreateSession(r.Context(), domain.PasswordSignInParams{
		Username:         normalizedUsername,
		LagID:            lagID,
		Password:         password,
		FallbackDeviceID: "DEV-" + deviceSuffix,
		TokenHash:        domain.HashSHA256Hex(rawToken),
		OnlineKeyHex:     onlineKeyHex,
		OfflineKeyHex:    offlineKeyHex,
		SessionExpiresAt: now.Add(a.cfg().SessionTTL),
		Now:              now,
	})
	if err != nil {
		_ = a.Store.RecordAuditEvent(r.Context(), domain.AuditEvent{
			EventType:  "SIGN_IN_PASSWORD",
			LagID:      auditLagID,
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

// logoutHandler implements POST /api/auth/logout (Section 6).
func (a *Api) logoutHandler(w http.ResponseWriter, r *http.Request) {
	rawToken, ok := extractBearerToken(r)
	if !ok {
		writeDomainError(w, domain.ErrInvalidCredentials)
		return
	}

	var body struct{}
	if err := decodeJSONBody(r, &body); err != nil {
		writeDomainError(w, err)
		return
	}

	tokenHash := domain.HashSHA256Hex(rawToken)
	if err := a.Store.RevokeSessionAndDevice(r.Context(), tokenHash, a.now()); err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, logoutResponse{OK: true})
}
