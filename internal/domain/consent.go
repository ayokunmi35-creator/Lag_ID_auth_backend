package domain

import (
	"crypto/subtle"
	"fmt"
	"strings"
	"time"
)

// ValidateSignupCompleteAttempt checks that a pending signup exists, is not yet completed,
// matches the issued signup token hash, has not expired, and has a verified profile.
func ValidateSignupCompleteAttempt(acct Account, signupTokenHash string, now time.Time) error {
	if acct.SignupCompleted {
		return fmt.Errorf("%w: account signup already completed", ErrConflict)
	}
	if !acct.VerificationStatus {
		return fmt.Errorf("%w: account not verified", ErrForbidden)
	}
	if acct.SignupTokenHash == nil || acct.SignupExpiresAt == nil {
		return fmt.Errorf("%w: no active signup session", ErrInvalidCredentials)
	}
	if subtle.ConstantTimeCompare([]byte(*acct.SignupTokenHash), []byte(signupTokenHash)) != 1 {
		return fmt.Errorf("%w: invalid signup token", ErrInvalidCredentials)
	}
	if !now.Before(*acct.SignupExpiresAt) {
		return fmt.Errorf("%w: signup token expired", ErrExpired)
	}
	return nil
}

// EffectiveConsentStatus returns EXPIRED when a PENDING request has passed its expiry time.
func EffectiveConsentStatus(req ConsentRequest, now time.Time) ConsentStatus {
	if (req.Status == StatusPending || req.Status == StatusApproved) && !now.Before(req.ExpiresAt) {
		return StatusExpired
	}
	return req.Status
}

// ValidateSessionAccess checks whether a bearer session, its device, and account are valid at time now.
func ValidateSessionAccess(session Session, device Device, account Account, now time.Time) error {
	if session.RevokedAt != nil || !now.Before(session.ExpiresAt) {
		return fmt.Errorf("%w: session inactive or expired", ErrInvalidCredentials)
	}
	if device.RevokedAt != nil {
		return fmt.Errorf("%w: device revoked", ErrInvalidCredentials)
	}
	if session.LagID != account.LagID || session.DeviceID != device.DeviceID || device.LagID != account.LagID {
		return fmt.Errorf("%w: session binding mismatch", ErrForbidden)
	}
	if !account.VerificationStatus {
		return fmt.Errorf("%w: account not verified", ErrForbidden)
	}
	return nil
}

// ValidateSignInEligibility validates account, device, and code state prior to issuing a session.
func ValidateSignInEligibility(code SignInCode, account Account, device Device, now time.Time) error {
	if code.LagID != account.LagID || code.DeviceID != device.DeviceID || device.LagID != account.LagID {
		return fmt.Errorf("%w: sign-in code binding mismatch", ErrInvalidCredentials)
	}
	if code.ConsumedAt != nil {
		return fmt.Errorf("%w: sign-in code already consumed", ErrInvalidCredentials)
	}
	if !now.Before(code.ExpiresAt) {
		return fmt.Errorf("%w: sign-in code expired", ErrExpired)
	}
	if !account.VerificationStatus {
		return fmt.Errorf("%w: account not verified", ErrForbidden)
	}
	return nil
}

// CanReadConsentRequest verifies the authenticated resident is permitted to read the request.
func CanReadConsentRequest(req ConsentRequest, actorLagID string) error {
	if req.LagID != actorLagID {
		return fmt.Errorf("%w: consent request belongs to another resident", ErrForbidden)
	}
	return nil
}

// CanIssueChallenge verifies that a fresh decision nonce can be issued for req by actorLagID at now.
func CanIssueChallenge(req ConsentRequest, actorLagID string, now time.Time) error {
	if err := CanReadConsentRequest(req, actorLagID); err != nil {
		return err
	}
	switch EffectiveConsentStatus(req, now) {
	case StatusPending:
		return nil
	case StatusExpired:
		return fmt.Errorf("%w: consent request expired", ErrExpired)
	default:
		return fmt.Errorf("%w: consent request already finalized", ErrConflict)
	}
}

// ValidateDecisionAttempt checks request ownership, expiry, status, and nonce binding/validity.
func ValidateDecisionAttempt(req ConsentRequest, nonce ConsentNonce, actorLagID, actorDeviceID string, now time.Time) error {
	if err := CanIssueChallenge(req, actorLagID, now); err != nil {
		return err
	}
	if nonce.RequestID != req.ID {
		return fmt.Errorf("%w: nonce does not match request", ErrInvalidCredentials)
	}
	if nonce.DeviceID != actorDeviceID {
		return fmt.Errorf("%w: nonce bound to another device", ErrForbidden)
	}
	if nonce.ConsumedAt != nil {
		return fmt.Errorf("%w: nonce already consumed", ErrConflict)
	}
	if !now.Before(nonce.ExpiresAt) {
		return fmt.Errorf("%w: nonce expired", ErrExpired)
	}
	return nil
}

// ValidateOfflineVerification checks offline challenge eligibility before checking the OTP code.
func ValidateOfflineVerification(ch OfflineChallenge, device Device, account Account, now time.Time) error {
	if ch.LagID != account.LagID || ch.DeviceID != device.DeviceID || device.LagID != account.LagID {
		return fmt.Errorf("%w: offline challenge binding mismatch", ErrForbidden)
	}
	if device.RevokedAt != nil {
		return fmt.Errorf("%w: device revoked", ErrForbidden)
	}
	if !account.VerificationStatus {
		return fmt.Errorf("%w: account not verified", ErrForbidden)
	}
	if ch.KeyVersion != device.KeyVersion {
		return fmt.Errorf("%w: offline key rotated", ErrInvalidCredentials)
	}
	if ch.ConsumedAt != nil {
		return fmt.Errorf("%w: offline challenge already consumed", ErrConflict)
	}
	if !now.Before(ch.ExpiresAt) {
		return fmt.Errorf("%w: offline challenge expired", ErrExpired)
	}
	maxAttempts := ch.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = MaxOfflineAttempt
	}
	if ch.Attempts >= maxAttempts {
		return fmt.Errorf("%w: maximum offline verification attempts exceeded", ErrRateLimited)
	}
	return nil
}

// FilterDisclosedAttributes builds the minimal server-side attribute release map for a consent decision.
// Login scope releases no profile attributes; profile scope releases only the approved subset.
func FilterDisclosedAttributes(profile Profile, scope ConsentScope, attrs []string) map[string]any {
	if scope != ScopeProfile {
		return map[string]any{}
	}

	disclosed := make(map[string]any, len(attrs))
	for _, attr := range attrs {
		switch attr {
		case "full_name":
			parts := make([]string, 0, 3)
			if profile.FirstName != "" {
				parts = append(parts, profile.FirstName)
			}
			if profile.MiddleName != nil && strings.TrimSpace(*profile.MiddleName) != "" {
				parts = append(parts, strings.TrimSpace(*profile.MiddleName))
			}
			if profile.LastName != "" {
				parts = append(parts, profile.LastName)
			}
			disclosed["full_name"] = strings.Join(parts, " ")
		case "date_of_birth":
			disclosed["date_of_birth"] = profile.DateOfBirth
		case "phone_number":
			disclosed["phone_number"] = profile.PhoneNumber
		case "email":
			disclosed["email"] = profile.Email
		}
	}
	return disclosed
}
