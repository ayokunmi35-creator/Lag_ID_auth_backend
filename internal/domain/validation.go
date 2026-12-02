package domain

import (
	"fmt"
	"net/url"
	"strings"
)

var allowedProfileAttributes = map[string]struct{}{
	"full_name":     {},
	"date_of_birth": {},
	"phone_number":  {},
	"email":         {},
}

// IsLowerHex reports whether s has exact length expectedLen and contains only [0-9a-f].
func IsLowerHex(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsHex reports whether s has exact length expectedLen and contains only [0-9a-fA-F].
func IsHex(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ValidateLagID validates a non-empty resident LagID string.
func ValidateLagID(lagID string) error {
	trimmed := strings.TrimSpace(lagID)
	if trimmed == "" || trimmed != lagID || len(trimmed) > 64 {
		return fmt.Errorf("%w: invalid lag_id", ErrMalformedInput)
	}
	return nil
}

// ValidateUsername validates and normalizes a signup/login username (3..32 chars of [a-zA-Z0-9_.-]).
func ValidateUsername(username string) (string, error) {
	if len(username) < 3 || len(username) > 32 || strings.TrimSpace(username) != username {
		return "", fmt.Errorf("%w: username must be 3-32 characters without surrounding whitespace", ErrMalformedInput)
	}
	for i := 0; i < len(username); i++ {
		c := username[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '_' && c != '.' && c != '-' {
			return "", fmt.Errorf("%w: username contains invalid characters", ErrMalformedInput)
		}
	}
	return strings.ToLower(username), nil
}

// ValidatePassword validates password length bounds compatible with bcrypt (8..72 bytes).
func ValidatePassword(password string) error {
	if len(password) < 8 || len(password) > 72 {
		return fmt.Errorf("%w: password must be between 8 and 72 bytes", ErrMalformedInput)
	}
	return nil
}

// ValidateSignupToken validates the 64-lowercase-hex temporary signup token.
func ValidateSignupToken(token string) error {
	if !IsLowerHex(token, SecretKeyHexLen) {
		return fmt.Errorf("%w: signup_token must be 64 lowercase hex characters", ErrMalformedInput)
	}
	return nil
}

// ValidateSignInInput validates LagID and the 64-hex-character one-time sign-in code.
func ValidateSignInInput(lagID, signInCode string) (string, error) {
	if err := ValidateLagID(lagID); err != nil {
		return "", err
	}
	if !IsHex(signInCode, SecretKeyHexLen) {
		return "", fmt.Errorf("%w: sign_in_code must be 64 hex characters", ErrMalformedInput)
	}
	return strings.ToLower(signInCode), nil
}

// ValidateRequestID validates the 48-lowercase-hex consent request ID.
func ValidateRequestID(id string) error {
	if !IsLowerHex(id, RequestIDHexLen) {
		return fmt.Errorf("%w: request id must be 48 lowercase hex characters", ErrMalformedInput)
	}
	return nil
}

// ValidateNonce validates the 64-lowercase-hex decision nonce.
func ValidateNonce(nonce string) error {
	if !IsLowerHex(nonce, SecretKeyHexLen) {
		return fmt.Errorf("%w: nonce must be 64 lowercase hex characters", ErrMalformedInput)
	}
	return nil
}

// ValidateProof validates the 64-lowercase-hex HMAC-SHA256 decision proof.
func ValidateProof(proof string) error {
	if !IsLowerHex(proof, SecretKeyHexLen) {
		return fmt.Errorf("%w: proof must be 64 lowercase hex characters", ErrMalformedInput)
	}
	return nil
}

// ValidateDecision validates that decision is "approve" or "deny".
func ValidateDecision(decision string) (ConsentDecision, error) {
	switch ConsentDecision(decision) {
	case DecisionApprove, DecisionDeny:
		return ConsentDecision(decision), nil
	default:
		return "", fmt.Errorf("%w: decision must be approve or deny", ErrMalformedInput)
	}
}

// ValidateScopeAndAttributes enforces Section 3 scope and attribute rules.
func ValidateScopeAndAttributes(scope ConsentScope, attrs []string) ([]string, error) {
	switch scope {
	case ScopeLogin:
		if len(attrs) != 0 {
			return nil, fmt.Errorf("%w: login scope requires empty attributes", ErrMalformedInput)
		}
		return []string{}, nil
	case ScopeProfile:
		if len(attrs) == 0 {
			return nil, fmt.Errorf("%w: profile scope requires at least one attribute", ErrMalformedInput)
		}
		seen := make(map[string]struct{}, len(attrs))
		out := make([]string, 0, len(attrs))
		for _, a := range attrs {
			if _, ok := allowedProfileAttributes[a]; !ok {
				return nil, fmt.Errorf("%w: unsupported profile attribute %q", ErrMalformedInput, a)
			}
			if _, dup := seen[a]; dup {
				continue
			}
			seen[a] = struct{}{}
			out = append(out, a)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported scope %q", ErrMalformedInput, scope)
	}
}

// ValidateSixDigitChallenge validates a 6-digit numeric challenge or response.
func ValidateSixDigitChallenge(code string) error {
	if len(code) != 6 {
		return fmt.Errorf("%w: code must be exactly 6 digits", ErrMalformedInput)
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return fmt.Errorf("%w: code must contain only ASCII digits", ErrMalformedInput)
		}
	}
	return nil
}

// BuildQRPayload constructs the exact QR payload specified in Section 3.
// If authHost is empty, it returns the custom scheme lagidauth://approve?request=<id>.
// Otherwise it returns https://<authHost>/approve?request=<id>.
func BuildQRPayload(requestID, authHost string) (string, error) {
	if err := ValidateRequestID(requestID); err != nil {
		return "", err
	}
	if authHost == "" {
		return "lagidauth://approve?request=" + requestID, nil
	}
	if strings.ContainsAny(authHost, "/?# \t\r\n") {
		return "", fmt.Errorf("%w: invalid auth host", ErrMalformedInput)
	}
	u := url.URL{
		Scheme:   "https",
		Host:     authHost,
		Path:     "/approve",
		RawQuery: "request=" + requestID,
	}
	return u.String(), nil
}
