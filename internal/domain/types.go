package domain

import (
	"errors"
	"time"
)

// Domain-level sentinel errors mapped to HTTP status codes by the transport layer.
var (
	ErrMalformedInput      = errors.New("malformed input")
	ErrInvalidCredentials  = errors.New("invalid credentials")
	ErrForbidden           = errors.New("forbidden")
	ErrNotFound            = errors.New("not found")
	ErrConflict            = errors.New("conflicting state")
	ErrExpired             = errors.New("expired")
	ErrRateLimited         = errors.New("rate limited")
	ErrServiceUnavailable  = errors.New("service unavailable")
	ErrUpstreamUnavailable = errors.New("upstream service unavailable")
)

type ConsentStatus string

const (
	StatusPending   ConsentStatus = "PENDING"
	StatusApproved  ConsentStatus = "APPROVED"
	StatusDenied    ConsentStatus = "DENIED"
	StatusCompleted ConsentStatus = "COMPLETED"
	StatusExpired   ConsentStatus = "EXPIRED"
)

type ConsentScope string

const (
	ScopeLogin   ConsentScope = "login"
	ScopeProfile ConsentScope = "profile"
)

type ConsentDecision string

const (
	DecisionApprove ConsentDecision = "approve"
	DecisionDeny    ConsentDecision = "deny"
)

const (
	RequestIDByteLen  = 24
	RequestIDHexLen   = 48
	SecretKeyByteLen  = 32
	SecretKeyHexLen   = 64
	MaxOfflineAttempt = 3
	OCRASuite         = "OCRA-1:HOTP-SHA256-6:QN06"
	DecisionDomainTag = "LagIDAuth/approve/v1"
)

// Profile is the strict, minimal resident profile returned to the mobile app.
// Never includes NIN, residential address, registry images, or raw registry responses.
type Profile struct {
	LagID              string  `json:"lag_id"`
	FirstName          string  `json:"first_name"`
	MiddleName         *string `json:"middle_name"`
	LastName           string  `json:"last_name"`
	DateOfBirth        string  `json:"date_of_birth"`
	PhoneNumber        string  `json:"phone_number"`
	Email              string  `json:"email"`
	VerificationStatus bool    `json:"verification_status"`
}

type Account struct {
	LagID              string
	FirstName          string
	MiddleName         *string
	LastName           string
	DateOfBirth        string // YYYY-MM-DD
	PhoneNumber        string
	Email              string
	VerificationStatus bool
	Username           *string
	PasswordHash       *string
	SignupCompleted    bool
	SignupTokenHash    *string
	SignupExpiresAt    *time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

func (a Account) ToProfile() Profile {
	return Profile{
		LagID:              a.LagID,
		FirstName:          a.FirstName,
		MiddleName:         a.MiddleName,
		LastName:           a.LastName,
		DateOfBirth:        a.DateOfBirth,
		PhoneNumber:        a.PhoneNumber,
		Email:              a.Email,
		VerificationStatus: a.VerificationStatus,
	}
}

type Device struct {
	DeviceID      string
	LagID         string
	OnlineKeyHex  string
	OfflineKeyHex string
	KeyVersion    int
	RevokedAt     *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type SignInCode struct {
	ID         int64
	CodeHash   string
	LagID      string
	DeviceID   string
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	CreatedAt  time.Time
}

type Session struct {
	ID        int64
	TokenHash string
	LagID     string
	DeviceID  string
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

type SessionContext struct {
	Session Session
	Device  Device
	Account Account
}

type SignInResult struct {
	Token      string  `json:"token"`
	DeviceID   string  `json:"device_id"`
	OnlineKey  string  `json:"online_key"`
	OfflineKey string  `json:"offline_key"`
	Profile    Profile `json:"profile"`
}

type ConsentRequest struct {
 ScannedAt *time.Time
	ID               string
	Reference        string
	LagID            string
	ServiceID        string
	Client           string
	Purpose          string
	Scope            ConsentScope
	Attributes       []string
	BrowserSessionID string
	CallbackURL      string
	State            string
	Status           ConsentStatus
	DecidedDeviceID  *string
	DecidedAt        *time.Time
	ExpiresAt        time.Time
	CreatedAt        time.Time
}

// ConsentRequestDTO is the exact Section 3 response shape exposed to the app.
type ConsentRequestDTO struct {
	ID         string        `json:"id"`
	Reference  string        `json:"reference"`
	Client     string        `json:"client"`
	Purpose    string        `json:"purpose"`
	Scope      ConsentScope  `json:"scope"`
	Attributes []string      `json:"attributes"`
	Status     ConsentStatus `json:"status"`
	ExpiresAt  string        `json:"expires_at"`
}

// ToDTO converts a ConsentRequest into its public JSON representation at time now.
func (r ConsentRequest) ToDTO(now time.Time) ConsentRequestDTO {
	attrs := make([]string, len(r.Attributes))
	copy(attrs, r.Attributes)

	return ConsentRequestDTO{
		ID:         r.ID,
		Reference:  r.Reference,
		Client:     r.Client,
		Purpose:    r.Purpose,
		Scope:      r.Scope,
		Attributes: attrs,
		Status:     EffectiveConsentStatus(r, now),
		ExpiresAt:  r.ExpiresAt.UTC().Format(time.RFC3339),
	}
}

type ConsentNonce struct {
	ID         int64
	NonceHash  string
	RequestID  string
	DeviceID   string
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	CreatedAt  time.Time
}

type OfflineChallenge struct {
 Subject string
	ID               int64
	LagID            string
	DeviceID         string
	KeyVersion       int
	Challenge        string
	BrowserSessionID string
	ServiceID        string
	Attempts         int
	MaxAttempts      int
	ExpiresAt        time.Time
	ConsumedAt       *time.Time
	CreatedAt        time.Time
}

type AuditEvent struct {
	EventType  string
	LagID      *string
	DeviceID   *string
	RequestID  *string
	Outcome    string
	DetailJSON string
	CreatedAt  time.Time
}

type SignInParams struct {
	LagID            string
	CodeHash         string
	TokenHash        string
	OnlineKeyHex     string
	OfflineKeyHex    string
	SessionExpiresAt time.Time
	Now              time.Time
}

type DecideConsentParams struct {
	RequestID     string
	RawNonce      string
	NonceHash     string
	ActorLagID    string
	ActorDeviceID string
	Decision      ConsentDecision
	ProofHex      string
	Now           time.Time
}

type CompleteSignupParams struct {
	LagID            string
	SignupTokenHash  string
	Username         string
	PasswordHash     string
	DeviceID         string
	TokenHash        string
	OnlineKeyHex     string
	OfflineKeyHex    string
	SessionExpiresAt time.Time
	Now              time.Time
}

type PasswordSignInParams struct {
	Username         string
	LagID            string
	Password         string
	FallbackDeviceID string
	TokenHash        string
	OnlineKeyHex     string
	OfflineKeyHex    string
	SessionExpiresAt time.Time
	Now              time.Time
}

type SignupStartResult struct {
	LagID       string  `json:"lag_id"`
	SignupToken string  `json:"signup_token"`
	ExpiresAt   string  `json:"expires_at"`
	Profile     Profile `json:"profile"`
}

