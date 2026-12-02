package identiko

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

const DefaultBaseURL = "https://hackathon-api.dev.identikosharedsolutions.com"

const maxResponseBytes = 256 * 1024

// Client calls the Identiko sandbox registry exclusively from the backend.
// NOTE: Populate BaseURL from IDENTIKO_API_URL and APIKey from IDENTIKO_API_KEY.
type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
}

type lookupResponse struct {
	Status  bool        `json:"status"`
	Message string      `json:"message"`
	Data    *lookupData `json:"data"`
}

// lookupData decodes only the minimal fields needed by LagID Auth,
// intentionally ignoring address, image_url, gender, and other unnecessary fields.
type lookupData struct {
	LagID              string  `json:"lag_id"`
	FirstName          string  `json:"first_name"`
	LastName           string  `json:"last_name"`
	MiddleName         *string `json:"middle_name"`
	DateOfBirth        string  `json:"date_of_birth"`
	PhoneNumber        string  `json:"phone_number"`
	Email              string  `json:"email"`
	VerificationStatus bool    `json:"verification_status"`
}

// NewClient creates an Identiko API client with sensible defaults.
func NewClient(baseURL, apiKey string) *Client {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	return &Client{
		BaseURL: base,
		APIKey:  strings.TrimSpace(apiKey),
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
 CheckRedirect: func(req *http.Request, via []*http.Request) error {return http.ErrUseLastResponse},
		},
	}
}

// LookupByLagID validates a LagID against Identiko and returns a minimal verified Account.
// Raw upstream errors and secrets are never included in returned errors.
func (c *Client) LookupByLagID(ctx context.Context, lagID string) (*domain.Account, error) {
	if err := domain.ValidateLagID(lagID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(c.APIKey) == "" {
		return nil, fmt.Errorf("%w: identity registry not configured", domain.ErrServiceUnavailable)
	}

	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	endpoint := base + "/api/v1/identity/lag/" + url.PathEscape(lagID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build registry request", domain.ErrUpstreamUnavailable)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Key", c.APIKey)

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request,via []*http.Request)error{return http.ErrUseLastResponse}}
	}

	started := time.Now()
	log.Printf("[IDENTITY] registry_lookup_started host=%q method=GET route=/api/v1/identity/lag/[redacted]", req.URL.Hostname())
	resp, err := httpClient.Do(req)
	if err != nil {
		log.Printf("[IDENTITY] registry_lookup_failed outcome=transport_error elapsed_ms=%d", time.Since(started).Milliseconds())
		return nil, fmt.Errorf("%w: identity registry unreachable", domain.ErrUpstreamUnavailable)
	}
	defer resp.Body.Close()
	log.Printf("[IDENTITY] registry_response status=%d elapsed_ms=%d", resp.StatusCode, time.Since(started).Milliseconds())

	switch resp.StatusCode {
	case http.StatusOK:
		// proceed below
	case http.StatusBadRequest:
		return nil, fmt.Errorf("%w: invalid lag_id", domain.ErrMalformedInput)
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: lag_id not found in registry", domain.ErrNotFound)
	case http.StatusTooManyRequests:
		return nil, fmt.Errorf("%w: identity registry rate limited", domain.ErrRateLimited)
	default:
		return nil, fmt.Errorf("%w: identity registry rejected lookup", domain.ErrUpstreamUnavailable)
	}

	var parsed lookupResponse
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes))
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("%w: malformed registry response", domain.ErrUpstreamUnavailable)
	}
	if !parsed.Status || parsed.Data == nil {
		return nil, fmt.Errorf("%w: lag_id lookup unsuccessful", domain.ErrNotFound)
	}
	if !parsed.Data.VerificationStatus {
		return nil, fmt.Errorf("%w: resident identity is not verified", domain.ErrForbidden)
	}
	if strings.TrimSpace(parsed.Data.LagID) == "" || parsed.Data.LagID != lagID {
		return nil, fmt.Errorf("%w: registry lag_id mismatch", domain.ErrUpstreamUnavailable)
	}
	if _, err := time.Parse("2006-01-02", parsed.Data.DateOfBirth); err != nil {
		return nil, fmt.Errorf("%w: invalid registry date_of_birth", domain.ErrUpstreamUnavailable)
	}

	log.Printf("[IDENTITY] registry_lookup_verified outcome=success elapsed_ms=%d", time.Since(started).Milliseconds())
	return &domain.Account{
		LagID:              parsed.Data.LagID,
		FirstName:          parsed.Data.FirstName,
		MiddleName:         parsed.Data.MiddleName,
		LastName:           parsed.Data.LastName,
		DateOfBirth:        parsed.Data.DateOfBirth,
		PhoneNumber:        parsed.Data.PhoneNumber,
		Email:              parsed.Data.Email,
		VerificationStatus: parsed.Data.VerificationStatus,
	}, nil
}
