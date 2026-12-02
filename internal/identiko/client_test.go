package identiko

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestLookupByLagID(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/identity/lag/LAG100002":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"status": true,
				"message": "Request successful",
				"data": {
					"lag_id": "LAG100002",
					"first_name": "Chinedu",
					"last_name": "Okafor",
					"middle_name": "Emeka",
					"date_of_birth": "2001-09-22",
					"phone_number": "+2348021234567",
					"email": "chinedu.okafor@mail.com",
					"address": "14 Marina Road, Lagos Island",
					"image_url": "https://example.com/photo.jpg",
					"verification_status": true
				}
			}`))
		case "/api/v1/identity/lag/LAG-UNVERIFIED":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"status": true,
				"message": "Request successful",
				"data": {
					"lag_id": "LAG-UNVERIFIED",
					"first_name": "Test",
					"last_name": "User",
					"middle_name": null,
					"date_of_birth": "1999-01-01",
					"phone_number": "",
					"email": "",
					"verification_status": false
				}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":false,"message":"Not found"}`))
		}
	})

	client := NewClient("https://identiko.test", "secret-key")
	client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}

	acct, err := client.LookupByLagID(context.Background(), "LAG100002")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if acct.LagID != "LAG100002" || acct.FirstName != "Chinedu" || acct.MiddleName == nil || *acct.MiddleName != "Emeka" {
		t.Fatalf("unexpected account: %+v", acct)
	}

	if _, err := client.LookupByLagID(context.Background(), "LAG-UNVERIFIED"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unverified profile, got %v", err)
	}
	if _, err := client.LookupByLagID(context.Background(), "LAG-MISSING"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing profile, got %v", err)
	}

	noKeyClient := NewClient("https://identiko.test", "")
	noKeyClient.HTTPClient = client.HTTPClient
	if _, err := noKeyClient.LookupByLagID(context.Background(), "LAG100002"); !errors.Is(err, domain.ErrServiceUnavailable) {
		t.Fatalf("expected ErrServiceUnavailable when API key is missing, got %v", err)
	}
}
