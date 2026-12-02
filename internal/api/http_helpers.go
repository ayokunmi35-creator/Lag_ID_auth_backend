package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

const maxJSONBodyBytes = 64 * 1024

type apiErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func (a *Api) withSensitiveHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if a.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "database store not configured")
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), a.cfg().RequestTimeout)
		defer cancel()
		next(w, r.WithContext(ctx))
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiErrorResponse{
		Error: message,
		Code:  code,
	})
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrMalformedInput):
		writeError(w, http.StatusBadRequest, "bad_request", "malformed request")
	case errors.Is(err, domain.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid credentials or session")
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "operation forbidden")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "conflicting resource state")
	case errors.Is(err, domain.ErrExpired):
		writeError(w, http.StatusGone, "expired", "resource or credential expired")
	case errors.Is(err, domain.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
	case errors.Is(err, domain.ErrServiceUnavailable):
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "required service not configured")
	case errors.Is(err, domain.ErrUpstreamUnavailable):
		writeError(w, http.StatusBadGateway, "upstream_unavailable", "identity verification service unavailable")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/json" {
			return domain.ErrMalformedInput
		}
	}

	if r.Body == nil {
		return domain.ErrMalformedInput
	}
	defer r.Body.Close()

	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBodyBytes))
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return domain.ErrMalformedInput
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrMalformedInput
	}
	return nil
}

func extractBearerToken(r *http.Request) (string, bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return "", false
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func (a *Api) authenticateBearer(r *http.Request) (*domain.SessionContext, error) {
	rawToken, ok := extractBearerToken(r)
	if !ok {
		return nil, domain.ErrInvalidCredentials
	}
	tokenHash := domain.HashSHA256Hex(rawToken)
	sc, err := a.Store.GetSessionContext(r.Context(), tokenHash)
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateSessionAccess(sc.Session, sc.Device, sc.Account, a.now()); err != nil {
		return nil, err
	}
	return sc, nil
}

func clientIPKey(r *http.Request) string {
	// NOTE: If deployed behind a trusted reverse proxy, configure trusted proxy header
	// handling carefully instead of blindly trusting X-Forwarded-For.
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}
