package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("load .env: %v", err)
	}

	lagID := flag.String("lag-id", "LAG-TEST-001", "synthetic LagID to provision")
	deviceID := flag.String("device-id", "DEV-TEST-001", "pre-provisioned device ID")
	serviceID := flag.String("service-id", "ekohealth", "registered service ID")
	scopeFlag := flag.String("scope", "login", "consent request scope (login or profile)")
	codeTTL := flag.Duration("code-ttl", 15*time.Minute, "one-time sign-in code validity duration")
	requestTTL := flag.Duration("request-ttl", 30*time.Minute, "sample consent request validity duration")
	flag.Parse()

	if err := domain.ValidateLagID(*lagID); err != nil {
		log.Fatalf("invalid -lag-id: %v", err)
	}

	scope := domain.ConsentScope(*scopeFlag)
	var attrs []string
	if scope == domain.ScopeProfile {
		attrs = []string{"full_name", "date_of_birth", "phone_number", "email"}
	}
	validatedAttrs, err := domain.ValidateScopeAndAttributes(scope, attrs)
	if err != nil {
		log.Fatalf("invalid -scope: %v", err)
	}
	attrsJSON, err := json.Marshal(validatedAttrs)
	if err != nil {
		log.Fatalf("marshal attributes: %v", err)
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is not set")
	}

	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer sqlDB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := sqlDB.PingContext(ctx); err != nil {
		log.Fatalf("ping database: %v", err)
	}

	now := time.Now().UTC()
	rawSignInCode, err := domain.GenerateRandomHex(rand.Reader, domain.SecretKeyByteLen)
	if err != nil {
		log.Fatalf("generate sign-in code: %v", err)
	}
	codeHash := domain.HashSHA256Hex(rawSignInCode)
	codeExpiresAt := now.Add(*codeTTL)

	requestID, err := domain.GenerateRandomHex(rand.Reader, domain.RequestIDByteLen)
	if err != nil {
		log.Fatalf("generate consent request id: %v", err)
	}
	requestExpiresAt := now.Add(*requestTTL)

	qrPayload, err := domain.BuildQRPayload(requestID, os.Getenv("AUTH_HOST"))
	if err != nil {
		log.Fatalf("build QR payload: %v", err)
	}

	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		log.Fatalf("begin seed tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	const upsertServiceSQL = `
		INSERT INTO registered_services (id, name, default_purpose, callback_url, allowed_scopes_json, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE
		SET name = EXCLUDED.name,
		    default_purpose = EXCLUDED.default_purpose,
		    callback_url = EXCLUDED.callback_url,
		    allowed_scopes_json = EXCLUDED.allowed_scopes_json`
	if _, err := tx.ExecContext(
		ctx, upsertServiceSQL,
		*serviceID,
		"EkoHealth Portal",
		"Sign in to EkoHealth patient portal",
		"https://ekohealth.example.invalid/callback",
		`["login","profile"]`,
		now,
	); err != nil {
		log.Fatalf("seed registered_services: %v", err)
	}

	const upsertAccountSQL = `
		INSERT INTO accounts (
			lag_id, first_name, middle_name, last_name, date_of_birth,
			phone_number, email, verification_status, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
		ON CONFLICT (lag_id) DO UPDATE
		SET first_name = EXCLUDED.first_name,
		    middle_name = EXCLUDED.middle_name,
		    last_name = EXCLUDED.last_name,
		    date_of_birth = EXCLUDED.date_of_birth,
		    phone_number = EXCLUDED.phone_number,
		    email = EXCLUDED.email,
		    verification_status = EXCLUDED.verification_status,
		    updated_at = EXCLUDED.updated_at`
	if _, err := tx.ExecContext(
		ctx, upsertAccountSQL,
		*lagID,
		"Adeola",
		nil,
		"Ogunleye",
		"1992-08-15",
		"+2348000000101",
		"adeola.test@example.invalid",
		true,
		now,
	); err != nil {
		log.Fatalf("seed accounts: %v", err)
	}

	const upsertDeviceSQL = `
		INSERT INTO devices (device_id, lag_id, online_key_hex, offline_key_hex, key_version, revoked_at, created_at, updated_at)
		VALUES ($1, $2, '', '', 1, NULL, $3, $3)
		ON CONFLICT (device_id) DO UPDATE
		SET lag_id = EXCLUDED.lag_id,
		    revoked_at = NULL,
		    updated_at = EXCLUDED.updated_at`
	if _, err := tx.ExecContext(ctx, upsertDeviceSQL, *deviceID, *lagID, now); err != nil {
		log.Fatalf("seed devices: %v", err)
	}

	const insertSignInCodeSQL = `
		INSERT INTO sign_in_codes (code_hash, lag_id, device_id, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`
	if _, err := tx.ExecContext(ctx, insertSignInCodeSQL, codeHash, *lagID, *deviceID, codeExpiresAt, now); err != nil {
		log.Fatalf("seed sign_in_codes: %v", err)
	}

	const insertConsentRequestSQL = `
		INSERT INTO consent_requests (
			id, reference, lag_id, service_id, client_name, purpose, scope,
			attributes_json, browser_session_id, callback_url, oauth_state,
			status, expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'PENDING', $12, $13)`
	if _, err := tx.ExecContext(
		ctx, insertConsentRequestSQL,
		requestID,
		"EKO101",
		*lagID,
		*serviceID,
		"EkoHealth Portal",
		"Sign in to EkoHealth patient portal",
		string(scope),
		string(attrsJSON),
		"bsess-seed-001",
		"https://ekohealth.example.invalid/callback",
		"seed-state-001",
		requestExpiresAt,
		now,
	); err != nil {
		log.Fatalf("seed consent_requests: %v", err)
	}

	if err := tx.Commit(); err != nil {
		log.Fatalf("commit seed tx: %v", err)
	}

	fmt.Println("Seeded synthetic test data successfully:")
	fmt.Printf("  lag_id:                     %s\n", *lagID)
	fmt.Printf("  device_id:                  %s\n", *deviceID)
	fmt.Printf("  sign_in_code (64-hex):      %s\n", rawSignInCode)
	fmt.Printf("  sign_in_code_expires_at:    %s\n", codeExpiresAt.Format(time.RFC3339))
	fmt.Printf("  consent_request_id:         %s\n", requestID)
	fmt.Printf("  qr_payload:                 %s\n", qrPayload)
	fmt.Printf("  consent_request_expires_at: %s\n", requestExpiresAt.Format(time.RFC3339))
}
