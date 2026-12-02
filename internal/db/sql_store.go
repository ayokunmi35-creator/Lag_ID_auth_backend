package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
	"github.com/jackc/pgx/v5/pgconn"
)

// NOTE: This package uses database/sql with PostgreSQL-style positional placeholders
// ($1, $2, ...) backed by the pgx/v5/stdlib driver registered in main.go.

// SQLStore implements persistence using raw SQL queries over *sql.DB.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a SQLStore backed by the provided *sql.DB.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

// ConsumeSignInCodeAndCreateSession atomically validates and consumes a one-time sign-in code,
// revokes obsolete sessions and nonces, rotates device keys, and creates a new hashed session.
func (s *SQLStore) ConsumeSignInCodeAndCreateSession(ctx context.Context, p domain.SignInParams) (*domain.Device, *domain.Account, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin sign-in tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectQuery = `
		SELECT
			c.id, c.code_hash, c.lag_id, c.device_id, c.expires_at, c.consumed_at, c.created_at,
			a.lag_id, a.first_name, a.middle_name, a.last_name, TO_CHAR(a.date_of_birth, 'YYYY-MM-DD'),
			a.phone_number, a.email, a.verification_status, a.created_at, a.updated_at,
			d.device_id, d.lag_id, d.online_key_hex, d.offline_key_hex, d.key_version,
			d.revoked_at, d.created_at, d.updated_at
		FROM sign_in_codes c
		JOIN accounts a ON a.lag_id = c.lag_id
		JOIN devices d ON d.device_id = c.device_id
		WHERE c.code_hash = $1 AND c.lag_id = $2
		FOR UPDATE OF c, d`

	var (
		code    domain.SignInCode
		account domain.Account
		device  domain.Device
	)

	err = tx.QueryRowContext(ctx, selectQuery, p.CodeHash, p.LagID).Scan(
		&code.ID, &code.CodeHash, &code.LagID, &code.DeviceID, &code.ExpiresAt, &code.ConsumedAt, &code.CreatedAt,
		&account.LagID, &account.FirstName, &account.MiddleName, &account.LastName, &account.DateOfBirth,
		&account.PhoneNumber, &account.Email, &account.VerificationStatus, &account.CreatedAt, &account.UpdatedAt,
		&device.DeviceID, &device.LagID, &device.OnlineKeyHex, &device.OfflineKeyHex, &device.KeyVersion,
		&device.RevokedAt, &device.CreatedAt, &device.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, nil, fmt.Errorf("select sign-in code: %w", err)
	}

	if err := domain.ValidateSignInEligibility(code, account, device, p.Now); err != nil {
		return nil, nil, err
	}

	const consumeCodeSQL = `
		UPDATE sign_in_codes
		SET consumed_at = $1
		WHERE id = $2 AND consumed_at IS NULL`
	res, err := tx.ExecContext(ctx, consumeCodeSQL, p.Now, code.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("consume sign-in code: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return nil, nil, domain.ErrInvalidCredentials
	}

	const revokeSessionsSQL = `
		UPDATE sessions
		SET revoked_at = $1
		WHERE device_id = $2 AND revoked_at IS NULL`
	if _, err := tx.ExecContext(ctx, revokeSessionsSQL, p.Now, device.DeviceID); err != nil {
		return nil, nil, fmt.Errorf("revoke obsolete sessions: %w", err)
	}

	const revokeNoncesSQL = `
		UPDATE consent_nonces
		SET consumed_at = $1
		WHERE device_id = $2 AND consumed_at IS NULL`
	if _, err := tx.ExecContext(ctx, revokeNoncesSQL, p.Now, device.DeviceID); err != nil {
		return nil, nil, fmt.Errorf("revoke obsolete nonces: %w", err)
	}

	const rotateDeviceKeysSQL = `
		UPDATE devices
		SET online_key_hex = $1,
		    offline_key_hex = $2,
		    key_version = key_version + 1,
		    revoked_at = NULL,
		    updated_at = $3
		WHERE device_id = $4`
	if _, err := tx.ExecContext(ctx, rotateDeviceKeysSQL, p.OnlineKeyHex, p.OfflineKeyHex, p.Now, device.DeviceID); err != nil {
		return nil, nil, fmt.Errorf("rotate device keys: %w", err)
	}
	device.OnlineKeyHex = p.OnlineKeyHex
	device.OfflineKeyHex = p.OfflineKeyHex
	device.KeyVersion++
	device.RevokedAt = nil
	device.UpdatedAt = p.Now

	const insertSessionSQL = `
		INSERT INTO sessions (token_hash, lag_id, device_id, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`
	if _, err := tx.ExecContext(ctx, insertSessionSQL, p.TokenHash, account.LagID, device.DeviceID, p.SessionExpiresAt, p.Now); err != nil {
		return nil, nil, fmt.Errorf("insert session: %w", err)
	}

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "SIGN_IN",
		LagID:      &account.LagID,
		DeviceID:   &device.DeviceID,
		Outcome:    "SUCCESS",
		DetailJSON: "{}",
		CreatedAt:  p.Now,
	}); err != nil {
		return nil, nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit sign-in tx: %w", err)
	}
	return &device, &account, nil
}

// GetSessionContext looks up a bearer session along with its bound device and resident account.
func (s *SQLStore) GetSessionContext(ctx context.Context, tokenHash string) (*domain.SessionContext, error) {
	const query = `
		SELECT
			s.id, s.token_hash, s.lag_id, s.device_id, s.expires_at, s.revoked_at, s.created_at,
			d.device_id, d.lag_id, d.online_key_hex, d.offline_key_hex, d.key_version,
			d.revoked_at, d.created_at, d.updated_at,
			a.lag_id, a.first_name, a.middle_name, a.last_name, TO_CHAR(a.date_of_birth, 'YYYY-MM-DD'),
			a.phone_number, a.email, a.verification_status, a.created_at, a.updated_at
		FROM sessions s
		JOIN devices d ON d.device_id = s.device_id
		JOIN accounts a ON a.lag_id = s.lag_id
		WHERE s.token_hash = $1`

	var sc domain.SessionContext
	err := s.db.QueryRowContext(ctx, query, tokenHash).Scan(
		&sc.Session.ID, &sc.Session.TokenHash, &sc.Session.LagID, &sc.Session.DeviceID,
		&sc.Session.ExpiresAt, &sc.Session.RevokedAt, &sc.Session.CreatedAt,
		&sc.Device.DeviceID, &sc.Device.LagID, &sc.Device.OnlineKeyHex, &sc.Device.OfflineKeyHex,
		&sc.Device.KeyVersion, &sc.Device.RevokedAt, &sc.Device.CreatedAt, &sc.Device.UpdatedAt,
		&sc.Account.LagID, &sc.Account.FirstName, &sc.Account.MiddleName, &sc.Account.LastName,
		&sc.Account.DateOfBirth, &sc.Account.PhoneNumber, &sc.Account.Email,
		&sc.Account.VerificationStatus, &sc.Account.CreatedAt, &sc.Account.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("select session context: %w", err)
	}
	return &sc, nil
}

// RevokeSessionAndDevice revokes the session and its device credentials idempotently.
// An already-revoked session returns nil; an unknown or expired session returns ErrInvalidCredentials.
func (s *SQLStore) RevokeSessionAndDevice(ctx context.Context, tokenHash string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin logout tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectSessionSQL = `
		SELECT lag_id, device_id, expires_at, revoked_at
		FROM sessions
		WHERE token_hash = $1
		FOR UPDATE`

	var (
		lagID     string
		deviceID  string
		expiresAt time.Time
		revokedAt *time.Time
	)
	err = tx.QueryRowContext(ctx, selectSessionSQL, tokenHash).Scan(&lagID, &deviceID, &expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrInvalidCredentials
	}
	if err != nil {
		return fmt.Errorf("select session for logout: %w", err)
	}

	if revokedAt != nil {
		return nil
	}
	if !now.Before(expiresAt) {
		return domain.ErrInvalidCredentials
	}

	const revokeSessionsSQL = `
		UPDATE sessions
		SET revoked_at = $1
		WHERE device_id = $2 AND revoked_at IS NULL`
	if _, err := tx.ExecContext(ctx, revokeSessionsSQL, now, deviceID); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}

	const revokeDeviceSQL = `
		UPDATE devices
		SET revoked_at = $1,
		    online_key_hex = '',
		    offline_key_hex = '',
		    key_version = key_version + 1,
		    updated_at = $1
		WHERE device_id = $2`
	if _, err := tx.ExecContext(ctx, revokeDeviceSQL, now, deviceID); err != nil {
		return fmt.Errorf("revoke device: %w", err)
	}

	const revokeNoncesSQL = `
		UPDATE consent_nonces
		SET consumed_at = $1
		WHERE device_id = $2 AND consumed_at IS NULL`
	if _, err := tx.ExecContext(ctx, revokeNoncesSQL, now, deviceID); err != nil {
		return fmt.Errorf("revoke nonces: %w", err)
	}

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "LOGOUT",
		LagID:      &lagID,
		DeviceID:   &deviceID,
		Outcome:    "SUCCESS",
		DetailJSON: "{}",
		CreatedAt:  now,
	}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit logout tx: %w", err)
	}
	return nil
}

// GetConsentRequestByID fetches a consent request by its 48-hex ID.
func (s *SQLStore) GetConsentRequestByID(ctx context.Context, requestID string) (*domain.ConsentRequest, error) {
	const query = `
		SELECT
			id, reference, lag_id, service_id, client_name, purpose, scope,
			attributes_json, browser_session_id, callback_url, oauth_state,
			status, decided_device_id, decided_at, expires_at, created_at, scanned_at
		FROM consent_requests
		WHERE id = $1`

	req, err := scanConsentRequest(s.db.QueryRowContext(ctx, query, requestID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select consent request: %w", err)
	}
	return req, nil
}

// IssueConsentNonce locks the consent request, checks eligibility, and persists a single-use nonce.
func (s *SQLStore) IssueConsentNonce(ctx context.Context, actorLagID string, nonce domain.ConsentNonce, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin challenge tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectReqSQL = `
		SELECT
			id, reference, lag_id, service_id, client_name, purpose, scope,
			attributes_json, browser_session_id, callback_url, oauth_state,
			status, decided_device_id, decided_at, expires_at, created_at, scanned_at
		FROM consent_requests
		WHERE id = $1
		FOR UPDATE`

	req, err := scanConsentRequest(tx.QueryRowContext(ctx, selectReqSQL, nonce.RequestID))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("lock consent request: %w", err)
	}

	if err := domain.CanIssueChallenge(*req, actorLagID, now); err != nil {
		return err
	}

	const insertNonceSQL = `
		INSERT INTO consent_nonces (nonce_hash, request_id, device_id, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`
	if _, err := tx.ExecContext(ctx, insertNonceSQL, nonce.NonceHash, nonce.RequestID, nonce.DeviceID, nonce.ExpiresAt, nonce.CreatedAt); err != nil {
		return fmt.Errorf("insert consent nonce: %w", err)
	}

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "CONSENT_CHALLENGE_ISSUED",
		LagID:      &actorLagID,
		DeviceID:   &nonce.DeviceID,
		RequestID:  &req.ID,
		Outcome:    "SUCCESS",
		DetailJSON: "{}",
		CreatedAt:  now,
	}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit challenge tx: %w", err)
	}
	return nil
}

// DecideConsentRequest locks the request, nonce, and device, verifies the HMAC-SHA256 proof,
// atomically consumes the nonce, transitions the request status, and logs an audit event.
func (s *SQLStore) DecideConsentRequest(ctx context.Context, p domain.DecideConsentParams) (*domain.ConsentRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin decision tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectReqSQL = `
		SELECT
			id, reference, lag_id, service_id, client_name, purpose, scope,
			attributes_json, browser_session_id, callback_url, oauth_state,
			status, decided_device_id, decided_at, expires_at, created_at, scanned_at
		FROM consent_requests
		WHERE id = $1
		FOR UPDATE`

	req, err := scanConsentRequest(tx.QueryRowContext(ctx, selectReqSQL, p.RequestID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lock consent request: %w", err)
	}

	const selectNonceSQL = `
		SELECT id, nonce_hash, request_id, device_id, expires_at, consumed_at, created_at
		FROM consent_nonces
		WHERE nonce_hash = $1 AND request_id = $2
		FOR UPDATE`

	var nonce domain.ConsentNonce
	err = tx.QueryRowContext(ctx, selectNonceSQL, p.NonceHash, p.RequestID).Scan(
		&nonce.ID, &nonce.NonceHash, &nonce.RequestID, &nonce.DeviceID,
		&nonce.ExpiresAt, &nonce.ConsumedAt, &nonce.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("lock consent nonce: %w", err)
	}

	if err := domain.ValidateDecisionAttempt(*req, nonce, p.ActorLagID, p.ActorDeviceID, p.Now); err != nil {
		return nil, err
	}

	const selectDeviceSQL = `
		SELECT online_key_hex, revoked_at
		FROM devices
		WHERE device_id = $1
		FOR UPDATE`
	var (
		onlineKeyHex    string
		deviceRevokedAt *time.Time
	)
	err = tx.QueryRowContext(ctx, selectDeviceSQL, p.ActorDeviceID).Scan(&onlineKeyHex, &deviceRevokedAt)
	if errors.Is(err, sql.ErrNoRows) || deviceRevokedAt != nil {
		return nil, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("lock device for decision: %w", err)
	}

	ok, err := domain.VerifyDecisionProof(onlineKeyHex, req.ID, p.RawNonce, p.Decision, p.ProofHex)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrInvalidCredentials
	}

	const consumeNonceSQL = `
		UPDATE consent_nonces
		SET consumed_at = $1
		WHERE id = $2 AND consumed_at IS NULL`
	res, err := tx.ExecContext(ctx, consumeNonceSQL, p.Now, nonce.ID)
	if err != nil {
		return nil, fmt.Errorf("consume consent nonce: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return nil, domain.ErrConflict
	}

	nextStatus := domain.StatusDenied
	eventType := "CONSENT_DENIED"
	if p.Decision == domain.DecisionApprove {
		nextStatus = domain.StatusApproved
		eventType = "CONSENT_APPROVED"
	}

	const updateReqSQL = `
		UPDATE consent_requests
		SET status = $1,
		    decided_device_id = $2,
		    decided_at = $3
		WHERE id = $4 AND status = 'PENDING'`
	res, err = tx.ExecContext(ctx, updateReqSQL, string(nextStatus), p.ActorDeviceID, p.Now, req.ID)
	if err != nil {
		return nil, fmt.Errorf("update consent request status: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return nil, domain.ErrConflict
	}

	req.Status = nextStatus
	req.DecidedDeviceID = &p.ActorDeviceID
	req.DecidedAt = &p.Now

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  eventType,
		LagID:      &p.ActorLagID,
		DeviceID:   &p.ActorDeviceID,
		RequestID:  &req.ID,
		Outcome:    "SUCCESS",
		DetailJSON: fmt.Sprintf(`{"scope":%q}`, req.Scope),
		CreatedAt:  p.Now,
	}); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit decision tx: %w", err)
	}
	return req, nil
}

// CreateOfflineChallenge creates a single-use 6-digit OCRA challenge bound to a device key version,
// browser session, and registered service.
func (s *SQLStore) CreateOfflineChallenge(
	ctx context.Context,
	lagID, deviceID, browserSessionID, serviceID string,
	expiresAt, now time.Time,
	genChallenge func() (string, error),
) (*domain.OfflineChallenge, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin offline challenge tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectBindingSQL = `
		SELECT d.key_version, d.revoked_at, d.offline_key_hex, a.verification_status
		FROM devices d
		JOIN accounts a ON a.lag_id = d.lag_id
		JOIN registered_services rs ON rs.id = $3
		WHERE d.device_id = $1 AND d.lag_id = $2`

	var (
		keyVersion    int
		revokedAt     *time.Time
		offlineKeyHex string
		verified      bool
	)
	err = tx.QueryRowContext(ctx, selectBindingSQL, deviceID, lagID, serviceID).Scan(
		&keyVersion, &revokedAt, &offlineKeyHex, &verified,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select offline challenge binding: %w", err)
	}
	if revokedAt != nil || !verified || !domain.IsLowerHex(offlineKeyHex, domain.SecretKeyHexLen) {
		return nil, domain.ErrForbidden
	}

	const insertSQL = `
		INSERT INTO offline_challenges (
			lag_id, device_id, key_version, challenge, browser_session_id,
			service_id, attempts, max_attempts, expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, 0, $7, $8, $9) ON CONFLICT (device_id,key_version,challenge) DO NOTHING
		RETURNING id`

	for range 8 {
		challenge, err := genChallenge()
		if err != nil {
			return nil, fmt.Errorf("generate offline challenge: %w", err)
		}

		var id int64
		err = tx.QueryRowContext(
			ctx, insertSQL,
			lagID, deviceID, keyVersion, challenge, browserSessionID,
			serviceID, domain.MaxOfflineAttempt, expiresAt, now,
		).Scan(&id)
		if err != nil {
			if errors.Is(err,sql.ErrNoRows) {
				continue
			}
			return nil, fmt.Errorf("insert offline challenge: %w", err)
		}

		if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
			EventType:  "OFFLINE_CHALLENGE_ISSUED",
			LagID:      &lagID,
			DeviceID:   &deviceID,
			Outcome:    "SUCCESS",
			DetailJSON: fmt.Sprintf(`{"service_id":%q}`, serviceID),
			CreatedAt:  now,
		}); err != nil {
			return nil, err
		}

		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit offline challenge tx: %w", err)
		}

		return &domain.OfflineChallenge{
			ID:               id,
			LagID:            lagID,
			DeviceID:         deviceID,
			KeyVersion:       keyVersion,
			Challenge:        challenge,
			BrowserSessionID: browserSessionID,
			ServiceID:        serviceID,
			Attempts:         0,
			MaxAttempts:      domain.MaxOfflineAttempt,
			ExpiresAt:        expiresAt,
			CreatedAt:        now,
		}, nil
	}

	return nil, fmt.Errorf("failed to allocate unique offline challenge")
}

// VerifyAndConsumeOfflineChallenge validates the 6-digit OCRA response, enforces max 3 attempts,
// persists attempt increments even on failure, and atomically consumes the challenge on success.
func (s *SQLStore) VerifyAndConsumeOfflineChallenge(
	ctx context.Context,
	lagID, deviceID, challenge, responseCode string,
	now time.Time,
) (*domain.OfflineChallenge, error) {return s.verifyOffline(ctx,lagID,deviceID,challenge,responseCode,now,nil,"")}
func(s *SQLStore) VerifyBoundOffline(ctx context.Context, lagID,deviceID,challenge,responseCode string,now time.Time,b domain.PortalBinding,candidate string)(*domain.OfflineChallenge,error){return s.verifyOffline(ctx,lagID,deviceID,challenge,responseCode,now,&b,candidate)}
func(s *SQLStore) verifyOffline(ctx context.Context,lagID,deviceID,challenge,responseCode string,now time.Time,b *domain.PortalBinding,candidate string)(*domain.OfflineChallenge,error){
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin offline verify tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectSQL = `
		SELECT
			oc.id, oc.lag_id, oc.device_id, oc.key_version, oc.challenge,
			oc.browser_session_id, oc.service_id, oc.attempts, oc.max_attempts,
			oc.expires_at, oc.consumed_at, oc.created_at,
			d.device_id, d.lag_id, d.online_key_hex, d.offline_key_hex, d.key_version,
			d.revoked_at, d.created_at, d.updated_at,
			a.lag_id, a.first_name, a.middle_name, a.last_name, TO_CHAR(a.date_of_birth, 'YYYY-MM-DD'),
			a.phone_number, a.email, a.verification_status, a.created_at, a.updated_at
		FROM offline_challenges oc
		JOIN devices d ON d.device_id = oc.device_id
		JOIN accounts a ON a.lag_id = oc.lag_id
		WHERE oc.lag_id = $1 AND oc.device_id = $2 AND oc.challenge = $3 AND oc.key_version = d.key_version
		FOR UPDATE OF oc, d`

	var (
		ch      domain.OfflineChallenge
		device  domain.Device
		account domain.Account
	)
	err = tx.QueryRowContext(ctx, selectSQL, lagID, deviceID, challenge).Scan(
		&ch.ID, &ch.LagID, &ch.DeviceID, &ch.KeyVersion, &ch.Challenge,
		&ch.BrowserSessionID, &ch.ServiceID, &ch.Attempts, &ch.MaxAttempts,
		&ch.ExpiresAt, &ch.ConsumedAt, &ch.CreatedAt,
		&device.DeviceID, &device.LagID, &device.OnlineKeyHex, &device.OfflineKeyHex, &device.KeyVersion,
		&device.RevokedAt, &device.CreatedAt, &device.UpdatedAt,
		&account.LagID, &account.FirstName, &account.MiddleName, &account.LastName, &account.DateOfBirth,
		&account.PhoneNumber, &account.Email, &account.VerificationStatus, &account.CreatedAt, &account.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("select offline challenge: %w", err)
	}

	if b!=nil && (ch.ServiceID!=b.ServiceID || ch.BrowserSessionID!=b.BrowserSessionHash){return nil,domain.ErrNotFound}
 if err := domain.ValidateOfflineVerification(ch, device, account, now); err != nil {
		return nil, err
	}

	const incrementAttemptSQL = `
		UPDATE offline_challenges
		SET attempts = attempts + 1
		WHERE id = $1`
	if _, err := tx.ExecContext(ctx, incrementAttemptSQL, ch.ID); err != nil {
		return nil, fmt.Errorf("increment offline attempts: %w", err)
	}
	ch.Attempts++

	ok, err := domain.VerifyOCRA(device.OfflineKeyHex, ch.Challenge, responseCode)
	if err != nil {
		return nil, err
	}
	if !ok {
		if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
			EventType:  "OFFLINE_VERIFY",
			LagID:      &lagID,
			DeviceID:   &deviceID,
			Outcome:    "FAILURE",
			DetailJSON: fmt.Sprintf(`{"attempts":%d}`, ch.Attempts),
			CreatedAt:  now,
		}); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("commit failed offline attempt: %w", err)
		}
		return nil, domain.ErrInvalidCredentials
	}

	const consumeSQL = `
		UPDATE offline_challenges
		SET consumed_at = $1
		WHERE id = $2 AND consumed_at IS NULL`
	res, err := tx.ExecContext(ctx, consumeSQL, now, ch.ID)
	if err != nil {
		return nil, fmt.Errorf("consume offline challenge: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return nil, domain.ErrConflict
	}
	ch.ConsumedAt = &now

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "OFFLINE_VERIFY",
		LagID:      &lagID,
		DeviceID:   &deviceID,
		Outcome:    "SUCCESS",
		DetailJSON: fmt.Sprintf(`{"service_id":%q}`, ch.ServiceID),
		CreatedAt:  now,
	}); err != nil {
		return nil, err
	}

	if b!=nil {if err:=tx.QueryRowContext(ctx,`INSERT INTO portal_subjects(service_id,lag_id,subject) VALUES($1,$2,$3) ON CONFLICT(service_id,lag_id) DO UPDATE SET subject=portal_subjects.subject RETURNING subject`,b.ServiceID,lagID,candidate).Scan(&ch.Subject);err!=nil{return nil,err}}
 if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit offline verify tx: %w", err)
	}
	return &ch, nil
}

// CreateConsentRequest persists a new server-bound consent request (used by the portal/backend flow).
func (s *SQLStore) CreateConsentRequest(ctx context.Context, req domain.ConsentRequest) error {
	attrsJSON, err := json.Marshal(req.Attributes)
	if err != nil {
		return fmt.Errorf("marshal attributes: %w", err)
	}

	const query = `
		INSERT INTO consent_requests (
			id, reference, lag_id, service_id, client_name, purpose, scope,
			attributes_json, browser_session_id, callback_url, oauth_state,
			status, expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`

	_, err = s.db.ExecContext(
		ctx, query,
		req.ID, req.Reference, req.LagID, req.ServiceID, req.Client, req.Purpose,
		string(req.Scope), string(attrsJSON), req.BrowserSessionID, req.CallbackURL,
		req.State, string(req.Status), req.ExpiresAt, req.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert consent request: %w", err)
	}
	return nil
}

// RecordAuditEvent writes an audit log record outside a business transaction (e.g. failed attempts).
func (s *SQLStore) RecordAuditEvent(ctx context.Context, ev domain.AuditEvent) error {
	const query = `
		INSERT INTO audit_logs (event_type, lag_id, device_id, request_id, outcome, detail_json, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	detail := ev.DetailJSON
	if detail == "" {
		detail = "{}"
	}
	_, err := s.db.ExecContext(ctx, query, ev.EventType, ev.LagID, ev.DeviceID, ev.RequestID, ev.Outcome, detail, ev.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

// UpsertPendingSignup creates or refreshes an incomplete account from a verified Identiko profile
// and binds a short-lived signup token hash. Returns ErrConflict if signup is already completed.
func (s *SQLStore) UpsertPendingSignup(
	ctx context.Context,
	acct domain.Account,
	signupTokenHash string,
	signupExpiresAt, now time.Time,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin signup start tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const checkSQL = `SELECT signup_completed FROM accounts WHERE lag_id = $1 FOR UPDATE`
	var completed bool
	err = tx.QueryRowContext(ctx, checkSQL, acct.LagID).Scan(&completed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check account signup state: %w", err)
	}
	if err == nil && completed {
		return domain.ErrConflict
	}

	const upsertSQL = `
		INSERT INTO accounts (
			lag_id, first_name, middle_name, last_name, date_of_birth,
			phone_number, email, verification_status, signup_completed,
			signup_token_hash, signup_expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, FALSE, $9, $10, $11, $11)
		ON CONFLICT (lag_id) DO UPDATE
		SET first_name = EXCLUDED.first_name,
		    middle_name = EXCLUDED.middle_name,
		    last_name = EXCLUDED.last_name,
		    date_of_birth = EXCLUDED.date_of_birth,
		    phone_number = EXCLUDED.phone_number,
		    email = EXCLUDED.email,
		    verification_status = EXCLUDED.verification_status,
		    signup_token_hash = EXCLUDED.signup_token_hash,
		    signup_expires_at = EXCLUDED.signup_expires_at,
		    updated_at = EXCLUDED.updated_at
		WHERE accounts.signup_completed = FALSE`

	res, err := tx.ExecContext(
		ctx, upsertSQL,
		acct.LagID, acct.FirstName, acct.MiddleName, acct.LastName, acct.DateOfBirth,
		acct.PhoneNumber, acct.Email, acct.VerificationStatus,
		signupTokenHash, signupExpiresAt, now,
	)
	if err != nil {
		return fmt.Errorf("upsert pending signup: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return domain.ErrConflict
	}

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "SIGNUP_STARTED",
		LagID:      &acct.LagID,
		Outcome:    "SUCCESS",
		DetailJSON: "{}",
		CreatedAt:  now,
	}); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit signup start tx: %w", err)
	}
	return nil
}

// CompleteSignupAndCreateSession validates the pending signup token, sets username/password,
// provisions or rotates a device with fresh online/offline keys, and creates a bearer session.
func (s *SQLStore) CompleteSignupAndCreateSession(ctx context.Context, p domain.CompleteSignupParams) (*domain.Device, *domain.Account, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin signup complete tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectAcctSQL = `
		SELECT
			lag_id, first_name, middle_name, last_name, TO_CHAR(date_of_birth, 'YYYY-MM-DD'),
			phone_number, email, verification_status, username, password_hash,
			signup_completed, signup_token_hash, signup_expires_at, created_at, updated_at
		FROM accounts
		WHERE lag_id = $1
		FOR UPDATE`

	var acct domain.Account
	err = tx.QueryRowContext(ctx, selectAcctSQL, p.LagID).Scan(
		&acct.LagID, &acct.FirstName, &acct.MiddleName, &acct.LastName, &acct.DateOfBirth,
		&acct.PhoneNumber, &acct.Email, &acct.VerificationStatus, &acct.Username, &acct.PasswordHash,
		&acct.SignupCompleted, &acct.SignupTokenHash, &acct.SignupExpiresAt, &acct.CreatedAt, &acct.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("select account for signup completion: %w", err)
	}

	if err := domain.ValidateSignupCompleteAttempt(acct, p.SignupTokenHash, p.Now); err != nil {
		return nil, nil, err
	}

	const completeAcctSQL = `
		UPDATE accounts
		SET username = $1,
		    password_hash = $2,
		    signup_completed = TRUE,
		    signup_token_hash = NULL,
		    signup_expires_at = NULL,
		    updated_at = $3
		WHERE lag_id = $4 AND signup_completed = FALSE`
	res, err := tx.ExecContext(ctx, completeAcctSQL, p.Username, p.PasswordHash, p.Now, acct.LagID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, nil, domain.ErrConflict
		}
		return nil, nil, fmt.Errorf("update account credentials: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 {
		return nil, nil, domain.ErrConflict
	}

	acct.Username = &p.Username
	acct.PasswordHash = &p.PasswordHash
	acct.SignupCompleted = true
	acct.SignupTokenHash = nil
	acct.SignupExpiresAt = nil
	acct.UpdatedAt = p.Now

	device, err := provisionOrRotateDeviceTx(ctx, tx, acct.LagID, p.DeviceID, p.OnlineKeyHex, p.OfflineKeyHex, p.Now)
	if err != nil {
		return nil, nil, err
	}

	const insertSessionSQL = `
		INSERT INTO sessions (token_hash, lag_id, device_id, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`
	if _, err := tx.ExecContext(ctx, insertSessionSQL, p.TokenHash, acct.LagID, device.DeviceID, p.SessionExpiresAt, p.Now); err != nil {
		return nil, nil, fmt.Errorf("insert signup session: %w", err)
	}

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "SIGNUP_COMPLETED",
		LagID:      &acct.LagID,
		DeviceID:   &device.DeviceID,
		Outcome:    "SUCCESS",
		DetailJSON: "{}",
		CreatedAt:  p.Now,
	}); err != nil {
		return nil, nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit signup complete tx: %w", err)
	}
	return device, &acct, nil
}

// AuthenticatePasswordAndCreateSession verifies username or LagID + password, rotates device keys,
// revokes obsolete sessions on that device, and creates a new hashed bearer session.
func (s *SQLStore) AuthenticatePasswordAndCreateSession(ctx context.Context, p domain.PasswordSignInParams) (*domain.Device, *domain.Account, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin password sign-in tx: %w", err)
	}
	defer rollbackQuietly(tx)

	const selectByUsernameSQL = `
		SELECT
			lag_id, first_name, middle_name, last_name, TO_CHAR(date_of_birth, 'YYYY-MM-DD'),
			phone_number, email, verification_status, username, password_hash,
			signup_completed, signup_token_hash, signup_expires_at, created_at, updated_at
		FROM accounts
		WHERE LOWER(username) = LOWER($1)
		FOR UPDATE`

	const selectByLagIDSQL = `
		SELECT
			lag_id, first_name, middle_name, last_name, TO_CHAR(date_of_birth, 'YYYY-MM-DD'),
			phone_number, email, verification_status, username, password_hash,
			signup_completed, signup_token_hash, signup_expires_at, created_at, updated_at
		FROM accounts
		WHERE lag_id = $1
		FOR UPDATE`

	var row *sql.Row
	if p.Username != "" {
		row = tx.QueryRowContext(ctx, selectByUsernameSQL, p.Username)
	} else {
		row = tx.QueryRowContext(ctx, selectByLagIDSQL, p.LagID)
	}

	var acct domain.Account
	err = row.Scan(
		&acct.LagID, &acct.FirstName, &acct.MiddleName, &acct.LastName, &acct.DateOfBirth,
		&acct.PhoneNumber, &acct.Email, &acct.VerificationStatus, &acct.Username, &acct.PasswordHash,
		&acct.SignupCompleted, &acct.SignupTokenHash, &acct.SignupExpiresAt, &acct.CreatedAt, &acct.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, nil, fmt.Errorf("select account for password sign-in: %w", err)
	}

	if !acct.SignupCompleted || acct.PasswordHash == nil || !domain.VerifyPassword(*acct.PasswordHash, p.Password) {
		return nil, nil, domain.ErrInvalidCredentials
	}
	if !acct.VerificationStatus {
		return nil, nil, domain.ErrForbidden
	}

	device, err := provisionOrRotateDeviceTx(ctx, tx, acct.LagID, p.FallbackDeviceID, p.OnlineKeyHex, p.OfflineKeyHex, p.Now)
	if err != nil {
		return nil, nil, err
	}

	const insertSessionSQL = `
		INSERT INTO sessions (token_hash, lag_id, device_id, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)`
	if _, err := tx.ExecContext(ctx, insertSessionSQL, p.TokenHash, acct.LagID, device.DeviceID, p.SessionExpiresAt, p.Now); err != nil {
		return nil, nil, fmt.Errorf("insert password session: %w", err)
	}

	if err := insertAuditLogTx(ctx, tx, domain.AuditEvent{
		EventType:  "SIGN_IN_PASSWORD",
		LagID:      &acct.LagID,
		DeviceID:   &device.DeviceID,
		Outcome:    "SUCCESS",
		DetailJSON: "{}",
		CreatedAt:  p.Now,
	}); err != nil {
		return nil, nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit password sign-in tx: %w", err)
	}
	return device, &acct, nil
}

func provisionOrRotateDeviceTx(ctx context.Context, tx *sql.Tx, lagID, newDeviceID, onlineKeyHex, offlineKeyHex string, now time.Time) (*domain.Device, error) {
	const selectDeviceSQL = `
		SELECT device_id, key_version, created_at
		FROM devices
		WHERE lag_id = $1
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE`

	var dev domain.Device
	err := tx.QueryRowContext(ctx, selectDeviceSQL, lagID).Scan(&dev.DeviceID, &dev.KeyVersion, &dev.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		const insertDeviceSQL = `
			INSERT INTO devices (device_id, lag_id, online_key_hex, offline_key_hex, key_version, revoked_at, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 1, NULL, $5, $5)`
		if _, err := tx.ExecContext(ctx, insertDeviceSQL, newDeviceID, lagID, onlineKeyHex, offlineKeyHex, now); err != nil {
			return nil, fmt.Errorf("insert device: %w", err)
		}
		return &domain.Device{
			DeviceID:      newDeviceID,
			LagID:         lagID,
			OnlineKeyHex:  onlineKeyHex,
			OfflineKeyHex: offlineKeyHex,
			KeyVersion:    1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("select device: %w", err)
	}

	const revokeSessionsSQL = `
		UPDATE sessions
		SET revoked_at = $1
		WHERE device_id = $2 AND revoked_at IS NULL`
	if _, err := tx.ExecContext(ctx, revokeSessionsSQL, now, dev.DeviceID); err != nil {
		return nil, fmt.Errorf("revoke obsolete sessions: %w", err)
	}

	const revokeNoncesSQL = `
		UPDATE consent_nonces
		SET consumed_at = $1
		WHERE device_id = $2 AND consumed_at IS NULL`
	if _, err := tx.ExecContext(ctx, revokeNoncesSQL, now, dev.DeviceID); err != nil {
		return nil, fmt.Errorf("revoke obsolete nonces: %w", err)
	}

	const rotateSQL = `
		UPDATE devices
		SET online_key_hex = $1,
		    offline_key_hex = $2,
		    key_version = key_version + 1,
		    revoked_at = NULL,
		    updated_at = $3
		WHERE device_id = $4`
	if _, err := tx.ExecContext(ctx, rotateSQL, onlineKeyHex, offlineKeyHex, now, dev.DeviceID); err != nil {
		return nil, fmt.Errorf("rotate device keys: %w", err)
	}

	dev.LagID = lagID
	dev.OnlineKeyHex = onlineKeyHex
	dev.OfflineKeyHex = offlineKeyHex
	dev.KeyVersion++
	dev.RevokedAt = nil
	dev.UpdatedAt = now
	return &dev, nil
}

func insertAuditLogTx(ctx context.Context, tx *sql.Tx, ev domain.AuditEvent) error {
	const query = `
		INSERT INTO audit_logs (event_type, lag_id, device_id, request_id, outcome, detail_json, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	detail := ev.DetailJSON
	if detail == "" {
		detail = "{}"
	}
	if _, err := tx.ExecContext(ctx, query, ev.EventType, ev.LagID, ev.DeviceID, ev.RequestID, ev.Outcome, detail, ev.CreatedAt); err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

func scanConsentRequest(row *sql.Row) (*domain.ConsentRequest, error) {
	var (
		req       domain.ConsentRequest
 lagID sql.NullString
		scope     string
		attrsJSON string
		status    string
	)
	err := row.Scan(
		&req.ID, &req.Reference, &lagID, &req.ServiceID, &req.Client, &req.Purpose,
		&scope, &attrsJSON, &req.BrowserSessionID, &req.CallbackURL, &req.State,
		&status, &req.DecidedDeviceID, &req.DecidedAt, &req.ExpiresAt, &req.CreatedAt, &req.ScannedAt,
	)
	if err != nil {
		return nil, err
	}
	req.LagID=lagID.String
 req.Scope = domain.ConsentScope(scope)
	req.Status = domain.ConsentStatus(status)
	if attrsJSON == "" {
		req.Attributes = []string{}
	} else if err := json.Unmarshal([]byte(attrsJSON), &req.Attributes); err != nil {
		return nil, fmt.Errorf("unmarshal consent attributes: %w", err)
	}
	if req.Attributes == nil {
		req.Attributes = []string{}
	}
	return &req, nil
}

func rollbackQuietly(tx *sql.Tx) {
	_ = tx.Rollback()
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "23505")
}
