package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type memoryStore struct {
	mu                sync.Mutex
	accounts          map[string]domain.Account
	devices           map[string]domain.Device
	signInCodes       map[string]domain.SignInCode
	sessions          map[string]domain.Session
	consentRequests   map[string]domain.ConsentRequest
	consentNonces     map[string]domain.ConsentNonce
	offlineChallenges map[string]domain.OfflineChallenge
	services          map[string]struct{}
	auditEvents       []domain.AuditEvent
	nextID            int64
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		accounts:          make(map[string]domain.Account),
		devices:           make(map[string]domain.Device),
		signInCodes:       make(map[string]domain.SignInCode),
		sessions:          make(map[string]domain.Session),
		consentRequests:   make(map[string]domain.ConsentRequest),
		consentNonces:     make(map[string]domain.ConsentNonce),
		offlineChallenges: make(map[string]domain.OfflineChallenge),
		services:          make(map[string]struct{}),
	}
}

func (m *memoryStore) ConsumeSignInCodeAndCreateSession(ctx context.Context, p domain.SignInParams) (*domain.Device, *domain.Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	code, ok := m.signInCodes[p.CodeHash]
	if !ok || code.LagID != p.LagID {
		return nil, nil, domain.ErrInvalidCredentials
	}
	acct, ok := m.accounts[code.LagID]
	if !ok {
		return nil, nil, domain.ErrInvalidCredentials
	}
	dev, ok := m.devices[code.DeviceID]
	if !ok {
		return nil, nil, domain.ErrInvalidCredentials
	}
	if err := domain.ValidateSignInEligibility(code, acct, dev, p.Now); err != nil {
		return nil, nil, err
	}

	consumedAt := p.Now
	code.ConsumedAt = &consumedAt
	m.signInCodes[p.CodeHash] = code

	for tokHash, sess := range m.sessions {
		if sess.DeviceID == dev.DeviceID && sess.RevokedAt == nil {
			revAt := p.Now
			sess.RevokedAt = &revAt
			m.sessions[tokHash] = sess
		}
	}
	for nHash, n := range m.consentNonces {
		if n.DeviceID == dev.DeviceID && n.ConsumedAt == nil {
			cAt := p.Now
			n.ConsumedAt = &cAt
			m.consentNonces[nHash] = n
		}
	}

	dev.OnlineKeyHex = p.OnlineKeyHex
	dev.OfflineKeyHex = p.OfflineKeyHex
	dev.KeyVersion++
	dev.RevokedAt = nil
	dev.UpdatedAt = p.Now
	m.devices[dev.DeviceID] = dev

	m.nextID++
	m.sessions[p.TokenHash] = domain.Session{
		ID:        m.nextID,
		TokenHash: p.TokenHash,
		LagID:     acct.LagID,
		DeviceID:  dev.DeviceID,
		ExpiresAt: p.SessionExpiresAt,
		CreatedAt: p.Now,
	}

	return &dev, &acct, nil
}

func (m *memoryStore) GetSessionContext(ctx context.Context, tokenHash string) (*domain.SessionContext, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessions[tokenHash]
	if !ok {
		return nil, domain.ErrInvalidCredentials
	}
	dev, ok := m.devices[sess.DeviceID]
	if !ok {
		return nil, domain.ErrInvalidCredentials
	}
	acct, ok := m.accounts[sess.LagID]
	if !ok {
		return nil, domain.ErrInvalidCredentials
	}
	return &domain.SessionContext{
		Session: sess,
		Device:  dev,
		Account: acct,
	}, nil
}

func (m *memoryStore) RevokeSessionAndDevice(ctx context.Context, tokenHash string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessions[tokenHash]
	if !ok {
		return domain.ErrInvalidCredentials
	}
	if sess.RevokedAt != nil {
		return nil
	}
	if !now.Before(sess.ExpiresAt) {
		return domain.ErrInvalidCredentials
	}
	for k, s := range m.sessions {
		if s.DeviceID == sess.DeviceID && s.RevokedAt == nil {
			revAt := now
			s.RevokedAt = &revAt
			m.sessions[k] = s
		}
	}
	dev := m.devices[sess.DeviceID]
	revAt := now
	dev.RevokedAt = &revAt
	dev.OnlineKeyHex = ""
	dev.OfflineKeyHex = ""
	dev.KeyVersion++
	dev.UpdatedAt = now
	m.devices[sess.DeviceID] = dev
	return nil
}

func (m *memoryStore) GetConsentRequestByID(ctx context.Context, requestID string) (*domain.ConsentRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	req, ok := m.consentRequests[requestID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	copyReq := req
	return &copyReq, nil
}

func (m *memoryStore) IssueConsentNonce(ctx context.Context, actorLagID string, nonce domain.ConsentNonce, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	req, ok := m.consentRequests[nonce.RequestID]
	if !ok {
		return domain.ErrNotFound
	}
	if err := domain.CanIssueChallenge(req, actorLagID, now); err != nil {
		return err
	}
	m.nextID++
	nonce.ID = m.nextID
	m.consentNonces[nonce.NonceHash] = nonce
	return nil
}

func (m *memoryStore) DecideConsentRequest(ctx context.Context, p domain.DecideConsentParams) (*domain.ConsentRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	req, ok := m.consentRequests[p.RequestID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	nonce, ok := m.consentNonces[p.NonceHash]
	if !ok || nonce.RequestID != p.RequestID {
		return nil, domain.ErrInvalidCredentials
	}
	if err := domain.ValidateDecisionAttempt(req, nonce, p.ActorLagID, p.ActorDeviceID, p.Now); err != nil {
		return nil, err
	}
	dev, ok := m.devices[p.ActorDeviceID]
	if !ok || dev.RevokedAt != nil {
		return nil, domain.ErrInvalidCredentials
	}
	valid, err := domain.VerifyDecisionProof(dev.OnlineKeyHex, req.ID, p.RawNonce, p.Decision, p.ProofHex)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, domain.ErrInvalidCredentials
	}

	consumedAt := p.Now
	nonce.ConsumedAt = &consumedAt
	m.consentNonces[p.NonceHash] = nonce

	if p.Decision == domain.DecisionApprove {
		req.Status = domain.StatusApproved
	} else {
		req.Status = domain.StatusDenied
	}
	req.DecidedDeviceID = &p.ActorDeviceID
	req.DecidedAt = &p.Now
	m.consentRequests[req.ID] = req
	copyReq := req
	return &copyReq, nil
}

func (m *memoryStore) CreateOfflineChallenge(ctx context.Context, lagID, deviceID, browserSessionID, serviceID string, expiresAt, now time.Time, genChallenge func() (string, error)) (*domain.OfflineChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	dev, ok := m.devices[deviceID]
	if !ok || dev.LagID != lagID {
		return nil, domain.ErrNotFound
	}
	acct, ok := m.accounts[lagID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if _, ok := m.services[serviceID]; !ok {
		return nil, domain.ErrNotFound
	}
	if dev.RevokedAt != nil || !acct.VerificationStatus || !domain.IsLowerHex(dev.OfflineKeyHex, 64) {
		return nil, domain.ErrForbidden
	}

	chStr, err := genChallenge()
	if err != nil {
		return nil, err
	}
	m.nextID++
	ch := domain.OfflineChallenge{
		ID:               m.nextID,
		LagID:            lagID,
		DeviceID:         deviceID,
		KeyVersion:       dev.KeyVersion,
		Challenge:        chStr,
		BrowserSessionID: browserSessionID,
		ServiceID:        serviceID,
		Attempts:         0,
		MaxAttempts:      domain.MaxOfflineAttempt,
		ExpiresAt:        expiresAt,
		CreatedAt:        now,
	}
	m.offlineChallenges[deviceID+":"+chStr] = ch
	return &ch, nil
}

func (m *memoryStore) VerifyAndConsumeOfflineChallenge(ctx context.Context, lagID, deviceID, challenge, responseCode string, now time.Time) (*domain.OfflineChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := deviceID + ":" + challenge
	ch, ok := m.offlineChallenges[key]
	if !ok || ch.LagID != lagID {
		return nil, domain.ErrNotFound
	}
	dev := m.devices[deviceID]
	acct := m.accounts[lagID]
	if err := domain.ValidateOfflineVerification(ch, dev, acct, now); err != nil {
		return nil, err
	}
	ch.Attempts++
	m.offlineChallenges[key] = ch

	okCode, err := domain.VerifyOCRA(dev.OfflineKeyHex, ch.Challenge, responseCode)
	if err != nil {
		return nil, err
	}
	if !okCode {
		return nil, domain.ErrInvalidCredentials
	}
	consumedAt := now
	ch.ConsumedAt = &consumedAt
	m.offlineChallenges[key] = ch
	return &ch, nil
}

func (m *memoryStore) RecordAuditEvent(ctx context.Context, ev domain.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditEvents = append(m.auditEvents, ev)
	return nil
}

func (m *memoryStore) UpsertPendingSignup(ctx context.Context, acct domain.Account, signupTokenHash string, signupExpiresAt, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.accounts[acct.LagID]; ok && existing.SignupCompleted {
		return domain.ErrConflict
	}
	acct.SignupCompleted = false
	acct.SignupTokenHash = &signupTokenHash
	acct.SignupExpiresAt = &signupExpiresAt
	acct.UpdatedAt = now
	if acct.CreatedAt.IsZero() {
		acct.CreatedAt = now
	}
	m.accounts[acct.LagID] = acct
	return nil
}

func (m *memoryStore) CompleteSignupAndCreateSession(ctx context.Context, p domain.CompleteSignupParams) (*domain.Device, *domain.Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	acct, ok := m.accounts[p.LagID]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	if err := domain.ValidateSignupCompleteAttempt(acct, p.SignupTokenHash, p.Now); err != nil {
		return nil, nil, err
	}
	for _, other := range m.accounts {
		if other.LagID != p.LagID && other.Username != nil && strings.EqualFold(*other.Username, p.Username) {
			return nil, nil, domain.ErrConflict
		}
	}

	acct.Username = &p.Username
	acct.PasswordHash = &p.PasswordHash
	acct.SignupCompleted = true
	acct.SignupTokenHash = nil
	acct.SignupExpiresAt = nil
	acct.UpdatedAt = p.Now
	m.accounts[acct.LagID] = acct

	dev := m.provisionOrRotateDeviceLocked(acct.LagID, p.DeviceID, p.OnlineKeyHex, p.OfflineKeyHex, p.Now)

	m.nextID++
	m.sessions[p.TokenHash] = domain.Session{
		ID:        m.nextID,
		TokenHash: p.TokenHash,
		LagID:     acct.LagID,
		DeviceID:  dev.DeviceID,
		ExpiresAt: p.SessionExpiresAt,
		CreatedAt: p.Now,
	}
	return &dev, &acct, nil
}

func (m *memoryStore) AuthenticatePasswordAndCreateSession(ctx context.Context, p domain.PasswordSignInParams) (*domain.Device, *domain.Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var (
		acct  domain.Account
		found bool
	)
	if p.Username != "" {
		for _, a := range m.accounts {
			if a.Username != nil && strings.EqualFold(*a.Username, p.Username) {
				acct = a
				found = true
				break
			}
		}
	} else {
		acct, found = m.accounts[p.LagID]
	}
	if !found || !acct.SignupCompleted || acct.PasswordHash == nil || !domain.VerifyPassword(*acct.PasswordHash, p.Password) {
		return nil, nil, domain.ErrInvalidCredentials
	}
	if !acct.VerificationStatus {
		return nil, nil, domain.ErrForbidden
	}

	dev := m.provisionOrRotateDeviceLocked(acct.LagID, p.FallbackDeviceID, p.OnlineKeyHex, p.OfflineKeyHex, p.Now)

	m.nextID++
	m.sessions[p.TokenHash] = domain.Session{
		ID:        m.nextID,
		TokenHash: p.TokenHash,
		LagID:     acct.LagID,
		DeviceID:  dev.DeviceID,
		ExpiresAt: p.SessionExpiresAt,
		CreatedAt: p.Now,
	}
	return &dev, &acct, nil
}

func (m *memoryStore) provisionOrRotateDeviceLocked(lagID, newDeviceID, onlineKeyHex, offlineKeyHex string, now time.Time) domain.Device {
	var dev domain.Device
	var found bool
	for _, d := range m.devices {
		if d.LagID == lagID {
			dev = d
			found = true
			break
		}
	}
	if !found {
		dev = domain.Device{
			DeviceID:      newDeviceID,
			LagID:         lagID,
			OnlineKeyHex:  onlineKeyHex,
			OfflineKeyHex: offlineKeyHex,
			KeyVersion:    1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		m.devices[dev.DeviceID] = dev
		return dev
	}

	for tokHash, sess := range m.sessions {
		if sess.DeviceID == dev.DeviceID && sess.RevokedAt == nil {
			revAt := now
			sess.RevokedAt = &revAt
			m.sessions[tokHash] = sess
		}
	}
	for nHash, n := range m.consentNonces {
		if n.DeviceID == dev.DeviceID && n.ConsumedAt == nil {
			cAt := now
			n.ConsumedAt = &cAt
			m.consentNonces[nHash] = n
		}
	}
	dev.OnlineKeyHex = onlineKeyHex
	dev.OfflineKeyHex = offlineKeyHex
	dev.KeyVersion++
	dev.RevokedAt = nil
	dev.UpdatedAt = now
	m.devices[dev.DeviceID] = dev
	return dev
}

type fakeIdentityVerifier struct {
	records map[string]domain.Account
	errByID map[string]error
}

func (f *fakeIdentityVerifier) LookupByLagID(ctx context.Context, lagID string) (*domain.Account, error) {
	if err, ok := f.errByID[lagID]; ok {
		return nil, err
	}
	acct, ok := f.records[lagID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if !acct.VerificationStatus {
		return nil, domain.ErrForbidden
	}
	copyAcct := acct
	return &copyAcct, nil
}

func setupTestServer(t *testing.T) (*Api, *memoryStore, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()

	store.services["ekohealth"] = struct{}{}
	store.accounts["LAG-001"] = domain.Account{
		LagID:              "LAG-001",
		FirstName:          "Ada",
		MiddleName:         nil,
		LastName:           "Bello",
		DateOfBirth:        "1990-05-12",
		PhoneNumber:        "+2348012345678",
		Email:              "ada@example.test",
		VerificationStatus: true,
	}
	store.accounts["LAG-002"] = domain.Account{
		LagID:              "LAG-002",
		FirstName:          "Chidi",
		LastName:           "Okafor",
		DateOfBirth:        "1988-01-02",
		VerificationStatus: true,
	}
	store.devices["DEV-001"] = domain.Device{
		DeviceID:   "DEV-001",
		LagID:      "LAG-001",
		KeyVersion: 1,
	}
	store.devices["DEV-002"] = domain.Device{
		DeviceID:   "DEV-002",
		LagID:      "LAG-002",
		KeyVersion: 1,
	}

	verifier := &fakeIdentityVerifier{
		records: map[string]domain.Account{
			"LAG100002": {
				LagID:              "LAG100002",
				FirstName:          "Chinedu",
				LastName:           "Okafor",
				DateOfBirth:        "2001-09-22",
				PhoneNumber:        "+2348021234567",
				Email:              "chinedu.okafor@mail.com",
				VerificationStatus: true,
			},
			"LAG-UNVERIFIED": {
				LagID:              "LAG-UNVERIFIED",
				FirstName:          "Unverified",
				LastName:           "User",
				DateOfBirth:        "1999-01-01",
				VerificationStatus: false,
			},
		},
	}

	a := &Api{
		Store:            store,
		IdentityVerifier: verifier,
		SignInLimiter:    NewMemoryRateLimiter(5, time.Minute),
		OfflineLimiter:   NewMemoryRateLimiter(10, time.Minute),
		Clock:            func() time.Time { return now },
		Rand:             rand.Reader,
		Config:           DefaultConfig(),
	}
	return a, store, &now
}

func doReq(t *testing.T, h http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if raw, ok := body.(string); ok {
			buf.WriteString(raw)
		} else if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "127.0.0.1:45678"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
 req.Header.Set("Authorization","Bearer "+bearer)
 } else if strings.HasPrefix(path,"/api/offline/") {
 req.SetBasicAuth("ekohealth", strings.Repeat("ac",32))
 req.Header.Set("X-Browser-Session",strings.Repeat("bc",32))
 }
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestFullSignInConsentLogoutAndOfflineFlow(t *testing.T) {
	a, store, now := setupTestServer(t)
	h := a.Routes()

	codeHex := strings.Repeat("1a", 32)
	store.signInCodes[domain.HashSHA256Hex(codeHex)] = domain.SignInCode{
		ID:        1,
		CodeHash:  domain.HashSHA256Hex(codeHex),
		LagID:     "LAG-001",
		DeviceID:  "DEV-001",
		ExpiresAt: now.Add(5 * time.Minute),
	}

	// 1. Valid sign-in
	rec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"lag_id":       "LAG-001",
		"sign_in_code": codeHex,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on sign-in, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
	var signInResp domain.SignInResult
	if err := json.Unmarshal(rec.Body.Bytes(), &signInResp); err != nil {
		t.Fatalf("unmarshal sign-in: %v", err)
	}
	if signInResp.DeviceID != "DEV-001" || signInResp.OnlineKey == signInResp.OfflineKey {
		t.Fatalf("invalid keys/device in sign-in response: %+v", signInResp)
	}
	if !signInResp.Profile.VerificationStatus || signInResp.Profile.MiddleName != nil {
		t.Fatalf("unexpected profile: %+v", signInResp.Profile)
	}

	// 2. Replay of consumed sign-in code must fail with 401
	replayRec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"lag_id":       "LAG-001",
		"sign_in_code": codeHex,
	})
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on sign-in code replay, got %d", replayRec.Code)
	}

	// 3. Expired sign-in code must fail with 410
	expCode := strings.Repeat("2b", 32)
	store.signInCodes[domain.HashSHA256Hex(expCode)] = domain.SignInCode{
		ID:        2,
		CodeHash:  domain.HashSHA256Hex(expCode),
		LagID:     "LAG-001",
		DeviceID:  "DEV-001",
		ExpiresAt: now.Add(-1 * time.Second),
	}
	expRec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"lag_id":       "LAG-001",
		"sign_in_code": expCode,
	})
	if expRec.Code != http.StatusGone {
		t.Fatalf("expected 410 on expired sign-in code, got %d", expRec.Code)
	}

	// 4. Consent request retrieval (valid + malformed + wrong resident)
	reqID := strings.Repeat("9f", 24)
	store.consentRequests[reqID] = domain.ConsentRequest{
		ID:         reqID,
		Reference:  "ABC123",
		LagID:      "LAG-001",
		ServiceID:  "ekohealth",
		Client:     "EkoHealth Portal",
		Purpose:    "Patient portal sign-in",
		Scope:      domain.ScopeLogin,
		Attributes: []string{},
		Status:     domain.StatusPending,
		ExpiresAt:  now.Add(5 * time.Minute),
		CreatedAt:  *now,
	}

	badIDRec := doReq(t, h, http.MethodGet, "/api/consent/requests/not-hex", signInResp.Token, nil)
	if badIDRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed request id, got %d", badIDRec.Code)
	}

	getRec := doReq(t, h, http.MethodGet, "/api/consent/requests/"+reqID, signInResp.Token, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on get consent request, got %d: %s", getRec.Code, getRec.Body.String())
	}
	var dto domain.ConsentRequestDTO
	if err := json.Unmarshal(getRec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("unmarshal consent DTO: %v", err)
	}
	if dto.Status != domain.StatusPending || dto.ID != reqID {
		t.Fatalf("unexpected consent DTO: %+v", dto)
	}

	// 5. Challenge & invalid proof & valid approve decision
	chalRec := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/challenge", signInResp.Token, map[string]any{})
	if chalRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on challenge, got %d: %s", chalRec.Code, chalRec.Body.String())
	}
	var chalBody struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(chalRec.Body.Bytes(), &chalBody)
	if !domain.IsLowerHex(chalBody.Nonce, 64) {
		t.Fatalf("expected 64 lowercase hex nonce, got %q", chalBody.Nonce)
	}

	// Bad HMAC proof must fail with 401 and leave status PENDING.
	badProofRec := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/decision", signInResp.Token, map[string]string{
		"decision": "approve",
		"nonce":    chalBody.Nonce,
		"proof":    strings.Repeat("00", 32),
	})
	if badProofRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid HMAC proof, got %d", badProofRec.Code)
	}
	if store.consentRequests[reqID].Status != domain.StatusPending {
		t.Fatalf("request status must remain PENDING on failed proof")
	}

	// Valid proof succeeds.
	validProof, err := domain.ComputeDecisionProof(signInResp.OnlineKey, reqID, chalBody.Nonce, domain.DecisionApprove)
	if err != nil {
		t.Fatalf("ComputeDecisionProof: %v", err)
	}
	decRec := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/decision", signInResp.Token, map[string]string{
		"decision": "approve",
		"nonce":    chalBody.Nonce,
		"proof":    validProof,
	})
	if decRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid approve, got %d: %s", decRec.Code, decRec.Body.String())
	}
	var decidedDTO domain.ConsentRequestDTO
	_ = json.Unmarshal(decRec.Body.Bytes(), &decidedDTO)
	if decidedDTO.Status != domain.StatusApproved {
		t.Fatalf("expected APPROVED status, got %s", decidedDTO.Status)
	}

	// Nonce replay / already finalized request must fail with 409.
	replayDec := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/decision", signInResp.Token, map[string]string{
		"decision": "approve",
		"nonce":    chalBody.Nonce,
		"proof":    validProof,
	})
	if replayDec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replay/already-decided, got %d", replayDec.Code)
	}

	// 6. Offline challenge + OCRA verification (max 3 attempts, then 429; valid code consumes)
	offIssue := doReq(t, h, http.MethodPost, "/api/offline/challenges", "", map[string]string{
		"lag_id":             "LAG-001",
		"device_id":          "DEV-001",

	})
	if offIssue.Code != http.StatusOK {
		t.Fatalf("expected 200 on offline challenge issue, got %d: %s", offIssue.Code, offIssue.Body.String())
	}
	var offChalResp struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(offIssue.Body.Bytes(), &offChalResp)
	expectedOTP, err := domain.ComputeOCRA(signInResp.OfflineKey, offChalResp.Challenge)
	if err != nil {
		t.Fatalf("ComputeOCRA: %v", err)
	}

	wrongOTP := "000000"
	if expectedOTP == wrongOTP {
		wrongOTP = "000001"
	}
	for attempt := 1; attempt <= 3; attempt++ {
		badOff := doReq(t, h, http.MethodPost, "/api/offline/verify", "", map[string]string{
			"lag_id":    "LAG-001",
			"device_id": "DEV-001",
			"challenge": offChalResp.Challenge,
			"code":      wrongOTP,
		})
		if badOff.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", attempt, badOff.Code)
		}
	}
	// 4th attempt must be blocked (429) even with the right OTP.
	fourthOff := doReq(t, h, http.MethodPost, "/api/offline/verify", "", map[string]string{
		"lag_id":    "LAG-001",
		"device_id": "DEV-001",
		"challenge": offChalResp.Challenge,
		"code":      expectedOTP,
	})
	if fourthOff.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 3 failed attempts, got %d", fourthOff.Code)
	}

	// Issue fresh challenge and verify immediately with valid OCRA code.
	offIssue2 := doReq(t, h, http.MethodPost, "/api/offline/challenges", "", map[string]string{
		"lag_id":             "LAG-001",
		"device_id":          "DEV-001",

	})
	var offChalResp2 struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(offIssue2.Body.Bytes(), &offChalResp2)
	expectedOTP2, _ := domain.ComputeOCRA(signInResp.OfflineKey, offChalResp2.Challenge)
	okOff := doReq(t, h, http.MethodPost, "/api/offline/verify", "", map[string]string{
		"lag_id":    "LAG-001",
		"device_id": "DEV-001",
		"challenge": offChalResp2.Challenge,
		"code":      expectedOTP2,
	})
	if okOff.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid offline verify, got %d: %s", okOff.Code, okOff.Body.String())
	}

	// 7. Logout + idempotent logout + revoked token rejected on consent route
	logoutRec := doReq(t, h, http.MethodPost, "/api/auth/logout", signInResp.Token, map[string]any{})
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", logoutRec.Code)
	}
	logoutAgain := doReq(t, h, http.MethodPost, "/api/auth/logout", signInResp.Token, map[string]any{})
	if logoutAgain.Code != http.StatusOK {
		t.Fatalf("expected idempotent 200 on second logout, got %d", logoutAgain.Code)
	}
	revokedGet := doReq(t, h, http.MethodGet, "/api/consent/requests/"+reqID, signInResp.Token, nil)
	if revokedGet.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with revoked token, got %d", revokedGet.Code)
	}
}

func TestConsentDenyNonceExpiryAndDeviceMismatch(t *testing.T) {
	a, store, now := setupTestServer(t)
	h := a.Routes()

	codeHex := strings.Repeat("3c", 32)
	store.signInCodes[domain.HashSHA256Hex(codeHex)] = domain.SignInCode{
		ID:        1,
		CodeHash:  domain.HashSHA256Hex(codeHex),
		LagID:     "LAG-001",
		DeviceID:  "DEV-001",
		ExpiresAt: now.Add(5 * time.Minute),
	}
	rec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"lag_id":       "LAG-001",
		"sign_in_code": codeHex,
	})
	var signInResp domain.SignInResult
	_ = json.Unmarshal(rec.Body.Bytes(), &signInResp)

	// Provision second session on DEV-002 for LAG-002 to test device/resident mismatch
	code2 := strings.Repeat("4d", 32)
	store.signInCodes[domain.HashSHA256Hex(code2)] = domain.SignInCode{
		ID:        2,
		CodeHash:  domain.HashSHA256Hex(code2),
		LagID:     "LAG-002",
		DeviceID:  "DEV-002",
		ExpiresAt: now.Add(5 * time.Minute),
	}
	rec2 := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"lag_id":       "LAG-002",
		"sign_in_code": code2,
	})
	var signInResp2 domain.SignInResult
	_ = json.Unmarshal(rec2.Body.Bytes(), &signInResp2)

	reqID := strings.Repeat("5e", 24)
	store.consentRequests[reqID] = domain.ConsentRequest{
		ID:         reqID,
		Reference:  "XYZ789",
		LagID:      "LAG-001",
		ServiceID:  "ekohealth",
		Client:     "EkoHealth Portal",
		Purpose:    "Share profile",
		Scope:      domain.ScopeProfile,
		Attributes: []string{"full_name", "email"},
		Status:     domain.StatusPending,
		ExpiresAt:  now.Add(10 * time.Minute),
		CreatedAt:  *now,
	}

	// Wrong resident cannot read request
	wrongRes := doReq(t, h, http.MethodGet, "/api/consent/requests/"+reqID, signInResp2.Token, nil)
	if wrongRes.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong resident, got %d", wrongRes.Code)
	}

	// Issue nonce, advance clock past NonceTTL (2m) -> 410 Gone
	chal1 := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/challenge", signInResp.Token, map[string]any{})
	var c1 struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(chal1.Body.Bytes(), &c1)

	*now = now.Add(3 * time.Minute)
	proof1, _ := domain.ComputeDecisionProof(signInResp.OnlineKey, reqID, c1.Nonce, domain.DecisionDeny)
	expNonceRec := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/decision", signInResp.Token, map[string]string{
		"decision": "deny",
		"nonce":    c1.Nonce,
		"proof":    proof1,
	})
	if expNonceRec.Code != http.StatusGone {
		t.Fatalf("expected 410 for expired nonce, got %d", expNonceRec.Code)
	}

	// Issue fresh nonce and submit valid denial -> 200 DENIED
	chal2 := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/challenge", signInResp.Token, map[string]any{})
	var c2 struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(chal2.Body.Bytes(), &c2)
	proof2, _ := domain.ComputeDecisionProof(signInResp.OnlineKey, reqID, c2.Nonce, domain.DecisionDeny)
	denyRec := doReq(t, h, http.MethodPost, "/api/consent/requests/"+reqID+"/decision", signInResp.Token, map[string]string{
		"decision": "deny",
		"nonce":    c2.Nonce,
		"proof":    proof2,
	})
	if denyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid deny, got %d: %s", denyRec.Code, denyRec.Body.String())
	}
	var denyDTO domain.ConsentRequestDTO
	_ = json.Unmarshal(denyRec.Body.Bytes(), &denyDTO)
	if denyDTO.Status != domain.StatusDenied {
		t.Fatalf("expected DENIED status, got %s", denyDTO.Status)
	}
}

func TestWrongAPICallsFallbackToJSON(t *testing.T) {
	a, _, _ := setupTestServer(t)
	h := a.Routes()

	// Exact root still returns Hello World.
	rootRec := doReq(t, h, http.MethodGet, "/", "", nil)
	if rootRec.Code != http.StatusOK || rootRec.Body.String() != "Hello World" {
		t.Fatalf("expected 200 Hello World on /, got %d %q", rootRec.Code, rootRec.Body.String())
	}

	// Unknown GET route under /api must return JSON 404, NOT 200 Hello World.
	getWrong := doReq(t, h, http.MethodGet, "/api/unknown/route", "", nil)
	if getWrong.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown GET route, got %d: %s", getWrong.Code, getWrong.Body.String())
	}
	if ct := getWrong.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected JSON content type on 404 fallback, got %q", ct)
	}

	// Unknown POST route must return JSON 404.
	postWrong := doReq(t, h, http.MethodPost, "/api/unknown/route", "", map[string]any{})
	if postWrong.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown POST route, got %d: %s", postWrong.Code, postWrong.Body.String())
	}

	// Wrong HTTP method on known route must also fall back to JSON 404 (not 200 Hello World).
	wrongMethod := doReq(t, h, http.MethodGet, "/api/auth/sign-in", "", nil)
	if wrongMethod.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on wrong method, got %d: %s", wrongMethod.Code, wrongMethod.Body.String())
	}
	if ct := wrongMethod.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected JSON content type on wrong method fallback, got %q", ct)
	}
	var errBody apiErrorResponse
	if err := json.Unmarshal(wrongMethod.Body.Bytes(), &errBody); err != nil || errBody.Code != "not_found" {
		t.Fatalf("unexpected wrong method JSON body: %s", wrongMethod.Body.String())
	}
}

func TestTwoStepSignupAndPasswordSignIn(t *testing.T) {
	a, store, now := setupTestServer(t)
 code := strings.Repeat("ab",32)
 a.Config.DemoMode=true
 a.Config.DemoCodes=map[string]string{"LAG100002":code,"LAG-UNVERIFIED":code,"LAG-DOES-NOT-EXIST":code}
	h := a.Routes()

	// Unverified Identiko profile -> 403
	unverRec := doReq(t, h, http.MethodPost, "/api/auth/signup/start", "", map[string]string{
        "demo_code": code,
		"lag_id": "LAG-UNVERIFIED",
	})
	if unverRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified profile, got %d: %s", unverRec.Code, unverRec.Body.String())
	}

	// Unknown LagID -> 404
	missingRec := doReq(t, h, http.MethodPost, "/api/auth/signup/start", "", map[string]string{
        "demo_code": code,
		"lag_id": "LAG-DOES-NOT-EXIST",
	})
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown LagID, got %d: %s", missingRec.Code, missingRec.Body.String())
	}

	// Pass 1: valid LagID -> 200 with signup_token + incomplete user persisted
	startRec := doReq(t, h, http.MethodPost, "/api/auth/signup/start", "", map[string]string{
        "demo_code": code,
		"lag_id": "LAG100002",
	})
	if startRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on signup start, got %d: %s", startRec.Code, startRec.Body.String())
	}
	var startResp domain.SignupStartResult
	if err := json.Unmarshal(startRec.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("unmarshal signup start: %v", err)
	}
	if !domain.IsLowerHex(startResp.SignupToken, 64) || startResp.Profile.LagID != "LAG100002" {
		t.Fatalf("unexpected signup start response: %+v", startResp)
	}
	if store.accounts["LAG100002"].SignupCompleted {
		t.Fatalf("expected account to remain incomplete until Pass 2")
	}

	// Wrong signup_token on Pass 2 -> 401
	badTokenRec := doReq(t, h, http.MethodPost, "/api/auth/signup/complete", "", map[string]string{
		"lag_id":       "LAG100002",
		"signup_token": strings.Repeat("00", 32),
		"username":     "chinedu.okafor",
		"password":     "CorrectHorseBattery1!",
	})
	if badTokenRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong signup token, got %d: %s", badTokenRec.Code, badTokenRec.Body.String())
	}

	// Pass 2: complete signup -> 200 with SignInResult
	completeRec := doReq(t, h, http.MethodPost, "/api/auth/signup/complete", "", map[string]string{
		"lag_id":       "LAG100002",
		"signup_token": startResp.SignupToken,
		"username":     "Chinedu.Okafor",
		"password":     "CorrectHorseBattery1!",
	})
	if completeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on signup complete, got %d: %s", completeRec.Code, completeRec.Body.String())
	}
	var signInResp domain.SignInResult
	if err := json.Unmarshal(completeRec.Body.Bytes(), &signInResp); err != nil {
		t.Fatalf("unmarshal signup complete: %v", err)
	}
	if signInResp.Token == "" || signInResp.DeviceID == "" || signInResp.OnlineKey == signInResp.OfflineKey {
		t.Fatalf("invalid SignInResult after signup complete: %+v", signInResp)
	}
	if !store.accounts["LAG100002"].SignupCompleted {
		t.Fatalf("expected SignupCompleted=true after Pass 2")
	}

	// Re-running Pass 1 on already-completed LagID -> 409 Conflict
	*now = now.Add(2 * time.Minute)
	dupStart := doReq(t, h, http.MethodPost, "/api/auth/signup/start", "", map[string]string{
        "demo_code": code,
		"lag_id": "LAG100002",
	})
	if dupStart.Code != http.StatusConflict {
		t.Fatalf("expected 409 when starting signup on completed account, got %d", dupStart.Code)
	}

	// Sign in with username + wrong password -> 401
	badPwRec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"username": "chinedu.okafor",
		"password": "WrongPassword123",
	})
	if badPwRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badPwRec.Code)
	}

	// Sign in with username + password -> 200 (rotates session/keys)
	*now = now.Add(5 * time.Second)
	loginUserRec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"username": "chinedu.okafor",
		"password": "CorrectHorseBattery1!",
	})
	if loginUserRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on username+password sign-in, got %d: %s", loginUserRec.Code, loginUserRec.Body.String())
	}

	// Sign in with lag_id + password -> 200
	loginLagRec := doReq(t, h, http.MethodPost, "/api/auth/sign-in", "", map[string]string{
		"lag_id":   "LAG100002",
		"password": "CorrectHorseBattery1!",
	})
	if loginLagRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on lag_id+password sign-in, got %d: %s", loginLagRec.Code, loginLagRec.Body.String())
	}
}

func(m *memoryStore) GetPortalService(ctx context.Context,id string)(domain.PortalService,error){
 if id!="ekohealth"{return domain.PortalService{},domain.ErrNotFound}
 return domain.PortalService{ID:id,Name:"EkoHealth",CallbackURL:"https://example.invalid/callback",SecretHash:domain.HashSHA256Hex(strings.Repeat("ac",32)),AllowedScopes:[]domain.ConsentScope{domain.ScopeLogin,domain.ScopeProfile}},nil
}
func(m *memoryStore) VerifyBoundOffline(ctx context.Context,lagID,deviceID,challenge,responseCode string,now time.Time,b domain.PortalBinding,candidate string)(*domain.OfflineChallenge,error){
 m.mu.Lock()
 ch,ok:=m.offlineChallenges[deviceID+":"+challenge]
 m.mu.Unlock()
 if !ok||ch.ServiceID!=b.ServiceID||ch.BrowserSessionID!=b.BrowserSessionHash{return nil,domain.ErrNotFound}
 result,e:=m.VerifyAndConsumeOfflineChallenge(ctx,lagID,deviceID,challenge,responseCode,now)
 if e==nil{result.Subject=candidate}
 return result,e
}
func TestOfflineRequiresServiceAuthentication(t *testing.T){
 a,_,_:=setupTestServer(t)
 req:=httptest.NewRequest(http.MethodPost,"/api/offline/challenges",strings.NewReader("{}"))
 rec:=httptest.NewRecorder()
 a.Routes().ServeHTTP(rec,req)
 if rec.Code!=http.StatusUnauthorized{t.Fatalf("expected 401, got %d",rec.Code)}
}
