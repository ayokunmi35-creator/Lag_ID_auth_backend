package domain

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGenerateDeviceKeyPairDistinct(t *testing.T) {
	// First 32 bytes repeated twice, then 32 distinct bytes so retry logic is exercised.
	chunkA := bytes.Repeat([]byte{0xaa}, 32)
	chunkB := bytes.Repeat([]byte{0xbb}, 32)
	stream := append(append(append([]byte{}, chunkA...), chunkA...), chunkB...)

	online, offline, err := GenerateDeviceKeyPair(bytes.NewReader(stream))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !IsLowerHex(online, 64) || !IsLowerHex(offline, 64) {
		t.Fatalf("expected 64 lowercase hex keys, got %q and %q", online, offline)
	}
	if online == offline {
		t.Fatalf("expected distinct keys")
	}
}

func TestDecisionProofApproveAndDeny(t *testing.T) {
	key := strings.Repeat("ab", 32)
	reqID := strings.Repeat("12", 24)
	nonce := strings.Repeat("cd", 32)

	proofApprove, err := ComputeDecisionProof(key, reqID, nonce, DecisionApprove)
	if err != nil {
		t.Fatalf("ComputeDecisionProof approve: %v", err)
	}
	ok, err := VerifyDecisionProof(key, reqID, nonce, DecisionApprove, proofApprove)
	if err != nil || !ok {
		t.Fatalf("expected approve proof to verify, ok=%v err=%v", ok, err)
	}

	ok, err = VerifyDecisionProof(key, reqID, nonce, DecisionDeny, proofApprove)
	if err != nil || ok {
		t.Fatalf("expected approve proof to fail for deny, ok=%v err=%v", ok, err)
	}

	proofDeny, err := ComputeDecisionProof(key, reqID, nonce, DecisionDeny)
	if err != nil {
		t.Fatalf("ComputeDecisionProof deny: %v", err)
	}
	ok, err = VerifyDecisionProof(key, reqID, nonce, DecisionDeny, proofDeny)
	if err != nil || !ok {
		t.Fatalf("expected deny proof to verify, ok=%v err=%v", ok, err)
	}

	// Uppercase proof must be rejected.
	_, err = VerifyDecisionProof(key, reqID, nonce, DecisionApprove, strings.ToUpper(proofApprove))
	if !errors.Is(err, ErrMalformedInput) {
		t.Fatalf("expected ErrMalformedInput for uppercase proof, got %v", err)
	}
}

func TestComputeOCRA_QN06(t *testing.T) {
	// Key: 0x00..0x1f (32 bytes = 64 lowercase hex chars)
	keyBytes := make([]byte, 32)
	for i := range keyBytes {
		keyBytes[i] = byte(i)
	}
	keyHex := hex.EncodeToString(keyBytes)

	// Challenge "123456" -> 0x1e240 (5 nibbles) right-padded with '0' nibbles to 256 hex chars (128 bytes).
	challenge := "123456"
	rawHex := "1e240" + strings.Repeat("0", 256-len("1e240"))
	qBytes, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatalf("decode expected qBytes: %v", err)
	}
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte("OCRA-1:HOTP-SHA256-6:QN06"))
	mac.Write([]byte{0x00})
	mac.Write(qBytes)
	digest := mac.Sum(nil)
	offset := int(digest[len(digest)-1] & 0x0f)
	expectedInt := ((uint32(digest[offset]&0x7f) << 24) |
		(uint32(digest[offset+1]) << 16) |
		(uint32(digest[offset+2]) << 8) |
		uint32(digest[offset+3])) % 1_000_000

	got, err := ComputeOCRA(keyHex, challenge)
	if err != nil {
		t.Fatalf("ComputeOCRA failed: %v", err)
	}
	if len(got) != 6 {
		t.Fatalf("expected 6-digit OTP, got %q", got)
	}
	ok, err := VerifyOCRA(keyHex, challenge, got)
	if err != nil || !ok {
		t.Fatalf("VerifyOCRA failed: ok=%v err=%v", ok, err)
	}

	// Verify exact numeric value matches independent calculation.
	var gotNum uint32
	for i := 0; i < 6; i++ {
		gotNum = gotNum*10 + uint32(got[i]-'0')
	}
	if gotNum != expectedInt {
		t.Fatalf("expected %06d, got %s", expectedInt, got)
	}

	// Verify zero challenge "000000" also works cleanly.
	zeroOTP, err := ComputeOCRA(keyHex, "000000")
	if err != nil || len(zeroOTP) != 6 {
		t.Fatalf("ComputeOCRA(000000) failed: %q err=%v", zeroOTP, err)
	}
}

func TestValidateScopeAndAttributes(t *testing.T) {
	attrs, err := ValidateScopeAndAttributes(ScopeLogin, nil)
	if err != nil || len(attrs) != 0 || attrs == nil {
		t.Fatalf("expected non-nil empty slice for login, got %#v err=%v", attrs, err)
	}
	if _, err := ValidateScopeAndAttributes(ScopeLogin, []string{"email"}); !errors.Is(err, ErrMalformedInput) {
		t.Fatalf("expected ErrMalformedInput for login with attributes, got %v", err)
	}

	attrs, err = ValidateScopeAndAttributes(ScopeProfile, []string{"full_name", "email", "email"})
	if err != nil || len(attrs) != 2 {
		t.Fatalf("expected deduplicated 2 attributes, got %#v err=%v", attrs, err)
	}
	if _, err := ValidateScopeAndAttributes(ScopeProfile, []string{"nin"}); !errors.Is(err, ErrMalformedInput) {
		t.Fatalf("expected ErrMalformedInput for disallowed nin attribute, got %v", err)
	}
}

func TestBuildQRPayload(t *testing.T) {
	reqID := strings.Repeat("a1", 24)
	qr, err := BuildQRPayload(reqID, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qr != "lagidauth://approve?request="+reqID {
		t.Fatalf("unexpected QR payload %q", qr)
	}

	httpsQR, err := BuildQRPayload(reqID, "auth.example.gov.ng")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if httpsQR != "https://auth.example.gov.ng/approve?request="+reqID {
		t.Fatalf("unexpected HTTPS QR payload %q", httpsQR)
	}
}

func TestConsentLifecycleAndAttributeDisclosure(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	req := ConsentRequest{
		ID:         strings.Repeat("0f", 24),
		LagID:      "LAG-1001",
		Scope:      ScopeProfile,
		Attributes: []string{"full_name", "email"},
		Status:     StatusPending,
		ExpiresAt:  now.Add(5 * time.Minute),
	}

	if err := CanIssueChallenge(req, "LAG-OTHER", now); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for wrong resident, got %v", err)
	}
	if err := CanIssueChallenge(req, "LAG-1001", now.Add(5*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired at exact expiry boundary, got %v", err)
	}
	if got := req.ToDTO(now.Add(5 * time.Minute)).Status; got != StatusExpired {
		t.Fatalf("expected DTO status EXPIRED, got %s", got)
	}

	mid := "Ola"
	disclosed := FilterDisclosedAttributes(Profile{
		LagID:       "LAG-1001",
		FirstName:   "Ada",
		MiddleName:  &mid,
		LastName:    "Bello",
		DateOfBirth: "1990-01-01",
		PhoneNumber: "+2348000000000",
		Email:       "ada@example.test",
	}, ScopeProfile, []string{"full_name", "email"})
	if len(disclosed) != 2 || disclosed["full_name"] != "Ada Ola Bello" || disclosed["email"] != "ada@example.test" {
		t.Fatalf("unexpected disclosed attributes: %#v", disclosed)
	}
	if loginDisclosed := FilterDisclosedAttributes(Profile{Email: "x"}, ScopeLogin, nil); len(loginDisclosed) != 0 {
		t.Fatalf("expected empty disclosure on login scope, got %#v", loginDisclosed)
	}
}
