package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// HashPassword hashes a plaintext password with bcrypt.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hash), nil
}

// VerifyPassword verifies a plaintext password against a stored bcrypt hash.
func VerifyPassword(passwordHash, password string) bool {
	if passwordHash == "" || password == "" || len(password) > 72 {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)) == nil
}

// HashSHA256Hex computes the lowercase hex SHA-256 digest of input.
func HashSHA256Hex(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

// GenerateRandomHex reads numBytes from rng and returns lowercase hex encoding.
func GenerateRandomHex(rng io.Reader, numBytes int) (string, error) {
	if rng == nil {
		return "", fmt.Errorf("rng must not be nil")
	}
	if numBytes <= 0 {
		return "", fmt.Errorf("numBytes must be positive")
	}
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rng, buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// GenerateDeviceKeyPair generates two independent, distinct 32-byte keys (64 lowercase hex chars each).
func GenerateDeviceKeyPair(rng io.Reader) (onlineKeyHex, offlineKeyHex string, err error) {
	onlineKeyHex, err = GenerateRandomHex(rng, SecretKeyByteLen)
	if err != nil {
		return "", "", err
	}
	for range 8 {
		offlineKeyHex, err = GenerateRandomHex(rng, SecretKeyByteLen)
		if err != nil {
			return "", "", err
		}
		if offlineKeyHex != onlineKeyHex {
			return onlineKeyHex, offlineKeyHex, nil
		}
	}
	return "", "", fmt.Errorf("failed to generate distinct online and offline keys")
}

// GenerateSixDigitChallenge generates an unbiased uniform random 6-digit numeric challenge ("000000"-"999999").
func GenerateSixDigitChallenge(rng io.Reader) (string, error) {
	if rng == nil {
		return "", fmt.Errorf("rng must not be nil")
	}
	const limit uint32 = 1_000_000
	// Rejection sampling over uint32 avoids modulo bias: maxMultiple = floor(2^32 / 1_000_000) * 1_000_000.
	const maxMultiple uint32 = 4_294_000_000

	var buf [4]byte
	for {
		if _, err := io.ReadFull(rng, buf[:]); err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}
		v := binary.BigEndian.Uint32(buf[:])
		if v < maxMultiple {
			return fmt.Sprintf("%06d", v%limit), nil
		}
	}
}

// BuildDecisionMessage builds the ASCII payload signed by the mobile device:
// LagIDAuth/approve/v1|<requestID>|<nonce>|<approve|deny>
func BuildDecisionMessage(requestID, nonce string, decision ConsentDecision) string {
	return DecisionDomainTag + "|" + requestID + "|" + nonce + "|" + string(decision)
}

// ComputeDecisionProof computes the lowercase hex HMAC-SHA256 decision proof.
func ComputeDecisionProof(onlineKeyHex, requestID, nonce string, decision ConsentDecision) (string, error) {
	if !IsLowerHex(onlineKeyHex, SecretKeyHexLen) {
		return "", fmt.Errorf("%w: invalid online key", ErrMalformedInput)
	}
	if err := ValidateRequestID(requestID); err != nil {
		return "", err
	}
	if err := ValidateNonce(nonce); err != nil {
		return "", err
	}
	if _, err := ValidateDecision(string(decision)); err != nil {
		return "", err
	}

	keyBytes, err := hex.DecodeString(onlineKeyHex)
	if err != nil {
		return "", fmt.Errorf("%w: decode online key", ErrMalformedInput)
	}
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte(BuildDecisionMessage(requestID, nonce, decision)))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyDecisionProof verifies the client HMAC-SHA256 proof using constant-time comparison.
func VerifyDecisionProof(onlineKeyHex, requestID, nonce string, decision ConsentDecision, proofHex string) (bool, error) {
	if err := ValidateProof(proofHex); err != nil {
		return false, err
	}
	expectedHex, err := ComputeDecisionProof(onlineKeyHex, requestID, nonce, decision)
	if err != nil {
		return false, err
	}
	expectedBytes, err := hex.DecodeString(expectedHex)
	if err != nil {
		return false, err
	}
	actualBytes, err := hex.DecodeString(proofHex)
	if err != nil {
		return false, err
	}
	return hmac.Equal(expectedBytes, actualBytes), nil
}

// ComputeOCRA computes the 6-digit response per Section 5:
// OCRA-1:HOTP-SHA256-6:QN06 (RFC 6287).
func ComputeOCRA(offlineKeyHex, sixDigitChallenge string) (string, error) {
	if !IsLowerHex(offlineKeyHex, SecretKeyHexLen) {
		return "", fmt.Errorf("%w: invalid offline key", ErrMalformedInput)
	}
	if err := ValidateSixDigitChallenge(sixDigitChallenge); err != nil {
		return "", err
	}

	keyBytes, err := hex.DecodeString(offlineKeyHex)
	if err != nil {
		return "", fmt.Errorf("%w: decode offline key", ErrMalformedInput)
	}

	n, err := strconv.ParseUint(sixDigitChallenge, 10, 64)
	if err != nil {
		return "", fmt.Errorf("%w: invalid numeric challenge", ErrMalformedInput)
	}

	// Convert integer challenge to lowercase hex without leading zeroes,
	// right-pad with zero nibbles to 256 hex characters, then decode to 128 bytes.
	hexQuestion := strconv.FormatUint(n, 16)
	paddedHex := hexQuestion + strings.Repeat("0", 256-len(hexQuestion))
	questionBytes, err := hex.DecodeString(paddedHex)
	if err != nil {
		return "", fmt.Errorf("decode padded ocra challenge: %w", err)
	}

	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte(OCRASuite))
	mac.Write([]byte{0x00})
	mac.Write(questionBytes)
	digest := mac.Sum(nil)

	offset := int(digest[len(digest)-1] & 0x0f)
	binCode := (uint32(digest[offset]&0x7f) << 24) |
		(uint32(digest[offset+1]) << 16) |
		(uint32(digest[offset+2]) << 8) |
		uint32(digest[offset+3])

	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyOCRA checks whether responseCode matches the expected OCRA-1:HOTP-SHA256-6:QN06 code
// in constant time.
func VerifyOCRA(offlineKeyHex, sixDigitChallenge, responseCode string) (bool, error) {
	if err := ValidateSixDigitChallenge(responseCode); err != nil {
		return false, err
	}
	expected, err := ComputeOCRA(offlineKeyHex, sixDigitChallenge)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(responseCode)) == 1, nil
}
