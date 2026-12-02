# LagID Auth — Backend API Documentation

Reference for the frontend (mobile app and browser portal) teams describing the implemented HTTP endpoints, request/response schemas, headers, error codes, and cryptographic verification rules.

---

## 1. Base URL & Connection Conventions

- **Local development base URL:**
  - Android emulator: `http://10.0.2.2:9090`
  - Physical Android device via USB (`adb reverse tcp:9090 tcp:9090`): `http://127.0.0.1:9090`
  - Local machine / curl: `http://localhost:9090`
- **Production / staging:** HTTPS is required (`EXPO_PUBLIC_API_URL=https://<api-host>`).
- **Request timeout:** `12s` server-side timeout applies to `/api/...` routes.
- **JSON rules:**
  - All API responses are **direct JSON objects** (not wrapped inside a `data` key).
  - Send `Accept: application/json` on all requests and `Content-Type: application/json` on `POST` requests.
  - Unknown JSON fields and trailing payloads are rejected with `400 Bad Request`.
- **Security headers returned on all `/api/...` and fallback responses:**
  - `Content-Type: application/json; charset=utf-8`
  - `Cache-Control: no-store`
  - `Pragma: no-cache`
  - `X-Content-Type-Options: nosniff`

---

## 2. Authentication & Error Format

### Bearer Authentication
Protected endpoints require:
```http
Authorization: Bearer <token>
```
The `<token>` is issued by `POST /api/auth/sign-in` and must be stored securely (e.g., `SecureStore`).

### Standard Error Response
All non-2xx responses (including unknown endpoints or mismatched HTTP methods) return a JSON object:
```json
{
  "error": "invalid credentials or session",
  "code": "unauthorized"
}
```

| HTTP Status | `code` | Meaning |
|---|---|---|
| `400` | `bad_request` | Malformed JSON, unknown fields, or invalid field format (bad hex length, invalid `decision`, etc.) |
| `401` | `unauthorized` | Invalid or replayed sign-in code, missing/invalid/expired/revoked bearer token, bad HMAC proof, or wrong offline OTP |
| `403` | `forbidden` | Account unverified, resident mismatch on consent request, device mismatch on nonce, or revoked device |
| `404` | `not_found` | Consent request / offline challenge / service not found, or unmatched route/method |
| `409` | `conflict` | Account/username already registered, consent request already decided (`APPROVED` / `DENIED` / `COMPLETED`), or nonce/offline challenge already consumed |
| `410` | `expired` | Expired sign-in code, signup token, consent request, decision nonce, or offline challenge |
| `429` | `rate_limited` | Rate limit exceeded, or max `3` failed attempts reached on an offline challenge |
| `502` | `upstream_unavailable` | Identiko identity lookup failed or returned an invalid upstream response |
| `503` | `service_unavailable` | Backend database (`DATABASE_URL`) or Identiko API key (`IDENTIKO_API_KEY`) is not configured |

---

## 3. Endpoints Overview

| Method | Path | Auth | Consumer | Purpose |
|---|---|---|---|---|
| `GET` | `/` | None | Health check | Returns plain-text `Hello World` (`200 OK`) |
| `POST` | `/api/auth/signup/start` | None (Identiko check) | Mobile App | Pass 1: validate `lag_id` with Identiko and create incomplete account |
| `POST` | `/api/auth/signup/complete` | `signup_token` | Mobile App | Pass 2: set `username` & `password`, provision keys, and start session |
| `POST` | `/api/auth/sign-in` | Password or one-time code | Mobile App | Sign in with `username`/`lag_id` + `password`, or `lag_id` + `sign_in_code` |
| `GET` | `/api/consent/requests/{id}` | Bearer | Mobile App | Fetch consent request details from scanned QR |
| `POST` | `/api/consent/requests/{id}/challenge` | Bearer | Mobile App | Request a fresh single-use decision nonce |
| `POST` | `/api/consent/requests/{id}/decision` | Bearer + HMAC | Mobile App | Submit signed `approve` or `deny` decision |
| `POST` | `/api/auth/logout` | Bearer | Mobile App | Revoke active session and device keys |
| `POST` | `/api/offline/challenges` | None (portal-side) | Browser Portal | Issue a 6-digit offline OCRA login challenge |
| `POST` | `/api/offline/verify` | None (portal-side) | Browser Portal | Verify a 6-digit offline OCRA response |

---

## 4. Mobile App Endpoints

### 4.1 Signup Pass 1 — Validate LagID
`POST /api/auth/signup/start`

Rate-limited (`10` requests/minute). Validates `lag_id` against the Identiko registry (`GET /api/v1/identity/lag/{id}`), strips non-essential registry fields (`address`, `image_url`, etc.), creates or refreshes an incomplete account (`signup_completed = false`), and returns a short-lived `signup_token` (`10m` TTL).

**Request Body:**
```json
{
  "lag_id": "LAG100002"
}
```

**Response (`200 OK`):**
```json
{
  "lag_id": "LAG100002",
  "signup_token": "<64 lowercase hex characters>",
  "expires_at": "2026-12-01T14:15:00Z",
  "profile": {
    "lag_id": "LAG100002",
    "first_name": "Chinedu",
    "middle_name": "Emeka",
    "last_name": "Okafor",
    "date_of_birth": "2001-09-22",
    "phone_number": "+2348021234567",
    "email": "chinedu.okafor@mail.com",
    "verification_status": true
  }
}
```

**Common Errors:**
- `400 bad_request`: Invalid `lag_id`.
- `403 forbidden`: Identiko profile has `verification_status: false`.
- `404 not_found`: `lag_id` does not exist in Identiko.
- `409 conflict`: Account has already completed signup.
- `502 upstream_unavailable` / `503 service_unavailable`: Identiko unreachable or `IDENTIKO_API_KEY` missing.

---

### 4.2 Signup Pass 2 — Set Username & Password
`POST /api/auth/signup/complete`

Verifies `lag_id` + `signup_token`, saves `username` (case-insensitively unique, 3–32 chars of `[a-zA-Z0-9_.-]`) and bcrypt-hashed `password` (8–72 bytes), marks signup complete, provisions device keys, and opens a bearer session.

**Request Body:**
```json
{
  "lag_id": "LAG100002",
  "signup_token": "<64 lowercase hex characters from Pass 1>",
  "username": "chinedu.okafor",
  "password": "YourStrongPassword1!"
}
```

**Response (`200 OK`):**
Returns the same session payload as `POST /api/auth/sign-in` (`token`, `device_id`, `online_key`, `offline_key`, `profile`).

**Common Errors:**
- `400 bad_request`: Invalid `lag_id`, `signup_token`, `username`, or `password` length (`8`–`72` bytes).
- `401 unauthorized`: Invalid `signup_token`.
- `404 not_found`: No pending signup found for `lag_id`.
- `409 conflict`: Account already completed signup, or `username` is already taken.
- `410 expired`: `signup_token` expired (re-run `/api/auth/signup/start`).

---

### 4.3 Sign In
`POST /api/auth/sign-in`

Rate-limited (`10` requests/minute). Supports **password sign-in** (after 2-step signup) or **one-time sign-in code** (operator-provisioned). Rotates `online_key` / `offline_key`, revokes obsolete sessions on that device, and returns a new bearer token.

**Request Body (Username + Password):**
```json
{
  "username": "chinedu.okafor",
  "password": "YourStrongPassword1!"
}
```

**Request Body (LagID + Password):**
```json
{
  "lag_id": "LAG100002",
  "password": "YourStrongPassword1!"
}
```

**Request Body (One-Time Sign-In Code):**
```json
{
  "lag_id": "LAG-TEST-001",
  "sign_in_code": "<64 hex characters>"
}
```
*(Send `username + password`, `lag_id + password`, OR `lag_id + sign_in_code` — never mix `password` and `sign_in_code`.)*

**Response (`200 OK`):**
```json
{
  "token": "<64 lowercase hex characters>",
  "device_id": "DEV-TEST-001",
  "online_key": "<64 lowercase hex characters>",
  "offline_key": "<64 different lowercase hex characters>",
  "profile": {
    "lag_id": "LAG-TEST-001",
    "first_name": "Adeola",
    "middle_name": null,
    "last_name": "Ogunleye",
    "date_of_birth": "1992-08-15",
    "phone_number": "+2348000000101",
    "email": "adeola.test@example.invalid",
    "verification_status": true
  }
}
```
- `profile.middle_name` is `string | null`.
- `profile.phone_number` and `profile.email` are always strings (`""` when empty).
- `online_key` and `offline_key` are guaranteed to be distinct 64-char lowercase hex keys.

**Common Errors:**
- `400 bad_request`: Missing/malformed fields or ambiguous credential fields.
- `401 unauthorized`: Wrong `username`/`password`, unknown `lag_id`/`sign_in_code`, or code already consumed (replay).
- `403 forbidden`: Account `verification_status` is `false`.
- `410 expired`: One-time sign-in code has expired.
- `429 rate_limited`: Too many sign-in attempts.

---

### 4.2 Read Consent Request (QR Retrieval)
`GET /api/consent/requests/{id}`

**Headers:** `Authorization: Bearer <token>`

**QR Payload Formats Supported:**
- `lagidauth://approve?request=<48 lowercase hex characters>`
- `https://<EXPO_PUBLIC_AUTH_HOST>/approve?request=<48 lowercase hex characters>`

Extract only the 48-character lowercase hex `request` parameter (`{id}`) and call this endpoint on the configured API origin.

**Path Parameter:**
- `id`: Exactly **48 lowercase hex characters** (`^[0-9a-f]{48}$`).

**Response (`200 OK`):**
```json
{
  "id": "e271d0a61bcaf46b53d46facbb5548496b4d0ff3259406ae",
  "reference": "EKO101",
  "client": "EkoHealth Portal",
  "purpose": "Sign in to EkoHealth patient portal",
  "scope": "login",
  "attributes": [],
  "status": "PENDING",
  "expires_at": "2026-12-01T14:12:03Z"
}
```
- `scope`: `"login"` or `"profile"`.
  - `"login"` always has `attributes: []`.
  - `"profile"` has a subset of `["full_name", "date_of_birth", "phone_number", "email"]`.
- `status`: `"PENDING"`, `"APPROVED"`, `"DENIED"`, `"COMPLETED"`, or `"EXPIRED"` (computed as `"EXPIRED"` if `PENDING` and `expires_at` has passed).
- `expires_at`: ISO-8601 UTC timestamp (`RFC3339`).

**Common Errors:**
- `400 bad_request`: `{id}` is not 48 lowercase hex characters.
- `401 unauthorized`: Missing, invalid, expired, or revoked bearer token.
- `403 forbidden`: Consent request belongs to a different `lag_id`.
- `404 not_found`: Consent request does not exist.

---

### 4.3 Obtain Decision Challenge Nonce
`POST /api/consent/requests/{id}/challenge`

**Headers:** `Authorization: Bearer <token>`

Re-fetch `GET /api/consent/requests/{id}` first to confirm displayed metadata has not changed, then call this endpoint to obtain a short-lived (`2m`), single-use nonce bound to the request and device.

**Request Body:**
```json
{}
```

**Response (`200 OK`):**
```json
{
  "nonce": "<64 lowercase hex characters>"
}
```

**Common Errors:**
- `400 bad_request`: Invalid `{id}` or non-empty/malformed JSON body.
- `401 unauthorized`: Invalid/revoked/expired bearer token.
- `403 forbidden`: Request belongs to another resident.
- `404 not_found`: Consent request does not exist.
- `409 conflict`: Request is already `APPROVED`, `DENIED`, or `COMPLETED`.
- `410 expired`: Request has expired.

---

### 4.4 Approve or Deny Consent Request
`POST /api/consent/requests/{id}/decision`

**Headers:** `Authorization: Bearer <token>`

**Request Body:**
```json
{
  "decision": "approve",
  "nonce": "<64 lowercase hex characters>",
  "proof": "<64 lowercase hex characters>"
}
```
- `decision`: `"approve"` or `"deny"`.
- `nonce`: 64 lowercase hex nonce from `/challenge`.
- `proof`: Lowercase hex `HMAC-SHA256` computed using the **32-byte decoded `online_key`** over the ASCII message:
  - Approve: `LagIDAuth/approve/v1|<requestID>|<nonce>|approve`
  - Deny: `LagIDAuth/approve/v1|<requestID>|<nonce>|deny`

**Response (`200 OK`):**
Returns the full consent request object (same shape as `GET /api/consent/requests/{id}`) with `status` updated to `"APPROVED"` or `"DENIED"`.

**Common Errors:**
- `400 bad_request`: Invalid `{id}`, `decision`, `nonce`, or `proof` format.
- `401 unauthorized`: Invalid bearer token, unknown nonce, or invalid HMAC `proof`.
- `403 forbidden`: Resident mismatch, or nonce was issued to a different `device_id`.
- `404 not_found`: Consent request not found.
- `409 conflict`: Request already decided or nonce already consumed.
- `410 expired`: Request or nonce has expired.

---

### 4.5 Logout (Revoke Session & Device Credentials)
`POST /api/auth/logout`

**Headers:** `Authorization: Bearer <token>`

Revokes the session and device credentials on the server. Clear local `SecureStore` credentials only after receiving `200 OK` (unless the user explicitly triggers local-only session clearing while offline).

**Request Body:**
```json
{}
```

**Response (`200 OK`):**
```json
{
  "ok": true
}
```
- **Idempotent:** Calling `/api/auth/logout` again with an already-revoked session token still returns `200 {"ok": true}`.
- Calling with an unknown or expired token returns `401 unauthorized`.

---

## 5. Browser-Portal Offline Login Endpoints

Used by the relying-party/portal backend when the resident's phone has no network connection. Rate-limited (`15` requests/minute).

### 5.1 Issue 6-Digit Offline Challenge
`POST /api/offline/challenges`

**Request Body:**
```json
{
  "lag_id": "LAG-TEST-001",
  "device_id": "DEV-TEST-001",
  "browser_session_id": "bsess-123",
  "service_id": "ekohealth"
}
```

**Response (`200 OK`):**
```json
{
  "challenge": "482910",
  "expires_at": "2026-12-01T13:51:43Z",
  "max_attempts": 3
}
```
- `challenge`: 6-digit numeric string (`000000`–`999999`), unique per credential key version, valid for `2m`.

---

### 5.2 Verify Offline OCRA Response
`POST /api/offline/verify`

**Request Body:**
```json
{
  "lag_id": "LAG-TEST-001",
  "device_id": "DEV-TEST-001",
  "challenge": "482910",
  "code": "193847"
}
```

**Mobile App OCRA Computation (`OCRA-1:HOTP-SHA256-6:QN06`, RFC 6287):**
1. Decode the 64-hex `offline_key` to 32 bytes.
2. Convert the 6-digit `challenge` integer to lowercase hex (without leading zeroes), right-pad with `'0'` nibbles to 256 hex characters, and decode to 128 bytes.
3. Build input bytes: `ASCII("OCRA-1:HOTP-SHA256-6:QN06") || 0x00 || paddedChallengeBytes (128 bytes)`.
4. Compute `HMAC-SHA256(key, input)`.
5. Dynamic HOTP truncation (`offset = mac[31] & 0x0f`, unsigned 31-bit integer mod `1_000_000`), zero-padded to 6 digits.

**Response (`200 OK`):**
```json
{
  "verified": true,
  "lag_id": "LAG-TEST-001",
  "device_id": "DEV-TEST-001",
  "browser_session_id": "bsess-123",
  "service_id": "ekohealth"
}
```
- Offline login returns login confirmation only (**no profile disclosure**).
- Allows at most `3` attempts (`429 rate_limited` afterwards), expires in `2m` (`410 expired`), and cannot be replayed (`409 conflict`).
