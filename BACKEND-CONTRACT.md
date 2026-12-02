# LagID Auth — Backend integration contract

This document describes the API consumed by the Android frontend. It is a proposed interface, not an implemented server. The frontend has no mock mode, built-in accounts, fallback profiles, onboarding, registration, or facial verification. No EkoHealth or relying-party browser implementation is included. The backend owner may change the routes by updating `src/service.ts`.

## 1. Connection and conventions

Set `EXPO_PUBLIC_API_URL` in `.env` to your API origin. HTTPS is required except for local Android emulator or ADB loopback development using authorised synthetic data. `EXPO_PUBLIC_AUTH_HOST` optionally specifies the exact HTTPS hostname accepted in scanned QR codes. Expo public variables are not secrets. Never put a registry API key, database password, signing key, client secret or account credential in them.

All requests and successful responses use JSON. The app sends `Accept: application/json`, `Content-Type: application/json` on POST requests, and `Authorization: Bearer <token>` on authenticated requests. A 12-second request timeout applies. Return direct JSON objects (not wrapped inside `data`). Errors are non-2xx. Return 400 for malformed requests, 401 for invalid credentials/session, 403 for forbidden operations, 404 for unavailable resources, 409 for conflicting state, 410 for expired requests and 429 for rate limits. Do not expose raw registry errors or secrets. Use `Cache-Control: no-store` for sensitive responses.

| Method | Route | Authentication | Frontend action |
|---|---|---|---|
| POST | `/api/auth/sign-in` | One-time sign-in code | Open an existing account |
| GET | `/api/consent/requests/{id}` | Bearer | Read QR request |
| POST | `/api/consent/requests/{id}/challenge` | Bearer | Obtain fresh decision nonce |
| POST | `/api/consent/requests/{id}/decision` | Bearer + HMAC | Approve/deny |
| POST | `/api/auth/logout` | Bearer | Revoke session/device |

## 2. Sign-in (existing accounts only)

Because onboarding is deferred, use a server-side operator-provisioned account and a single-use sign-in code for this phase. This is an integration choice, not a permanent account registration flow. The operator creates the account and device record before sign-in, verifies the authorised sandbox profile, and issues a random 32-byte code (64 lowercase hexadecimal characters). Deliver it privately to the intended tester, never to a mock resident's contact address. Store only a hash of the code, bind it to the intended account, set a short expiry (e.g. five minutes), rate-limit attempts, and atomically consume it. Do not accept a LagID alone as a credential. The app first prompts for the device's existing native screen lock, then submits the credentials.

`POST /api/auth/sign-in`

```json
{
  "lag_id": "<authorised LagID>",
  "sign_in_code": "<64 hex characters>"
}
```

Return HTTP 200 with this shape (placeholders, not working credentials):

```json
{
  "token": "<random session token>",
  "device_id": "<existing device code>",
  "online_key": "<64 lowercase hex characters>",
  "offline_key": "<64 different lowercase hex characters>",
  "profile": {
    "lag_id": "<authorised LagID>",
    "first_name": "<first name>",
    "middle_name": null,
    "last_name": "<last name>",
    "date_of_birth": "YYYY-MM-DD",
    "phone_number": "<phone or empty string>",
    "email": "<email or empty string>",
    "verification_status": true
  }
}
```

Use independent cryptographically random 32-byte online/offline keys for the device. Store device keys securely on the server; hash bearer tokens. The app validates the returned profile matches the requested LagID and has boolean `verification_status: true`, validates both keys and checks they differ. It stores the credentials/profile in SecureStore; it does not register or verify the resident itself. Registry lookup is not proof of ownership. Any Identiko sandbox calls (including `GET /api/v1/identity/lag/{id}` and `X-API-Key`) belong exclusively on the backend. Use authorised synthetic records only. Never return NIN, address, registry images, raw registry responses or other unnecessary fields.

For a fresh device or after clearing local data, obtain a new one-time code from the operator. Revoke obsolete sessions/keys when re-provisioning. If the backend restarts and its state is lost, clear the local session and sign in again with a new code. Do not place any code in the frontend source or .env.

## 3. QR request retrieval

Backend generates a cryptographically random 24-byte request ID, encoded as 48 lowercase hex characters. Encode the QR payload exactly as:

```
lagidauth://approve?request=<48 lowercase hex characters>
```

Alternatively use the exact configured `https://<EXPO_PUBLIC_AUTH_HOST>/approve?request=<id>` for camera or screenshot scanning. Verified Android HTTPS App Links are not configured in this project. Never embed a LagID, profile, key, token or client secret in a QR. Never follow arbitrary URLs. The frontend extracts only the reference, then calls its own API origin.

`GET /api/consent/requests/{id}`

```json
{
  "id": "<same 48 lowercase hex characters>",
  "reference": "ABC123",
  "client": "<registered service name>",
  "purpose": "<registered purpose>",
  "scope": "login",
  "attributes": [],
  "status": "PENDING",
  "expires_at": "<future ISO-8601 UTC timestamp>"
}
```

Server binds the request to the permitted resident, registered service, browser session, exact callback, state and scope; validate the bearer session and device. For `scope: "profile"`, `attributes` must be a subset of `full_name`, `date_of_birth`, `phone_number`, `email`. Login scope requires `[]`. Status must be `PENDING`, `APPROVED`, `DENIED`, `COMPLETED` or `EXPIRED`. Client/purpose/scope/attributes/reference/expiry are immutable. The UI only opens pending, unexpired requests. Display metadata comes from the server, not the QR or an untrusted client.

## 4. Approve or deny

After the resident reviews the request, the app prompts for native Android authentication, re-fetches the request and checks that displayed metadata is unchanged. It then calls:

`POST /api/consent/requests/{id}/challenge` with `{}`.

Return `{ "nonce": "<64 lowercase hex characters>" }`. Generate a fresh random nonce, bind it to request and device, expire promptly, and allow one use.

`POST /api/consent/requests/{id}/decision`

```json
{
  "decision": "approve",
  "nonce": "<nonce>",
  "proof": "<64 lowercase hex characters>"
}
```

The `proof` is the lowercase hex encoding of HMAC-SHA256 using the 32-byte decoded online key and ASCII message `LagIDAuth/approve/v1|requestID|nonce|approve`. For denial use `deny` in both the decision and message suffix. Verify using constant-time comparison, validate request/device/session/nonce/expiry, atomically consume nonce and transition pending status. Return the full request DTO from section 3, with status `APPROVED` or `DENIED`. Never report approval on a failed operation. The frontend records the confirmed decision locally (not an actual disclosure receipt). The backend owns data release, redemption, state transitions and audit.

## 5. Offline login

This is an intentional local cryptographic operation after a real backend sign-in, not a standalone mode. The backend must have provisioned the device and its offline key. The portal, while connected to the backend, issues a six-digit challenge for the LagID/device code, tied to the relevant browser session and service. The phone may be disconnected from the network. The app prompts for device authentication and generates the response using `src/protocol.ts`.

Algorithm: `OCRA-1:HOTP-SHA256-6:QN06` (RFC 6287). Decode the 64-hex-character offline key to bytes. Convert the six-digit numeric challenge to its hexadecimal integer representation, right-pad with zero nibbles to 256 hex characters and decode to 128 bytes. Concatenate ASCII suite, NUL byte, and the padded challenge bytes. HMAC-SHA256, dynamic HOTP truncation (offset = low nibble of last MAC byte; unsigned 31-bit integer), modulo 1,000,000; pad to six digits. The server independently computes the expected response. Never accept a challenge twice for the same credential; expire within two minutes, rate-limit, allow at most three guesses and atomically consume on success. Offline is login-only, no profile disclosure. The browser-side route design is left to the backend owner.

## 6. Logout and local persistence

`POST /api/auth/logout` with `{}` and Bearer token. Revoke the session/device credentials; return HTTP 200 `{ "ok": true }`. Use idempotent semantics for an already-revoked session. Only after server confirmation does the normal sign-out clear local data. If the server is unavailable, lock the app and use **Clear local session**; that explicitly clears only the device, not the server. Revoke obsolete server credentials independently.

SecureStore keeps the profile, token, device code and two keys, bound to the configured API origin. Local unlock does not contact the server; it restores cached data after native Android authentication. This permits offline codes but does not imply a server session is still valid. AsyncStorage contains at most 100 local authorisation receipts, no profile values. Server-side audit remains authoritative.

## 7. Security and test expectations

The native OS prompt gates local UI actions; the HMAC establishes possession of a provisioned key, not remote attestation of the OS prompt. SecureStore encrypts at rest, but keys are accessible to JS while unlocked. Production would require a reviewed protocol and hardware-backed auth-bound keys. Keep server credentials and resident data out of Git. Only authorised synthetic sandbox records are allowed. Test valid/invalid/expired sign-in codes, replay, revoked tokens, malformed QR references, changed metadata, denial, nonce expiry, device mismatch, offline response expiry and screen-lock cancellation. Do not enable real-world authentication or data sharing with this prototype.
