package api

import (
	"net/http"
 "context"
 "time"

	"github.com/Antoinejr/hackathon-backend/internal/domain"
)

type challengeResponse struct {
	Nonce string `json:"nonce"`
}

type decisionRequest struct {
	Decision string `json:"decision"`
	Nonce    string `json:"nonce"`
	Proof    string `json:"proof"`
}

// getConsentRequestHandler implements GET /api/consent/requests/{id} (Section 3).
func (a *Api) getConsentRequestHandler(w http.ResponseWriter, r *http.Request) {
	sc, err := a.authenticateBearer(r)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	requestID := r.PathValue("id")
	if err := domain.ValidateRequestID(requestID); err != nil {
		writeDomainError(w, err)
		return
	}

	var consentReq *domain.ConsentRequest
 if scanner,ok:=a.Store.(interface{ScanConsentRequest(context.Context,string,string,string,time.Time)(*domain.ConsentRequest,error)});ok{
 consentReq,err=scanner.ScanConsentRequest(r.Context(),requestID,sc.Account.LagID,sc.Device.DeviceID,a.now())
 }else{consentReq,err=a.Store.GetConsentRequestByID(r.Context(),requestID)}
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if err := domain.CanReadConsentRequest(*consentReq, sc.Account.LagID); err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, consentReq.ToDTO(a.now()))
}

// createConsentChallengeHandler implements POST /api/consent/requests/{id}/challenge (Section 4).
func (a *Api) createConsentChallengeHandler(w http.ResponseWriter, r *http.Request) {
	sc, err := a.authenticateBearer(r)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	requestID := r.PathValue("id")
	if err := domain.ValidateRequestID(requestID); err != nil {
		writeDomainError(w, err)
		return
	}

	var body struct{}
	if err := decodeJSONBody(r, &body); err != nil {
		writeDomainError(w, err)
		return
	}

	now := a.now()
	rawNonce, err := domain.GenerateRandomHex(a.rng(), domain.SecretKeyByteLen)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	nonce := domain.ConsentNonce{
		NonceHash: domain.HashSHA256Hex(rawNonce),
		RequestID: requestID,
		DeviceID:  sc.Device.DeviceID,
		ExpiresAt: now.Add(a.cfg().NonceTTL),
		CreatedAt: now,
	}

	if err := a.Store.IssueConsentNonce(r.Context(), sc.Account.LagID, nonce, now); err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, challengeResponse{Nonce: rawNonce})
}

// consentDecisionHandler implements POST /api/consent/requests/{id}/decision (Section 4).
func (a *Api) consentDecisionHandler(w http.ResponseWriter, r *http.Request) {
	sc, err := a.authenticateBearer(r)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	requestID := r.PathValue("id")
	if err := domain.ValidateRequestID(requestID); err != nil {
		writeDomainError(w, err)
		return
	}

	var body decisionRequest
	if err := decodeJSONBody(r, &body); err != nil {
		writeDomainError(w, err)
		return
	}

	decision, err := domain.ValidateDecision(body.Decision)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidateNonce(body.Nonce); err != nil {
		writeDomainError(w, err)
		return
	}
	if err := domain.ValidateProof(body.Proof); err != nil {
		writeDomainError(w, err)
		return
	}

	now := a.now()
	updatedReq, err := a.Store.DecideConsentRequest(r.Context(), domain.DecideConsentParams{
		RequestID:     requestID,
		RawNonce:      body.Nonce,
		NonceHash:     domain.HashSHA256Hex(body.Nonce),
		ActorLagID:    sc.Account.LagID,
		ActorDeviceID: sc.Device.DeviceID,
		Decision:      decision,
		ProofHex:      body.Proof,
		Now:           now,
	})
	if err != nil {
		_ = a.Store.RecordAuditEvent(r.Context(), domain.AuditEvent{
			EventType:  "CONSENT_DECISION",
			LagID:      &sc.Account.LagID,
			DeviceID:   &sc.Device.DeviceID,
			RequestID:  &requestID,
			Outcome:    "FAILURE",
			DetailJSON: "{}",
			CreatedAt:  now,
		})
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, updatedReq.ToDTO(now))
}
