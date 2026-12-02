package db
import("context";"crypto/subtle";"database/sql";"encoding/json";"errors";"fmt";"time";"github.com/Antoinejr/hackathon-backend/internal/domain")
func(s *SQLStore)GetPortalService(ctx context.Context,id string)(domain.PortalService,error){
 var svc domain.PortalService;var scopes string;var hash sql.NullString
 e:=s.db.QueryRowContext(ctx,`SELECT id,name,callback_url,allowed_scopes_json,secret_hash FROM registered_services WHERE id=$1`,id).Scan(&svc.ID,&svc.Name,&svc.CallbackURL,&scopes,&hash)
 if errors.Is(e,sql.ErrNoRows){return svc,domain.ErrNotFound};if e!=nil{return svc,e};if !hash.Valid{return svc,domain.ErrNotFound};svc.SecretHash=hash.String;e=json.Unmarshal([]byte(scopes),&svc.AllowedScopes);return svc,e
}
func lockPortalRequest(ctx context.Context,tx *sql.Tx,id string)(*domain.ConsentRequest,error){
 r,e:=scanConsentRequest(tx.QueryRowContext(ctx,`SELECT id,reference,lag_id,service_id,client_name,purpose,scope,attributes_json,browser_session_id,callback_url,oauth_state,status,decided_device_id,decided_at,expires_at,created_at,scanned_at FROM consent_requests WHERE id=$1 FOR UPDATE`,id));if errors.Is(e,sql.ErrNoRows){return nil,domain.ErrNotFound};return r,e
}
func(s *SQLStore)CreatePortalRequest(ctx context.Context,r domain.ConsentRequest,loginID string)(*domain.ConsentRequest,error){
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return nil,e};defer rollbackQuietly(tx)
 b:=domain.PortalBinding{ServiceID:r.ServiceID,BrowserSessionHash:r.BrowserSessionID}
 if r.Scope==domain.ScopeProfile{login,e:=lockPortalRequest(ctx,tx,loginID);if e!=nil{return nil,e};if e=domain.CanCreatePortalProfile(*login,b,r.CreatedAt);e!=nil{return nil,e};r.LagID=login.LagID}
 if r.LagID!="" {var verified bool;e=tx.QueryRowContext(ctx,`SELECT verification_status FROM accounts WHERE lag_id=$1 AND EXISTS(SELECT 1 FROM devices d WHERE d.lag_id=accounts.lag_id AND d.revoked_at IS NULL AND d.online_key_hex <> '')`,r.LagID).Scan(&verified)
 if errors.Is(e,sql.ErrNoRows){return nil,domain.ErrNotFound};if e!=nil{return nil,e};if !verified{return nil,domain.ErrForbidden}}
 attrs,e:=json.Marshal(r.Attributes);if e!=nil{return nil,e}
 _,e=tx.ExecContext(ctx,`INSERT INTO consent_requests(id,reference,lag_id,service_id,client_name,purpose,scope,attributes_json,browser_session_id,callback_url,oauth_state,status,expires_at,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,r.ID,r.Reference,nullableLagID(r.LagID),r.ServiceID,r.Client,r.Purpose,string(r.Scope),string(attrs),r.BrowserSessionID,r.CallbackURL,r.State,string(r.Status),r.ExpiresAt,r.CreatedAt);if e!=nil{return nil,fmt.Errorf("create portal request: %w",e)}
 if e=insertAuditLogTx(ctx,tx,domain.AuditEvent{EventType:"PORTAL_REQUEST_CREATED",LagID:optionalLagID(r.LagID),RequestID:&r.ID,Outcome:"SUCCESS",DetailJSON:"{}",CreatedAt:r.CreatedAt});e!=nil{return nil,e};if e=tx.Commit();e!=nil{return nil,e};return &r,nil
}
func(s *SQLStore)CancelPortalRequest(ctx context.Context,id string,b domain.PortalBinding,now time.Time)(*domain.ConsentRequest,error){
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return nil,e};defer rollbackQuietly(tx);r,e:=lockPortalRequest(ctx,tx,id);if e!=nil{return nil,e};if e=b.Check(*r);e!=nil{return nil,e};if domain.PortalStatus(*r,now)==domain.StatusExpired{return nil,domain.ErrExpired};if r.Status!=domain.StatusPending{return nil,domain.ErrConflict}
 if _,e=tx.ExecContext(ctx,`UPDATE consent_requests SET status='EXPIRED' WHERE id=$1`,id);e!=nil{return nil,e};r.Status=domain.StatusExpired
 if e=insertAuditLogTx(ctx,tx,domain.AuditEvent{EventType:"PORTAL_REQUEST_CANCELLED",LagID:&r.LagID,RequestID:&r.ID,Outcome:"SUCCESS",DetailJSON:"{}",CreatedAt:now});e!=nil{return nil,e};if e=tx.Commit();e!=nil{return nil,e};return r,nil
}
func(s *SQLStore)RedeemPortalRequest(ctx context.Context,id string,b domain.PortalBinding,state,candidate string,now time.Time)(*domain.PortalRedemption,error){
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return nil,e};defer rollbackQuietly(tx);r,e:=lockPortalRequest(ctx,tx,id);if e!=nil{return nil,e};if e=domain.CanRedeemPortal(*r,b,now);e!=nil{return nil,e};if subtle.ConstantTimeCompare([]byte(r.State),[]byte(state))!=1{return nil,domain.ErrForbidden}
 var p domain.Profile;e=tx.QueryRowContext(ctx,`SELECT lag_id,first_name,middle_name,last_name,TO_CHAR(date_of_birth,'YYYY-MM-DD'),phone_number,email,verification_status FROM accounts WHERE lag_id=$1 FOR SHARE`,r.LagID).Scan(&p.LagID,&p.FirstName,&p.MiddleName,&p.LastName,&p.DateOfBirth,&p.PhoneNumber,&p.Email,&p.VerificationStatus)
 if errors.Is(e,sql.ErrNoRows){return nil,domain.ErrNotFound};if e!=nil{return nil,e};if !p.VerificationStatus||r.DecidedDeviceID==nil{return nil,domain.ErrForbidden}
 var active bool;e=tx.QueryRowContext(ctx,`SELECT revoked_at IS NULL FROM devices WHERE device_id=$1 AND lag_id=$2 FOR SHARE`,*r.DecidedDeviceID,r.LagID).Scan(&active);if errors.Is(e,sql.ErrNoRows){return nil,domain.ErrForbidden};if e!=nil{return nil,e};if !active{return nil,domain.ErrForbidden}
 var subject string;e=tx.QueryRowContext(ctx,`INSERT INTO portal_subjects(service_id,lag_id,subject) VALUES($1,$2,$3) ON CONFLICT(service_id,lag_id) DO UPDATE SET subject=portal_subjects.subject RETURNING subject`,r.ServiceID,r.LagID,candidate).Scan(&subject);if e!=nil{return nil,e}
 attrs:=domain.FilterDisclosedAttributes(p,r.Scope,r.Attributes);res,e:=tx.ExecContext(ctx,`UPDATE consent_requests SET status='COMPLETED' WHERE id=$1 AND status='APPROVED'`,id);if e!=nil{return nil,e};n,e:=res.RowsAffected();if e!=nil{return nil,e};if n!=1{return nil,domain.ErrConflict}
 if e=insertAuditLogTx(ctx,tx,domain.AuditEvent{EventType:"PORTAL_REQUEST_REDEEMED",LagID:&r.LagID,DeviceID:r.DecidedDeviceID,RequestID:&r.ID,Outcome:"SUCCESS",DetailJSON:"{}",CreatedAt:now});e!=nil{return nil,e};if e=tx.Commit();e!=nil{return nil,e}
 return &domain.PortalRedemption{ID:id,Status:domain.StatusCompleted,Scope:r.Scope,Subject:subject,State:r.State,CallbackURL:r.CallbackURL,Attributes:attrs},nil
}

func nullableLagID(id string)any{if id==""{return nil};return id}
func optionalLagID(id string)*string{if id==""{return nil};return &id}

// ScanConsentRequest claims an unassigned login QR for the first authenticated device.
// A scan records presence only; approval still requires a device-bound nonce and proof.
func(s *SQLStore)ScanConsentRequest(ctx context.Context,id,lagID,deviceID string,now time.Time)(*domain.ConsentRequest,error){
 tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return nil,e};defer rollbackQuietly(tx)
 r,e:=lockPortalRequest(ctx,tx,id);if e!=nil{return nil,e}
 if r.LagID!=""&&r.LagID!=lagID{return nil,domain.ErrForbidden}
 if r.LagID==""&&(r.Scope!=domain.ScopeLogin||domain.PortalStatus(*r,now)!=domain.StatusPending){return nil,domain.ErrForbidden}
 if domain.PortalStatus(*r,now)!=domain.StatusPending{return r,nil}
 var verified bool
 e=tx.QueryRowContext(ctx,`SELECT a.verification_status FROM accounts a JOIN devices d ON a.lag_id=d.lag_id WHERE a.lag_id=$1 AND d.device_id=$2 AND d.revoked_at IS NULL AND d.online_key_hex<>'' FOR SHARE OF a,d`,lagID,deviceID).Scan(&verified)
 if errors.Is(e,sql.ErrNoRows){return nil,domain.ErrForbidden};if e!=nil{return nil,e};if !verified{return nil,domain.ErrForbidden}
 if r.ScannedAt==nil{
 _,e=tx.ExecContext(ctx,`UPDATE consent_requests SET lag_id=$1,scanned_at=$2 WHERE id=$3 AND status='PENDING'`,lagID,now,id);if e!=nil{return nil,e}
 r.LagID=lagID;r.ScannedAt=&now
 if e=insertAuditLogTx(ctx,tx,domain.AuditEvent{EventType:"CONSENT_SCANNED",LagID:&lagID,DeviceID:&deviceID,RequestID:&id,Outcome:"SUCCESS",DetailJSON:"{}",CreatedAt:now});e!=nil{return nil,e}
 }
 if e=tx.Commit();e!=nil{return nil,e};return r,nil
}
