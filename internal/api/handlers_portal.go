package api
import ("context";"errors";"net/http";"net/url";"strings";"time";"github.com/Antoinejr/hackathon-backend/internal/domain")
type PortalStore interface {
 GetPortalService(context.Context,string)(domain.PortalService,error)
 CreatePortalRequest(context.Context,domain.ConsentRequest,string)(*domain.ConsentRequest,error)
 GetConsentRequestByID(context.Context,string)(*domain.ConsentRequest,error)
 CancelPortalRequest(context.Context,string,domain.PortalBinding,time.Time)(*domain.ConsentRequest,error)
 RedeemPortalRequest(context.Context,string,domain.PortalBinding,string,string,time.Time)(*domain.PortalRedemption,error)
}
type portalCreateBody struct {LagID string `json:"lag_id"`;LoginRequestID string `json:"login_request_id"`;Scope domain.ConsentScope `json:"scope"`;Attributes []string `json:"attributes"`;State string `json:"state"`}
func portalStatus(r *domain.ConsentRequest,now time.Time)map[string]any{return map[string]any{"id":r.ID,"status":domain.PortalStatus(*r,now),"scanned":r.ScannedAt!=nil,"expires_at":r.ExpiresAt.UTC().Format(time.RFC3339)}}
func validPortalCallback(raw string)bool{u,e:=url.Parse(raw);return e==nil&&u.Hostname()!=""&&u.User==nil&&u.Fragment==""&&(u.Scheme=="https"||u.Scheme=="http"&&(u.Hostname()=="localhost"||u.Hostname()=="127.0.0.1"||u.Hostname()=="::1"))}
type portalServiceStore interface{GetPortalService(context.Context,string)(domain.PortalService,error)}
func(a *Api) authenticatePortalService(r *http.Request)(domain.PortalService,domain.PortalBinding,error){
 var s domain.PortalService;var b domain.PortalBinding
 store,ok:=a.Store.(portalServiceStore);if !ok{return s,b,domain.ErrServiceUnavailable}
 if a.PortalLimiter!=nil&&!a.PortalLimiter.Allow("portal:"+clientIPKey(r),a.now()){return s,b,domain.ErrRateLimited}
 id,secret,ok:=r.BasicAuth();if !ok||len(id)<1||len(id)>64||!domain.IsLowerHex(secret,domain.SecretKeyHexLen){return s,b,domain.ErrInvalidCredentials}
 session:=r.Header.Get("X-Browser-Session");if !domain.IsLowerHex(session,domain.SecretKeyHexLen){return s,b,domain.ErrMalformedInput}
 s,e:=store.GetPortalService(r.Context(),id);if e!=nil{if errors.Is(e,domain.ErrNotFound){e=domain.ErrInvalidCredentials};return s,b,e};if !s.Authentic(secret){return s,b,domain.ErrInvalidCredentials}
 return s,domain.PortalBinding{ServiceID:s.ID,BrowserSessionHash:domain.HashSHA256Hex(session)},nil
}
func(a *Api) portalAuth(r *http.Request)(PortalStore,domain.PortalService,domain.PortalBinding,error){s,b,e:=a.authenticatePortalService(r);if e!=nil{return nil,s,b,e};p,ok:=a.Store.(PortalStore);if !ok{return nil,s,b,domain.ErrServiceUnavailable};return p,s,b,nil}
func(a *Api) portalCreateHandler(w http.ResponseWriter,r *http.Request){
 store,svc,b,e:=a.portalAuth(r);if e!=nil{writeDomainError(w,e);return}
 var body portalCreateBody;if e=decodeJSONBody(r,&body);e!=nil{writeDomainError(w,e);return}
 attrs,e:=domain.ValidateScopeAndAttributes(body.Scope,body.Attributes);if e!=nil{writeDomainError(w,e);return}
 if !svc.Allows(body.Scope){writeDomainError(w,domain.ErrForbidden);return}
 if !domain.IsLowerHex(body.State,domain.SecretKeyHexLen)||!validPortalCallback(svc.CallbackURL)||strings.TrimSpace(svc.Name)==""{writeDomainError(w,domain.ErrMalformedInput);return}
 if body.Scope==domain.ScopeLogin{if body.LoginRequestID!=""||(body.LagID!=""&&domain.ValidateLagID(body.LagID)!=nil){writeDomainError(w,domain.ErrMalformedInput);return}}else if body.LagID!=""||domain.ValidateRequestID(body.LoginRequestID)!=nil{writeDomainError(w,domain.ErrMalformedInput);return}
 id,e:=domain.GenerateRandomHex(a.rng(),domain.RequestIDByteLen);if e!=nil{writeDomainError(w,e);return}
 qr,e:=domain.BuildQRPayload(id,a.cfg().AuthHost);if e!=nil{writeDomainError(w,e);return}
 now:=a.now();purpose:="Sign in to "+svc.Name;if body.Scope==domain.ScopeProfile{purpose="Share approved profile information with "+svc.Name}
 req:=domain.ConsentRequest{ID:id,Reference:strings.ToUpper(id[:6]),LagID:body.LagID,ServiceID:svc.ID,Client:svc.Name,Purpose:purpose,Scope:body.Scope,Attributes:attrs,BrowserSessionID:b.BrowserSessionHash,CallbackURL:svc.CallbackURL,State:body.State,Status:domain.StatusPending,CreatedAt:now,ExpiresAt:now.Add(5*time.Minute)}
 created,e:=store.CreatePortalRequest(r.Context(),req,body.LoginRequestID);if e!=nil{writeDomainError(w,e);return}
 writeJSON(w,http.StatusCreated,map[string]any{"id":created.ID,"reference":created.Reference,"qr_payload":qr,"scope":created.Scope,"status":created.Status,"expires_at":created.ExpiresAt.UTC().Format(time.RFC3339)})
}
func(a *Api) portalStatusHandler(w http.ResponseWriter,r *http.Request){store,_,b,e:=a.portalAuth(r);if e!=nil{writeDomainError(w,e);return};id:=r.PathValue("id");if e=domain.ValidateRequestID(id);e!=nil{writeDomainError(w,e);return};req,e:=store.GetConsentRequestByID(r.Context(),id);if e==nil{e=b.Check(*req)};if e!=nil{writeDomainError(w,e);return};writeJSON(w,http.StatusOK,portalStatus(req,a.now()))}
func(a *Api) portalCancelHandler(w http.ResponseWriter,r *http.Request){store,_,b,e:=a.portalAuth(r);if e!=nil{writeDomainError(w,e);return};id:=r.PathValue("id");if e=domain.ValidateRequestID(id);e!=nil{writeDomainError(w,e);return};var body struct{};if e=decodeJSONBody(r,&body);e!=nil{writeDomainError(w,e);return};req,e:=store.CancelPortalRequest(r.Context(),id,b,a.now());if e!=nil{writeDomainError(w,e);return};writeJSON(w,http.StatusOK,portalStatus(req,a.now()))}
func(a *Api) portalRedeemHandler(w http.ResponseWriter,r *http.Request){
 store,svc,b,e:=a.portalAuth(r);if e!=nil{writeDomainError(w,e);return};id:=r.PathValue("id");if e=domain.ValidateRequestID(id);e!=nil{writeDomainError(w,e);return};var body struct{State string `json:"state"`};if e=decodeJSONBody(r,&body);e!=nil{writeDomainError(w,e);return};if !domain.IsLowerHex(body.State,domain.SecretKeyHexLen){writeDomainError(w,domain.ErrMalformedInput);return}
 req,e:=store.GetConsentRequestByID(r.Context(),id);if e==nil{e=b.Check(*req)};if e!=nil{writeDomainError(w,e);return};if !svc.Allows(req.Scope)||req.CallbackURL!=svc.CallbackURL{writeDomainError(w,domain.ErrForbidden);return};subject,e:=domain.GenerateRandomHex(a.rng(),domain.SecretKeyByteLen);if e!=nil{writeDomainError(w,e);return};out,e:=store.RedeemPortalRequest(r.Context(),id,b,body.State,subject,a.now());if e!=nil{writeDomainError(w,e);return};writeJSON(w,http.StatusOK,out)
}
