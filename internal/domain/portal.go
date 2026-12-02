package domain
import ("crypto/subtle"; "time")
type PortalService struct { ID, Name, CallbackURL, SecretHash string; AllowedScopes []ConsentScope }
func(s PortalService) Allows(scope ConsentScope) bool { for _,v:=range s.AllowedScopes {if v==scope{return true}};return false }
func(s PortalService) Authentic(secret string) bool { return IsLowerHex(secret,SecretKeyHexLen)&&IsLowerHex(s.SecretHash,SecretKeyHexLen)&&subtle.ConstantTimeCompare([]byte(s.SecretHash),[]byte(HashSHA256Hex(secret)))==1 }
type PortalBinding struct { ServiceID, BrowserSessionHash string }
func(b PortalBinding) Check(r ConsentRequest) error { if r.ServiceID!=b.ServiceID || subtle.ConstantTimeCompare([]byte(r.BrowserSessionID),[]byte(b.BrowserSessionHash))!=1{return ErrNotFound};return nil }
func PortalStatus(r ConsentRequest,now time.Time) ConsentStatus {if (r.Status==StatusPending||r.Status==StatusApproved)&&!now.Before(r.ExpiresAt){return StatusExpired};return r.Status}
func CanRedeemPortal(r ConsentRequest,b PortalBinding,now time.Time)error{if err:=b.Check(r);err!=nil{return err};switch PortalStatus(r,now){case StatusApproved:return nil;case StatusExpired:return ErrExpired;default:return ErrConflict}}
func CanCreatePortalProfile(r ConsentRequest,b PortalBinding,now time.Time)error{if err:=b.Check(r);err!=nil{return err};if r.Scope!=ScopeLogin||r.Status!=StatusCompleted||r.DecidedAt==nil{return ErrForbidden};if now.Before(*r.DecidedAt)||!now.Before(r.DecidedAt.Add(30*time.Minute)){return ErrExpired};return nil}
type PortalRedemption struct { ID string `json:"id"`;Status ConsentStatus `json:"status"`;Scope ConsentScope `json:"scope"`;Subject string `json:"subject"`;State string `json:"state"`;CallbackURL string `json:"callback_url"`;Attributes map[string]any `json:"attributes"` }
