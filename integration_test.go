package main

import (
 "bytes"
 "context"
 "database/sql"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "testing"
 "github.com/Antoinejr/hackathon-backend/internal/api"
 "github.com/Antoinejr/hackathon-backend/internal/db"
 "github.com/Antoinejr/hackathon-backend/internal/domain"
 "github.com/Antoinejr/hackathon-backend/internal/identiko"
)

func TestPostgresPortalJourney(t *testing.T) {
 dsn:=os.Getenv("TEST_DATABASE_URL");if dsn==""{t.Skip("requires disposable PostgreSQL test database")}
 sqlDB,e:=sql.Open("pgx",dsn);if e!=nil{t.Fatal(e)};defer sqlDB.Close()
 const lag="LAG-INTEGRATION-001"
 const secondLag="LAG-INTEGRATION-002"
 secret:=strings.Repeat("ab",32);activation:=strings.Repeat("cd",32);browser:=strings.Repeat("ef",32)
 t.Setenv("EKOHEALTH_SERVICE_SECRET",secret);t.Setenv("EKOHEALTH_CALLBACK_URL","https://ekohealth.example.invalid/callback")
 if e=initializeDemoDB(context.Background(),sqlDB);e!=nil{t.Fatal(e)}
 // This HTTP fixture is used only by the automated test, never the deployed registry client.
 registry:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
 id:=strings.TrimPrefix(r.URL.Path,"/api/v1/identity/lag/");if r.Header.Get("X-API-Key")!="integration-key"||(id!=lag&&id!=secondLag){w.WriteHeader(404);return}
 w.Header().Set("Content-Type","application/json")
 json.NewEncoder(w).Encode(map[string]any{"status":true,"data":map[string]any{"lag_id":id,"first_name":"Test","last_name":"Resident","date_of_birth":"2000-01-01","email":"test@example.invalid","phone_number":"+2348000000000","verification_status":true}})
 }));defer registry.Close()
 cfg:=api.DefaultConfig();cfg.DemoMode=true;cfg.DemoCodes=map[string]string{lag:activation,secondLag:activation}
 a:=api.Api{Store:db.NewSQLStore(sqlDB),IdentityVerifier:identiko.NewClient(registry.URL,"integration-key"),Config:cfg};h:=a.Routes()
 call:=func(method,path string,body any,bearer,session string,want int)map[string]any{
 t.Helper();var b bytes.Buffer;if body!=nil{if e:=json.NewEncoder(&b).Encode(body);e!=nil{t.Fatal(e)}}
 r:=httptest.NewRequest(method,path,&b);if body!=nil{r.Header.Set("Content-Type","application/json")}
 if bearer!=""{r.Header.Set("Authorization","Bearer "+bearer)};if session!=""{r.SetBasicAuth("ekohealth",secret);r.Header.Set("X-Browser-Session",session)}
 rec:=httptest.NewRecorder();h.ServeHTTP(rec,r);if rec.Code!=want{t.Fatalf("%s %s: expected %d, got %d: %s",method,path,want,rec.Code,rec.Body.String())}
 var out map[string]any;_ = json.Unmarshal(rec.Body.Bytes(),&out);return out
 }
 start:=call("POST","/api/auth/signup/start",map[string]string{"lag_id":lag,"demo_code":activation},"","",200)
 sign:=call("POST","/api/auth/signup/complete",map[string]any{"lag_id":lag,"signup_token":start["signup_token"],"username":"integration.resident","password":"IntegrationPassword123!"},"","",200)
 secondStart:=call("POST","/api/auth/signup/start",map[string]string{"lag_id":secondLag,"demo_code":activation},"","",200)
 secondSign:=call("POST","/api/auth/signup/complete",map[string]any{"lag_id":secondLag,"signup_token":secondStart["signup_token"],"username":"integration.second","password":"IntegrationPassword456!"},"","",200)
 secondToken:=secondSign["token"].(string)
 token:=sign["token"].(string);online:=sign["online_key"].(string);offline:=sign["offline_key"].(string);device:=sign["device_id"].(string)
 approve:=func(id string){
 path:="/api/consent/requests/"+id
 call("GET",path,nil,token,"",200)
 nonce:=call("POST",path+"/challenge",map[string]string{},token,"",200)["nonce"].(string)
 proof,e:=domain.ComputeDecisionProof(online,id,nonce,domain.ConsentDecision("approve"));if e!=nil{t.Fatal(e)}
 call("POST",path+"/decision",map[string]string{"decision":"approve","nonce":nonce,"proof":proof},token,"",200)
 }
 state:=strings.Repeat("12",32)
 created:=call("POST","/api/portal/requests",map[string]string{"scope":"login","state":state},"",browser,201);id:=created["id"].(string);path:="/api/portal/requests/"+id
 call("GET",path+"/status",nil,"",strings.Repeat("34",32),404)
 if call("GET",path+"/status",nil,"",browser,200)["scanned"]!=false{t.Fatal("unscanned request marked scanned")}
 call("GET","/api/consent/requests/"+id,nil,token,"",200)
 if call("GET",path+"/status",nil,"",browser,200)["scanned"]!=true{t.Fatal("scan not reported")}
 call("GET","/api/consent/requests/"+id,nil,secondToken,"",403)
 call("POST","/api/consent/requests/"+id+"/challenge",map[string]string{},secondToken,"",403)
 approve(id)
 got:=call("POST",path+"/redeem",map[string]string{"state":state},"",browser,200)
 if len(got["attributes"].(map[string]any))!=0{t.Fatal("login disclosed attributes")}
 subject:=got["subject"].(string)
 call("POST",path+"/redeem",map[string]string{"state":state},"",browser,409)
 state2:=strings.Repeat("56",32)
 profile:=call("POST","/api/portal/requests",map[string]any{"login_request_id":id,"scope":"profile","state":state2,"attributes":[]string{"full_name","email"}},"",browser,201)
 pid:=profile["id"].(string);call("GET","/api/consent/requests/"+pid,nil,secondToken,"",403);approve(pid)
 shared:=call("POST","/api/portal/requests/"+pid+"/redeem",map[string]string{"state":state2},"",browser,200)
 attrs:=shared["attributes"].(map[string]any)
 if shared["subject"]!=subject||len(attrs)!=2||attrs["full_name"]!="Test Resident"||attrs["email"]!="test@example.invalid"{t.Fatal("unexpected scoped disclosure")}
 ch:=call("POST","/api/offline/challenges",map[string]string{"lag_id":lag,"device_id":device},"",browser,200)["challenge"].(string)
 otp,e:=domain.ComputeOCRA(offline,ch);if e!=nil{t.Fatal(e)}
 response:=map[string]string{"lag_id":lag,"device_id":device,"challenge":ch,"code":otp}
 call("POST","/api/offline/verify",response,"",strings.Repeat("78",32),404)
 off:=call("POST","/api/offline/verify",response,"",browser,200)
 if off["verified"]!=true||off["subject"]!=subject{t.Fatal("offline subject mismatch")}
 call("POST","/api/offline/verify",response,"",browser,409)
 browser2:=strings.Repeat("89",32);state3:=strings.Repeat("90",32)
 secondReq:=call("POST","/api/portal/requests",map[string]string{"scope":"login","state":state3},"",browser2,201)
 id2:=secondReq["id"].(string);mobile2:="/api/consent/requests/"+id2
 call("GET",mobile2,nil,secondToken,"",200)
 nonce2:=call("POST",mobile2+"/challenge",map[string]string{},secondToken,"",200)["nonce"].(string)
 proof2,e:=domain.ComputeDecisionProof(secondSign["online_key"].(string),id2,nonce2,domain.DecisionApprove);if e!=nil{t.Fatal(e)}
 call("POST",mobile2+"/decision",map[string]string{"decision":"approve","nonce":nonce2,"proof":proof2},secondToken,"",200)
 other:=call("POST","/api/portal/requests/"+id2+"/redeem",map[string]string{"state":state3},"",browser2,200)
 if other["subject"]==subject{t.Fatal("different identities shared a subject")}
 // A reset empties residents and authentication state while preserving the relying party.
 t.Setenv("DEMO_MODE","true")
 t.Setenv("DEMO_ACCOUNT_RESET_ID",strings.Repeat("a",32))
 if e=initializeDemoDB(context.Background(),sqlDB);e!=nil{t.Fatal(e)}
 for _,table:=range []string{"accounts","devices","sessions","consent_requests","consent_nonces","offline_challenges","portal_subjects","sign_in_codes","audit_logs"}{
 var n int
 if e=sqlDB.QueryRow("SELECT count(*) FROM "+table).Scan(&n);e!=nil||n!=0{t.Fatalf("reset table %s: rows=%d err=%v",table,n,e)}
 }
 var services int
 if e=sqlDB.QueryRow("SELECT count(*) FROM registered_services WHERE id='ekohealth'").Scan(&services);e!=nil||services!=1{t.Fatal("reset removed EkoHealth")}
 call("POST","/api/auth/signup/start",map[string]string{"lag_id":lag,"demo_code":activation},"","",200)
 if e=initializeDemoDB(context.Background(),sqlDB);e!=nil{t.Fatal(e)}
 var remaining int
 if e=sqlDB.QueryRow("SELECT count(*) FROM accounts").Scan(&remaining);e!=nil||remaining!=1{t.Fatal("reset replay deleted new account")}

}
