package main

import (
	"context"
 "embed"
 "io/fs"
 "fmt"
 "net/url"
 "github.com/Antoinejr/hackathon-backend/internal/domain"
	"crypto/rand"
	"database/sql"
	"errors"
 "encoding/json"
 "encoding/hex"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/api"
	"github.com/Antoinejr/hackathon-backend/internal/db"
	"github.com/Antoinejr/hackathon-backend/internal/identiko"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/joho/godotenv"
)

// Compile-time checks ensuring concrete implementations satisfy API interfaces.
var _ api.Store = (*db.SQLStore)(nil)
var _ api.PortalStore = (*db.SQLStore)(nil)
var _ api.IdentityVerifier = (*identiko.Client)(nil)

func main() {
	// Load .env if present; ignore missing file so process-level env vars work in containers/prod.
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("load .env: %v", err)
	}

	// NOTE: Required/optional environment variables:
	// - PORT: HTTP listen port (default: 9090)
	// - DATABASE_URL: PostgreSQL connection string passed to sql.Open("pgx", dsn)
	// - AUTH_HOST: Optional HTTPS hostname used when generating QR approval links
	// - IDENTIKO_API_URL: Identiko sandbox base URL for server-side operator identity verification
	// - IDENTIKO_API_KEY: Identiko sandbox X-API-Key header (backend-only secret; never expose to frontend)
	// - DEVICE_KEY_ENCRYPTION_KEY: 32-byte server key for encrypting device keys at rest

	port := int16(9090)
	if rawPort := os.Getenv("PORT"); rawPort != "" {
		parsed, err := strconv.ParseInt(rawPort, 10, 16)
		if err != nil || parsed <= 0 {
			log.Fatalf("invalid PORT %q", rawPort)
		}
		port = int16(parsed)
	}

	var store api.Store
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		sqlDB, err := sql.Open("pgx", dsn)
		if err != nil {
			log.Fatalf("open database: %v", err)
		}
		defer sqlDB.Close()

		sqlDB.SetMaxOpenConns(25)
		sqlDB.SetMaxIdleConns(5)
		sqlDB.SetConnMaxLifetime(30 * time.Minute)

		pingCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := sqlDB.PingContext(pingCtx); err != nil {
			log.Fatalf("ping database: %v", err)
		}

		if err := initializeDemoDB(context.Background(),sqlDB); err != nil { log.Fatalf("initialize database: %v",err) }
 store = db.NewSQLStore(sqlDB)
	} else {
		log.Println("WARNING: DATABASE_URL not set; API endpoints will return 503 until configured")
	}

	cfg := api.DefaultConfig()
	cfg.AuthHost = os.Getenv("AUTH_HOST")
 cfg.DemoMode = os.Getenv("DEMO_MODE") == "true"
 if cfg.DemoMode {
 if err := json.Unmarshal([]byte(os.Getenv("DEMO_ACTIVATION_CODES")), &cfg.DemoCodes); err != nil || len(cfg.DemoCodes)==0 { log.Fatal("DEMO_ACTIVATION_CODES must map authorised LagIDs to private 64-hex codes") }
 for _, code := range cfg.DemoCodes { if b, err := hex.DecodeString(code); err != nil || len(b)!=32 { log.Fatal("Invalid demo activation code") } }
 }

	if os.Getenv("IDENTIKO_API_KEY")=="" || os.Getenv("IDENTIKO_API_URL")=="" { log.Fatal("LagID API configuration required") }
 idClient := identiko.NewClient(os.Getenv("IDENTIKO_API_URL"), os.Getenv("IDENTIKO_API_KEY"))
 if cfg.DemoMode {
   for id := range cfg.DemoCodes {
     ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
     account, err := idClient.LookupByLagID(ctx,id)
     cancel()
     if err != nil || account == nil || !account.VerificationStatus { log.Fatal("Authorised demo identity could not be verified by the live LagID registry") }
   }
   log.Println("Live LagID registry verified all authorised demo identities")
 }

	srvAPI := api.Api{
		Store:            store,
		IdentityVerifier: idClient,
		SignInLimiter:    api.NewMemoryRateLimiter(10, time.Minute),
		OfflineLimiter:   api.NewMemoryRateLimiter(15, time.Minute),
 PortalLimiter: api.NewMemoryRateLimiter(240,time.Minute),
		Clock:            time.Now,
		Rand:             rand.Reader,
		Config:           cfg,
	}

	s := srvAPI.Server(port)
	log.Printf("listening on %s", s.Addr)
	if err := s.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

//go:embed migrations/*.sql
 var migrationFiles embed.FS

 func initializeDemoDB(ctx context.Context,db *sql.DB) error {
 ctx,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 tx,e:=db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
 if _,e=tx.ExecContext(ctx,"SELECT pg_advisory_xact_lock(40212026)");e!=nil{return e}
 if _,e=tx.ExecContext(ctx,"CREATE TABLE IF NOT EXISTS lagidauth_schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())");e!=nil{return e}
 files,e:=fs.Glob(migrationFiles,"migrations/*.sql");if e!=nil{return e}
 for _,name:=range files{
 var done bool;if e=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM lagidauth_schema_migrations WHERE name=$1)",name).Scan(&done);e!=nil{return e};if done{continue}
 data,e:=migrationFiles.ReadFile(name);if e!=nil{return e}
 if _,e=tx.ExecContext(ctx,string(data));e!=nil{return fmt.Errorf("migration %s: %w",name,e)}
 if _,e=tx.ExecContext(ctx,"INSERT INTO lagidauth_schema_migrations(name) VALUES($1)",name);e!=nil{return e}
 }
 secret,callback:=os.Getenv("EKOHEALTH_SERVICE_SECRET"),os.Getenv("EKOHEALTH_CALLBACK_URL")
 if secret!=""||callback!=""{
 u,e:=url.Parse(callback);if e!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.Path!="/callback"||u.RawQuery!=""||u.Fragment!=""||!domain.IsLowerHex(secret,64){return fmt.Errorf("invalid EkoHealth service configuration")}
 _,e=tx.ExecContext(ctx,"INSERT INTO registered_services(id,name,default_purpose,callback_url,allowed_scopes_json,secret_hash) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,callback_url=EXCLUDED.callback_url,allowed_scopes_json=EXCLUDED.allowed_scopes_json,secret_hash=EXCLUDED.secret_hash","ekohealth","EkoHealth","Patient registration",callback,`["login","profile"]`,domain.HashSHA256Hex(secret));if e!=nil{return e}
 }
 if request:=os.Getenv("DEMO_ACCOUNT_RESET_ID");request!="" {
  if os.Getenv("DEMO_MODE")!="true" || !domain.IsLowerHex(request,32) {return fmt.Errorf("account reset requires demo mode and a unique 32-hex request ID")}
  if e=resetDemoAccounts(ctx,tx,request);e!=nil{return e}
 }
 return tx.Commit()
 }

// resetDemoAccounts runs inside the startup migration transaction under its advisory lock.
// The request ledger makes a restart or redeploy with the same ID harmless.
func resetDemoAccounts(ctx context.Context,tx *sql.Tx,request string)error{
 name:="demo-account-reset:"+request
 var done bool
 if e:=tx.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM lagidauth_schema_migrations WHERE name=$1)",name).Scan(&done);e!=nil{return e}
 if done{return nil}
 var before int64
 if e:=tx.QueryRowContext(ctx,"SELECT count(*) FROM accounts").Scan(&before);e!=nil{return e}
 // Explicit tables only; never truncate registered services or migration metadata.
 // Account-related audit events and unassigned QR requests are also removed.
 if _,e:=tx.ExecContext(ctx,"TRUNCATE TABLE consent_nonces, consent_requests, offline_challenges, sessions, sign_in_codes, portal_subjects, audit_logs, devices, accounts");e!=nil{return fmt.Errorf("demo account reset: %w",e)}
 var remaining int64
 if e:=tx.QueryRowContext(ctx,"SELECT count(*) FROM accounts").Scan(&remaining);e!=nil{return e}
 if remaining!=0{return fmt.Errorf("demo account reset did not empty accounts")}
 if _,e:=tx.ExecContext(ctx,"INSERT INTO lagidauth_schema_migrations(name) VALUES($1)",name);e!=nil{return e}
 log.Printf("[DEMO] account reset transaction prepared accounts_removed=%d accounts_remaining=%d",before,remaining)
 return nil
}

