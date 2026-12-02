package main

import (
	"context"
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

	idClient := identiko.NewClient(os.Getenv("IDENTIKO_API_URL"), os.Getenv("IDENTIKO_API_KEY"))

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
