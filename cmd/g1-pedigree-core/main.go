package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/g1163rt/g1-pedigree/internal/api"
	"github.com/g1163rt/g1-pedigree/internal/store"
	"github.com/g1163rt/g1-pedigree/internal/worm"
	"github.com/g1163rt/g1-pedigree/pkg/crypto"
)

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	return v == "true" || v == "1" || v == "yes"
}

func loadTokens(profile string, demoBootstrap bool) map[string]api.Principal {
	tokens := make(map[string]api.Principal)

	// Production canonical env vars
	if t := os.Getenv("PEDIGREE_ADMIN_TOKEN"); t != "" {
		tokens[t] = api.Principal{ID: "admin", Role: "admin"}
	}
	if t := os.Getenv("PEDIGREE_OPERATOR_TOKEN"); t != "" {
		tokens[t] = api.Principal{ID: "operator1", Role: "operator"}
	}
	if t := os.Getenv("PEDIGREE_AUDITOR_TOKEN"); t != "" {
		tokens[t] = api.Principal{ID: "auditor1", Role: "auditor"}
	}
	if t := os.Getenv("PEDIGREE_PIPELINE_TOKEN"); t != "" {
		tokens[t] = api.Principal{ID: "pipeline-svc", Role: "pipeline"}
	}
	if t := os.Getenv("PEDIGREE_VERIFIER_TOKEN"); t != "" {
		tokens[t] = api.Principal{ID: "verifier-svc", Role: "verifier"}
	}

	// Deterministic demo tokens ONLY when explicitly gated by PROFILE=demo AND ENABLE_DEMO_BOOTSTRAP=true
	if strings.EqualFold(profile, "demo") && demoBootstrap {
		tokens["demo-admin-key"] = api.Principal{ID: "admin", Role: "admin"}
		tokens["demo-operator-key"] = api.Principal{ID: "operator1", Role: "operator"}
		tokens["demo-auditor-key"] = api.Principal{ID: "auditor1", Role: "auditor"}
		tokens["demo-pipeline-key"] = api.Principal{ID: "pipeline-svc", Role: "pipeline"}
		tokens["demo-verifier-key"] = api.Principal{ID: "verifier-svc", Role: "verifier"}
	}
	return tokens
}

func main() {
	listenAddr := flag.String("listen", envOrDefault("PEDIGREE_LISTEN_ADDR", ":8090"), "HTTP listen address")
	dataDir := flag.String("data-dir", envOrDefault("PEDIGREE_DATA_DIR", "./data"), "Data directory for WAL, snapshots, WORM log, and keys")
	keyPath := flag.String("key-path", envOrDefault("PEDIGREE_KEY_PATH", ""), "Path to signing keyring JSON (default: <data-dir>/keyring.json)")
	signerID := flag.String("signer-id", envOrDefault("PEDIGREE_SIGNER_ID", "g1-pedigree-core"), "Registered signer identity")
	verifyMode := flag.String("verify-mode", envOrDefault("PEDIGREE_VERIFY_MODE", "enforce"), "Default verification mode: enforce or audit")
	requireDual := flag.Bool("require-dual", envBool("PEDIGREE_REQUIRE_DUAL"), "Require dual-signed (Ed25519 + ML-DSA-65) artifacts during verification")
	maxDepth := flag.Int("max-depth", 32, "Maximum recursive ancestry chain depth")
	defaultTTLHours := flag.Int("default-ttl-hours", 720, "Default expiry ceiling in hours for all-external derivations")
	healthcheck := flag.Bool("healthcheck", false, "Probe local /healthz and exit 0 if healthy")
	flag.Parse()

	if *healthcheck {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:8090/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}

	if v := os.Getenv("PEDIGREE_MAX_CHAIN_DEPTH"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			*maxDepth = n
		}
	}
	if v := os.Getenv("PEDIGREE_DEFAULT_TTL_HOURS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			*defaultTTLHours = n
		}
	}

	profile := envOrDefault("PROFILE", "core")
	demoBootstrap := envBool("ENABLE_DEMO_BOOTSTRAP")

	kp := *keyPath
	if kp == "" {
		kp = filepath.Join(*dataDir, "keyring.json")
	}
	kr, err := crypto.LoadOrCreateKeyRing(kp, *signerID)
	if err != nil {
		log.Fatalf("init keyring: %v", err)
	}

	st, err := store.OpenWALStore(*dataDir, kr)
	if err != nil {
		log.Fatalf("open WAL store: %v", err)
	}
	defer st.Close()

	wl, err := worm.Open(*dataDir, kr, st.ListSIEMSinks)
	if err != nil {
		log.Fatalf("open WORM evidence log: %v", err)
	}
	defer wl.Close()

	tokens := loadTokens(profile, demoBootstrap)
	if len(tokens) == 0 {
		log.Printf("WARNING: no API tokens configured; set PEDIGREE_ADMIN_TOKEN or enable PROFILE=demo + ENABLE_DEMO_BOOTSTRAP=true")
	}

	srv := api.NewServer(api.Config{
		DefaultExpiryTTL:  time.Duration(*defaultTTLHours) * time.Hour,
		DefaultVerifyMode: *verifyMode,
		RequireDual:       *requireDual,
		MaxChainDepth:     *maxDepth,
		Tokens:            tokens,
		Profile:           profile,
		DemoBootstrap:     demoBootstrap,
	}, st, wl, kr)

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("g1-pedigree-core listening on %s (profile=%s, verify_mode=%s, data_dir=%s)",
			*listenAddr, profile, *verifyMode, *dataDir)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Printf("shutting down g1-pedigree-core...")
	_ = st.Snapshot()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
