package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/g1163rt/g1-pedigree/pkg/crypto"
	"github.com/g1163rt/g1-pedigree/pkg/pipeline"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "G1 Pedigree %s (dual-signed: Ed25519 + ML-DSA-65 FIPS 204)\n", pipeline.Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "attest":
		return runAttest(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outKey := fs.String("out", "pedigree-keys.json", "output path for Ed25519 + ML-DSA-65 signing key file")
	outPub := fs.String("pub", "pedigree-pub.json", "output path for public key verification bundle")
	signerID := fs.String("signer-id", "g1-pedigree-pipeline", "signer identifier")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	kr, err := crypto.LoadOrCreateKeyRing(*outKey, *signerID)
	if err != nil {
		fmt.Fprintf(stderr, "keygen error: %v\n", err)
		return 1
	}
	if err := pipeline.SavePublicBundle(kr, *outPub); err != nil {
		fmt.Fprintf(stderr, "save public bundle: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Generated dual-signed keypair (Ed25519 + ML-DSA-65 FIPS 204)\n  private: %s\n  public:  %s\n", *outKey, *outPub)
	return 0
}

func runAttest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", "pedigree-manifest.json", "path to pedigree-manifest.json")
	keyPath := fs.String("key", "", "path to dual signing key file (omit or use --unsigned-summary-only for unsigned mode)")
	outPath := fs.String("out", "pedigree-record.dsse.json", "output path for dual-signed derivation record")
	summaryOut := fs.String("summary-out", "", "optional output path for plain-language Markdown summary")
	unsignedOnly := fs.Bool("unsigned-summary-only", false, "emit plain-language summary only without signing a derivation record")
	failOn := fs.String("fail-on", "none", "gate condition: none, unpapered, or revoked (exit 3 on breach)")
	revPath := fs.String("revocations", "", "optional path to revocations JSON file")
	repo := fs.String("repo", "", "repository name (e.g. owner/repo)")
	commit := fs.String("commit", "", "commit SHA")
	runID := fs.String("run-id", "", "CI run ID")
	runURL := fs.String("run-url", "", "CI run URL")
	human := fs.String("human", "", "standing human/actor name")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var kr *crypto.KeyRing
	if !*unsignedOnly && strings.TrimSpace(*keyPath) != "" {
		var err error
		kr, err = crypto.LoadOrCreateKeyRing(*keyPath, "g1-pedigree-pipeline")
		if err != nil {
			fmt.Fprintf(stderr, "load signing key: %v\n", err)
			return 1
		}
	}

	res, err := pipeline.Attest(pipeline.AttestOptions{
		ManifestPath:        *manifestPath,
		RevocationsPath:     *revPath,
		KeyRing:             kr,
		UnsignedSummaryOnly: *unsignedOnly || kr == nil,
		FailOn:              *failOn,
		RunContext: pipeline.RunContext{
			Repo:   *repo,
			Commit: *commit,
			RunID:  *runID,
			RunURL: *runURL,
			Human:  *human,
		},
		Now: time.Now().UTC(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "attest error: %v\n", err)
		return 1
	}

	if *summaryOut != "" {
		if dir := filepath.Dir(*summaryOut); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		_ = os.WriteFile(*summaryOut, []byte(res.Summary), 0o644)
	}
	fmt.Fprint(stdout, res.Summary)

	if res.GateBreach {
		fmt.Fprintf(stderr, "%s\n", res.GateReason)
		return 3
	}

	if !res.Signed {
		fmt.Fprintln(stderr, "Notice: unsigned summary-only mode — no dual-signed derivation record was produced (provide --key to sign).")
		return 0
	}

	envBytes, err := json.MarshalIndent(res.Envelope, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal record: %v\n", err)
		return 1
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	if err := os.WriteFile(*outPath, envBytes, 0o644); err != nil {
		fmt.Fprintf(stderr, "write record %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Fprintf(stdout, "\nDual-signed derivation record written to %s (sha256: %s)\n", *outPath, res.PayloadSHA256)
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	recordPath := fs.String("record", "", "path to dual-signed derivation record DSSE file (required)")
	pubPath := fs.String("pub", "", "path to public key verification bundle (required)")
	revPath := fs.String("revocations", "", "optional path to revocations JSON file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *recordPath == "" || *pubPath == "" {
		fmt.Fprintln(stderr, "verify requires --record <file> and --pub <pubfile>")
		return 2
	}
	rep, err := pipeline.VerifyRecord(*recordPath, *pubPath, *revPath)
	if err != nil {
		fmt.Fprintf(stderr, "verify error: %v\n", err)
		return 1
	}
	if !rep.Valid {
		fmt.Fprintf(stdout, "VERIFICATION FAILED: %s\n  Basis:  %s\n  Reason: %s\n", *recordPath, rep.SignatureBasis, rep.VerifyError)
		return 1
	}
	fmt.Fprintf(stdout, "VERIFIED GENUINE: %s\n  Record ID: %s\n  Basis:     %s\n  Human:     %s\n  SHA-256:   %s\n",
		*recordPath, rep.RecordID, rep.SignatureBasis, rep.Human, rep.PayloadSHA256)
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `G1 Pedigree %s — Dual-Signed Derivation & Lineage Attestation CLI (Apache 2.0)

Usage:
  pedigree <command> [flags]

Commands:
  attest   Attest a pedigree-manifest.json (dual-signed Ed25519 + ML-DSA-65, or --unsigned-summary-only)
  verify   Verify dual signatures and check transitive source revocation chains
  keygen   Generate an Ed25519 + ML-DSA-65 (FIPS 204) signing keypair and public bundle
  version  Print version information
`, pipeline.Version)
}
