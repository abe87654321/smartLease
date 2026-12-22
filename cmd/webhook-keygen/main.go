// Command webhook-keygen generates an explicit DEV-ONLY local webhook
// signing-secret key file for WEBHOOK_SECRET_KEY_FILE. Production must use a
// KMS/HSM key provider instead (docs/AUDIT-M4-M5-INFRA.md M5).
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ql/compute-lease/internal/secretenc"
)

func main() {
	out := flag.String("out", "", "output key file path (created with mode 0600, must not exist)")
	id := flag.String("id", "whk-dev", "key id (letters, digits, '.', '_' or '-')")
	version := flag.Int("version", 1, "key version (>= 1)")
	flag.Parse()
	if strings.TrimSpace(*out) == "" {
		fmt.Fprintln(os.Stderr, "webhook-keygen: -out is required")
		os.Exit(2)
	}
	keyID, err := secretenc.GenerateLocalKeyFile(*out, *id, *version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "webhook-keygen:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote dev-only webhook key file %s (key %s)\n", *out, keyID)
}
