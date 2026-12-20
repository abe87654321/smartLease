package security

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forbiddenFloatIdents also catches conversion entry points that can move a
// monetary value through binary floating point without naming the type.
var forbiddenFloatIdents = map[string]struct{}{
	"float32":        {},
	"float64":        {},
	"ParseFloat":     {},
	"ParseFloat32":   {},
	"NewFromFloat":   {},
	"NewFromFloat32": {},
	"NewFromFloat64": {},
	"Float32":        {},
	"Float64":        {},
	"InexactFloat64": {},
}

// SI-1: no floating-point types, literals, or float conversion entry points
// in money-handling packages.
func TestSec_SI01_NoFloatsInMoneyPackages(t *testing.T) {
	root := filepath.Join("..", "..")
	packages := []string{
		"internal/money",
		"internal/region",
		"internal/billing",
		"internal/caps",
		"internal/pricing",
		"internal/contract",
		"internal/tokencontract",
		"internal/reports",
		"internal/sla",
	}
	required := map[string]bool{"internal/money": true}
	violations, err := scanMoneyPackages(root, packages, required)
	if err != nil {
		t.Fatalf("SI-1 scan failed: %v", err)
	}
	for _, v := range violations {
		t.Errorf("SI-1 violation: %s", v)
	}
}

// Meta-test: prove the guard catches both typed usage and the
// ParseFloat/NewFromFloat bypass, and that a clean source passes.
func TestSec_SI01_GuardDetectsFloatPaths(t *testing.T) {
	bad := []byte(`package money
import (
	"strconv"
	"github.com/shopspring/decimal"
)
func f(s string) decimal.Decimal {
	var x float64 = 1.25
	v, _ := strconv.ParseFloat(s, 64)
	_ = x
	return decimal.NewFromFloat(v)
}
`)
	violations, err := scanSourceForFloatUsage("bad.go", bad)
	if err != nil {
		t.Fatalf("scan bad fixture: %v", err)
	}
	if len(violations) < 4 {
		t.Fatalf("expected guard to flag type, literal, ParseFloat and NewFromFloat; got %v", violations)
	}
	joined := strings.Join(violations, "\n")
	for _, want := range []string{"float64", "ParseFloat", "NewFromFloat"} {
		if !strings.Contains(joined, want) {
			t.Errorf("guard missed %q; got %v", want, violations)
		}
	}

	clean := []byte(`package money
// no floating point here
const label = "float64 is not used"
func g() int { return 42 }
`)
	violations, err = scanSourceForFloatUsage("clean.go", clean)
	if err != nil {
		t.Fatalf("scan clean fixture: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("clean fixture flagged: %v", violations)
	}
}

// Meta-test: SI-1 must fail, not pass vacuously, if internal/money is missing.
func TestSec_SI01_GuardFailsWhenRequiredPackageMissing(t *testing.T) {
	root := t.TempDir()
	if _, err := scanMoneyPackages(root, []string{"internal/money"}, map[string]bool{"internal/money": true}); err == nil {
		t.Fatal("scanMoneyPackages succeeded when required internal/money directory is missing")
	}
}

func scanMoneyPackages(root string, packages []string, required map[string]bool) ([]string, error) {
	var violations []string
	for _, pkg := range packages {
		dir := filepath.Join(root, pkg)
		if _, err := os.Stat(dir); err != nil {
			if os.IsNotExist(err) {
				if required[pkg] {
					return nil, fmt.Errorf("required package directory %s is missing", pkg)
				}
				continue
			}
			return nil, fmt.Errorf("stat %s: %w", dir, err)
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			found, err := scanSourceForFloatUsage(path, src)
			if err != nil {
				return err
			}
			violations = append(violations, found...)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", dir, err)
		}
	}
	return violations, nil
}

func scanSourceForFloatUsage(filename string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	var violations []string
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if _, bad := forbiddenFloatIdents[node.Name]; bad {
				violations = append(violations, fmt.Sprintf("%s: forbidden float identifier %s", filename, node.Name))
			}
		case *ast.BasicLit:
			if node.Kind == token.FLOAT {
				violations = append(violations, fmt.Sprintf("%s: forbidden float literal %s", filename, node.Value))
			}
		}
		return true
	})
	return violations, nil
}
