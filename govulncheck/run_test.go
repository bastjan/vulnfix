package govulncheck_test

import (
	"testing"

	"github.com/hamba/vulnfix/govulncheck"
)

func TestRun(t *testing.T) {
	fixes, err := govulncheck.Run(t.Context(), "testdata/run", "./...")
	if err != nil {
		t.Fatal(err)
	}
	if len(fixes) != 1 {
		t.Fatal("expected 1 fix, got", len(fixes))
	}
	fix, ok := fixes["golang.org/x/text"]
	if !ok {
		t.Fatal("expected fix for golang.org/x/text, got none")
	}
	if fix.Version == "" {
		t.Fatal("expected non-empty version for golang.org/x/text")
	}
}
