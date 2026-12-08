// Package main implements the vulnfix command.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/hamba/vulnfix/govulncheck"
	"github.com/hamba/vulnfix/modfix"
)

func main() {
	os.Exit(realMain())
}

func realMain() int {
	dir := flag.String("C", ".", "change to `dir` before running vulnfix")
	inFile := flag.String("f", "", "read Go vulnerability report from `file`. Use '-' for stdin. If unset the command runs govulncheck")
	count := flag.Int("c", 10, "maximum number of attempts to apply fixes until no more changes are made. -f sets this to 1")
	flag.Parse()

	if *inFile != "" {
		*count = 1
	}
	if *inFile == "" && flag.NArg() < 1 {
		_, _ = fmt.Fprintf(os.Stderr, "vulnfix: want package pattern or -f <file>\n")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var fixLookup fixLookupFunc
	if *inFile != "" {
		var f *os.File
		if *inFile == "-" {
			f = os.Stdin
		} else {
			f, err := os.Open(*inFile)
			if err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
				return 7
			}
			defer f.Close()
		}
		fixLookup = func() (map[string]govulncheck.Fix, error) {
			return govulncheck.Parse(f)
		}
	} else {
		fixLookup = func() (map[string]govulncheck.Fix, error) {
			return govulncheck.Run(ctx, *dir, flag.Arg(0))
		}
	}

	for i := range *count {
		fmt.Fprintf(os.Stderr, "Running %d/%d ...\n", i+1, *count)
		changes, err := attempt(ctx, *dir, fixLookup)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
			return 1
		}
		if !changes {
			_, _ = fmt.Fprintln(os.Stdout, "vulnfix: no fixable vulnerabilities found")
			break
		}
	}

	return 0
}

type fixLookupFunc func() (map[string]govulncheck.Fix, error)

func attempt(ctx context.Context, dir string, getFixes fixLookupFunc) (changed bool, err error) {
	fixes, err := getFixes()
	if err != nil {
		return false, err
	}
	if len(fixes) == 0 {
		return false, nil
	}
	versions := make(map[string]string, len(fixes))
	for mod, fix := range fixes {
		versions[mod] = fix.Version
	}
	return true, modfix.Apply(ctx, dir, versions)
}
