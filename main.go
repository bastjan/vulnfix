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
	"github.com/hamba/vulnfix/report"
)

func main() {
	os.Exit(realMain())
}

func realMain() int {
	dir := flag.String("C", ".", "change to `dir` before running vulnfix")
	inFile := flag.String("f", "", "read Go vulnerability report from `file`. Use '-' for stdin. If unset the command runs govulncheck")
	outFile := flag.String("o", "", "write CVE report to `file`")
	flag.Parse()
	if *inFile == "" && flag.NArg() < 1 {
		_, _ = fmt.Fprintf(os.Stderr, "vulnfix: want package pattern or -f <file>\n")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var fixes map[string]govulncheck.Fix
	var err error
	if *inFile != "" {
		var f *os.File
		if *inFile == "-" {
			f = os.Stdin
		} else {
			f, err = os.Open(*inFile)
			if err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
				return 7
			}
			defer f.Close()
		}
		fixes, err = govulncheck.Parse(f)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
			return 1
		}
	} else {
		fixes, err = govulncheck.Run(ctx, *dir, flag.Arg(0))
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
			return 1
		}
	}

	var f *os.File
	if *outFile != "" && *outFile != "-" {
		f, err = os.Create(*outFile)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
			return 1
		}
		defer func() { _ = f.Close() }()
	}

	if len(fixes) == 0 {
		if f != nil {
			_, _ = f.WriteString("# Vulnerability Report\n\nNo vulnerabilities found.\n")
		}

		_, _ = fmt.Fprintln(os.Stdout, "vulnfix: no fixable vulnerabilities found")
		return 0
	}

	versions := make(map[string]string, len(fixes))
	for mod, fix := range fixes {
		versions[mod] = fix.Version
	}
	if err = modfix.Apply(ctx, *dir, versions); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "vulnfix: %v\n", err)
		return 1
	}

	if f != nil {
		report.Write(f, fixes)
	}
	return 0
}
