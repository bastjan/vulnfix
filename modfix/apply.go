// Package modfix upgrades vulnerable Go module dependencies to their
// minimum fixed versions using the go toolchain.
package modfix

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/hamba/vulnfix/govulncheck"
)

// Apply upgrades the modules in fixes to their fixed versions in dir.
// fixes maps module path to the minimum fixed version.
// Modules are upgraded dependency-first (depth-first) according to the current module graph.
func Apply(ctx context.Context, dir string, fixes map[string]string) error {
	modules, err := orderedModules(ctx, dir, fixes)
	if err != nil {
		return err
	}

	for _, mod := range modules {
		ver := fixes[mod]
		arg := moduleArg(mod, ver)
		if err := runIn(ctx, dir, "go", "get", arg); err != nil {
			return fmt.Errorf("go get %s: %w", arg, err)
		}
	}

	if err := runIn(ctx, dir, "go", "mod", "tidy"); err != nil {
		return fmt.Errorf("go mod tidy: %w", err)
	}
	return nil
}

func orderedModules(ctx context.Context, dir string, fixes map[string]string) ([]string, error) {
	modules := make([]string, 0, len(fixes))
	for mod := range fixes {
		modules = append(modules, mod)
	}
	sort.Strings(modules)
	if len(modules) < 2 {
		return modules, nil
	}

	cmd := exec.CommandContext(ctx, "go", "mod", "graph")
	cmd.Dir = dir
	graph, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go mod graph: %w", err)
	}
	return orderedModulesFromGraph(fixes, string(graph)), nil
}

func orderedModulesFromGraph(fixes map[string]string, graph string) []string {
	modules := make([]string, 0, len(fixes))
	fixed := make(map[string]bool, len(fixes))
	for mod := range fixes {
		modules = append(modules, mod)
		fixed[mod] = true
	}
	sort.Strings(modules)
	dependencies := make(map[string][]string, len(modules))
	for _, line := range strings.Split(graph, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		module, dependency := modulePath(fields[0]), modulePath(fields[1])
		if fixed[module] && fixed[dependency] && module != dependency {
			dependencies[module] = append(dependencies[module], dependency)
		}
	}
	for mod := range dependencies {
		sort.Strings(dependencies[mod])
	}

	ordered := make([]string, 0, len(modules))
	visited := make(map[string]bool, len(modules))
	var visit func(string)
	visit = func(mod string) {
		if visited[mod] {
			return
		}
		visited[mod] = true
		for _, dependency := range dependencies[mod] {
			visit(dependency)
		}
		ordered = append(ordered, mod)
	}
	for _, mod := range modules {
		visit(mod)
	}
	return ordered
}

func modulePath(moduleVersion string) string {
	if i := strings.LastIndexByte(moduleVersion, '@'); i >= 0 {
		return moduleVersion[:i]
	}
	return moduleVersion
}

func moduleArg(mod, ver string) string {
	switch mod {
	case govulncheck.GoStdModulePath:
		// ver is "go1.22.3"; "go get go@1.22.3" updates the go directive in go.mod.
		return "go@" + strings.TrimPrefix(ver, "v")
	case govulncheck.GoToolchainPath:
		// ver is "go1.23.0"; "go get toolchain@go1.23.0" updates the toolchain directive.
		return "toolchain@go" + strings.TrimPrefix(ver, "v")
	default:
		return mod + "@" + ver
	}
}

func runIn(ctx context.Context, dir, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
