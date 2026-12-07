package modfix

import (
	"context"
	"reflect"
	"testing"
)

func TestOrderedModules(t *testing.T) {
	fixes := map[string]string{
		"example.com/app":    "v1.0.0",
		"example.com/lib":    "v1.0.0",
		"example.com/other":  "v1.0.0",
		"example.com/shared": "v1.0.0",
	}
	graph := "example.com/app@v1.0.0 example.com/lib@v1.0.0\n" +
		"example.com/lib@v1.0.0 example.com/shared@v1.0.0\n" +
		"example.com/other@v1.0.0 example.com/shared@v1.0.0\n"

	got := orderedModulesFromGraph(fixes, graph)
	want := []string{
		"example.com/shared",
		"example.com/lib",
		"example.com/app",
		"example.com/other",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("orderedModulesFromGraph() = %v, want %v", got, want)
	}
}

func TestOrderedModulesWithoutGraph(t *testing.T) {
	got, err := orderedModules(context.Background(), t.TempDir(), map[string]string{
		"example.com/z": "v1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com/z"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("orderedModules() = %v, want %v", got, want)
	}
}
