package main

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestNextVersion(t *testing.T) {
	cases := []struct{ previous, bump, want string }{
		{"", "patch", "0.1.0"},
		{"", "major", "0.1.0"},
		{"v0.1.0", "patch", "0.1.1"},
		{"v0.1.4", "minor", "0.2.0"},
		{"v0.9.3", "major", "1.0.0"},
	}
	for _, c := range cases {
		got, err := nextVersion(c.previous, c.bump)
		if err != nil || got != c.want {
			t.Errorf("nextVersion(%q, %q) = %q, %v; want %q", c.previous, c.bump, got, err, c.want)
		}
	}
	if _, err := nextVersion("v0.1.0", "huge"); err == nil {
		t.Error("an unknown bump must be refused")
	}
}

func TestLatestTagComparesNumbersAndIgnoresOtherTags(t *testing.T) {
	tags := []string{"v0.9.0", "v0.10.0", "v0.2.11", "backup/main", "v1.0", "v1.0.0-rc1", "release"}
	if got := latestTag(tags); got != "v0.10.0" {
		t.Fatalf("latestTag = %q, want v0.10.0", got)
	}
	if got := latestTag([]string{"backup/main"}); got != "" {
		t.Fatalf("latestTag without releases = %q, want none", got)
	}
}

var dirs = map[string][]string{
	"ingestor": {"internal/platform", "internal/platform/kafka", "internal/ingestor", "cmd/ingestor"},
	"detector": {"internal/platform", "internal/platform/kafka", "internal/detector", "cmd/detector"},
	"api":      {"api", "internal/api", "internal/platform", "cmd/api"},
	"migrate":  {"internal/platform", "migrations", "cmd/migrate"},
}

func TestChanged(t *testing.T) {
	cases := []struct {
		name      string
		files     []string
		component string
		want      bool
	}{
		{"own package", []string{"internal/detector/state.go"}, "detector", true},
		{"another service", []string{"internal/detector/state.go"}, "ingestor", false},
		{"shared package", []string{"internal/platform/kafka/consumer.go"}, "ingestor", true},
		{"test files do not change the image", []string{"internal/detector/state_test.go"}, "detector", false},
		{"only the package's own directory, not subdirectories", []string{"api/typescript/schema.d.ts"}, "api", false},
		{"embedded file in the package directory", []string{"api/openapi.gen.yaml"}, "api", true},
		{"embedded migrations", []string{"migrations/00009_new.sql"}, "migrate", true},
		{"go.sum rebuilds every Go image", []string{"go.sum"}, "ingestor", true},
		{"the Dockerfile rebuilds every Go image", []string{"deploy/Dockerfile"}, "migrate", true},
		{"docs change nothing", []string{"README.md", "docs/api.md"}, "api", false},
		{"keycloak by its folder", []string{"deploy/keycloak/Dockerfile"}, "keycloak", true},
		{"keycloak ignores Go changes", []string{"go.sum", "internal/api/app.go"}, "keycloak", false},
		{"the chart's realm file is not in the image", []string{"deploy/helm/bgp/files/realm-bgp.json"}, "keycloak", false},
		{"first release: everything", nil, "detector", true},
	}
	for _, c := range cases {
		if got := changed(c.component, c.files, dirs); got != c.want {
			t.Errorf("%s: changed(%s) = %v, want %v", c.name, c.component, got, c.want)
		}
	}
}

func TestMakePlanCarriesUnchangedVersions(t *testing.T) {
	carried := map[string]string{"ingestor": "0.1.0", "detector": "0.1.1", "api": "0.1.0", "migrate": "0.1.0", "keycloak": "0.1.0"}
	p := makePlan("0.1.2", "0.1.1", []string{"internal/ingestor/service.go"}, dirs, carried)
	got := map[string]Component{}
	for _, c := range p.Components {
		got[c.Name] = c
	}
	if c := got["ingestor"]; c.Version != "0.1.2" || !c.Changed {
		t.Errorf("ingestor = %+v, want 0.1.2 changed", c)
	}
	if c := got["detector"]; c.Version != "0.1.1" || c.Changed {
		t.Errorf("detector = %+v, want 0.1.1 unchanged", c)
	}
	// Not in the previous release (normalizer has no carried version): new, so built.
	if c := got["normalizer"]; c.Version != "0.1.2" || !c.Changed {
		t.Errorf("normalizer = %+v, want 0.1.2 changed", c)
	}
	if len(p.Components) != len(goComponents)+1 {
		t.Errorf("%d components, want %d", len(p.Components), len(goComponents)+1)
	}
}

func TestSetImageTagsKeepsCommentsAndOtherValues(t *testing.T) {
	data, err := os.ReadFile("../../deploy/helm/bgp/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tags := map[string]string{"ingestor": "0.1.2", "detector": "0.1.1", "keycloak": "0.1.0"}
	out, err := setImageTags(data, tags)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "# Production-shaped defaults.") {
		t.Error("comments were lost")
	}
	var before, after map[string]any
	if err := yaml.Unmarshal(data, &before); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(out, &after); err != nil {
		t.Fatal(err)
	}
	gotTags := after["image"].(map[string]any)["tags"].(map[string]any)
	for name, v := range tags {
		if gotTags[name] != v {
			t.Errorf("image.tags.%s = %v, want %s", name, gotTags[name], v)
		}
	}
	// Everything except image.tags is unchanged.
	delete(before["image"].(map[string]any), "tags")
	delete(after["image"].(map[string]any), "tags")
	b, _ := yaml.Marshal(before)
	a, _ := yaml.Marshal(after)
	if string(a) != string(b) {
		t.Error("values other than image.tags changed")
	}
}
