// Command releaseplan works out a release: the next version, which components
// changed since the previous release, and the version every component's image has
// in it. Only changed components are rebuilt; the others keep the version of the
// release in which they last changed. The Release workflow runs it, and it can be
// run locally to preview a release:
//
//	go run ./cmd/releaseplan -bump patch
//
// With -previous-components it reads the previous release's components.json; with
// -values it writes every component's tag into the chart's values file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// goComponents are built from deploy/Dockerfile, one program each; keycloak is
// built from deploy/keycloak/.
var goComponents = []string{"ingestor", "normalizer", "detector", "correlator", "api", "refdata", "migrate"}

const keycloak = "keycloak"

// sharedFiles change every Go component's image.
var sharedFiles = []string{"go.mod", "go.sum", "deploy/Dockerfile"}

// Component is one image in a release.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Changed bool   `json:"changed"`
}

// Plan is a release: its version, the previous one, and every component.
type Plan struct {
	Version    string      `json:"version"`
	Previous   string      `json:"previous,omitempty"`
	Components []Component `json:"components"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "releaseplan:", err)
		os.Exit(1)
	}
}

func run() error {
	bump := flag.String("bump", "patch", "patch, minor or major")
	previousComponents := flag.String("previous-components", "", "the previous release's components.json")
	out := flag.String("out", "", "write the plan as JSON to this file")
	notes := flag.String("notes", "", "write the component table (Markdown) to this file")
	values := flag.String("values", "", "write every component's tag into this chart values file")
	flag.Parse()

	tags, err := git("tag", "--list", "v*")
	if err != nil {
		return err
	}
	previous := latestTag(strings.Fields(tags))
	version, err := nextVersion(previous, *bump)
	if err != nil {
		return err
	}

	var changedFiles []string
	carried := map[string]string{}
	if previous != "" {
		// Renames count as a deletion and an addition, so a file moved out of a
		// component's directory still marks it changed.
		diff, err := git("diff", "--name-only", "--no-renames", previous, "HEAD")
		if err != nil {
			return err
		}
		changedFiles = strings.Fields(diff)
		if *previousComponents == "" {
			return fmt.Errorf("previous release %s exists: -previous-components is required", previous)
		}
		if carried, err = readComponents(*previousComponents); err != nil {
			return err
		}
	}
	dirs, err := packageDirs()
	if err != nil {
		return err
	}
	plan := makePlan(version, strings.TrimPrefix(previous, "v"), changedFiles, dirs, carried)

	if *out != "" {
		data, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil { //nolint:gosec // release tool: paths come from its own flags
			return err
		}
	}
	if *notes != "" {
		if err := os.WriteFile(*notes, []byte(table(plan)), 0o644); err != nil { //nolint:gosec // release tool: paths come from its own flags
			return err
		}
	}
	if *values != "" {
		data, err := os.ReadFile(*values) //nolint:gosec // release tool: paths come from its own flags
		if err != nil {
			return err
		}
		updated, err := setImageTags(data, plan.tags())
		if err != nil {
			return fmt.Errorf("%s: %w", *values, err)
		}
		if err := os.WriteFile(*values, updated, 0o644); err != nil { //nolint:gosec // release tool: paths come from its own flags
			return err
		}
	}
	fmt.Print(table(plan))
	return nil
}

// latestTag returns the highest vX.Y.Z tag, or "" if there is none.
func latestTag(tags []string) string {
	best, bestV := "", [3]int{-1, -1, -1}
	for _, t := range tags {
		v, ok := parseVersion(t)
		if !ok {
			continue
		}
		if v[0] > bestV[0] || v[0] == bestV[0] && (v[1] > bestV[1] || v[1] == bestV[1] && v[2] > bestV[2]) {
			best, bestV = t, v
		}
	}
	return best
}

func parseVersion(tag string) ([3]int, bool) {
	var v [3]int
	parts := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if !strings.HasPrefix(tag, "v") || len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strconv.Itoa(n) != p {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// nextVersion bumps the previous tag; the first release is 0.1.0.
func nextVersion(previous, bump string) (string, error) {
	if bump != "patch" && bump != "minor" && bump != "major" {
		return "", fmt.Errorf("bump must be patch, minor or major, not %q", bump)
	}
	if previous == "" {
		return "0.1.0", nil
	}
	v, ok := parseVersion(previous)
	if !ok {
		return "", fmt.Errorf("invalid previous tag %q", previous)
	}
	switch bump {
	case "major":
		v = [3]int{v[0] + 1, 0, 0}
	case "minor":
		v = [3]int{v[0], v[1] + 1, 0}
	default:
		v[2]++
	}
	return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]), nil
}

// changed reports whether component's image differs: a non-test file directly in
// one of its package directories changed, or a file every Go image is built from.
// Without a previous release (changedFiles nil) everything is new.
func changed(component string, changedFiles []string, dirs map[string][]string) bool {
	if changedFiles == nil {
		return true
	}
	for _, f := range changedFiles {
		if component == keycloak {
			if strings.HasPrefix(f, "deploy/keycloak/") {
				return true
			}
			continue
		}
		for _, s := range sharedFiles {
			if f == s {
				return true
			}
		}
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, d := range dirs[component] {
			if path.Dir(f) == d {
				return true
			}
		}
	}
	return false
}

func makePlan(version, previous string, changedFiles []string, dirs map[string][]string, carried map[string]string) Plan {
	p := Plan{Version: version, Previous: previous}
	for _, name := range append(append([]string{}, goComponents...), keycloak) {
		c := Component{Name: name, Version: carried[name]}
		if c.Version == "" || changed(name, changedFiles, dirs) {
			c.Version, c.Changed = version, true
		}
		p.Components = append(p.Components, c)
	}
	return p
}

func (p Plan) tags() map[string]string {
	t := map[string]string{}
	for _, c := range p.Components {
		t[c.Name] = c.Version
	}
	return t
}

// table is the release notes' component list.
func table(p Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "| Component | Image | Version |\n|---|---|---|\n")
	for _, c := range p.Components {
		state := "unchanged"
		if c.Changed {
			state = "**changed**"
		}
		fmt.Fprintf(&b, "| %s | `ghcr.io/dinesh-man/bgp-%s:%s` | %s (%s) |\n", c.Name, c.Name, c.Version, c.Version, state)
	}
	return b.String()
}

func readComponents(file string) (map[string]string, error) {
	data, err := os.ReadFile(file) //nolint:gosec // release tool: paths come from its own flags
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	versions := map[string]string{}
	for _, c := range p.Components {
		versions[c.Name] = c.Version
	}
	return versions, nil
}

// setImageTags sets image.tags.<component> in a chart values file, keeping its
// comments.
func setImageTags(data []byte, tags map[string]string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("empty document")
	}
	tagsNode := lookup(lookup(doc.Content[0], "image"), "tags")
	if tagsNode == nil || tagsNode.Kind != yaml.MappingNode {
		return nil, errors.New("image.tags not found")
	}
	names := make([]string, 0, len(tags))
	for n := range tags {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if v := lookup(tagsNode, name); v != nil {
			v.Value, v.Tag, v.Style = tags[name], "!!str", yaml.DoubleQuotedStyle
			continue
		}
		tagsNode.Content = append(tagsNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: name},
			&yaml.Node{Kind: yaml.ScalarNode, Value: tags[name], Tag: "!!str", Style: yaml.DoubleQuotedStyle})
	}
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	return []byte(b.String()), enc.Close()
}

func lookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// packageDirs lists, per Go component, the repository directories of its packages.
func packageDirs() (map[string][]string, error) {
	root, err := goCmd("list", "-m", "-f", "{{.Dir}}")
	if err != nil {
		return nil, err
	}
	root = strings.TrimSpace(root)
	dirs := map[string][]string{}
	for _, c := range goComponents {
		list, err := goCmd("list", "-deps", "-f", "{{if not .Standard}}{{.Dir}}{{end}}", "./cmd/"+c)
		if err != nil {
			return nil, err
		}
		for _, d := range strings.Fields(list) {
			rel, err := filepath.Rel(root, d)
			if err != nil || strings.HasPrefix(rel, "..") {
				continue // a dependency outside the module: covered by go.mod and go.sum
			}
			dirs[c] = append(dirs[c], filepath.ToSlash(rel))
		}
	}
	return dirs, nil
}

func git(args ...string) (string, error) { return command("git", args...) }

func goCmd(args ...string) (string, error) { return command("go", args...) }

func command(name string, args ...string) (string, error) {
	out, err := exec.CommandContext(context.Background(), name, args...).Output() //nolint:gosec // fixed programs, arguments from this tool
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, exit.Stderr)
		}
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}
