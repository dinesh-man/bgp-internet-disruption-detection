// Command driftcheck fails when Compose and the Helm chart would give a service a
// different environment. Services read their configuration from environment
// variables with defaults, so a setting added to one and forgotten in the other
// would not fail loudly; this catches it in CI.
//
//	docker compose -f deploy/compose.yaml config --format json > bin/compose.json
//	helm template bgp deploy/helm/bgp -f deploy/helm/bgp/values-local.yaml > bin/chart-local.yaml
//	go run ./cmd/driftcheck bin/compose.json bin/chart-local.yaml
//
// Values are compared too: the local values use the same addresses and
// development passwords as Compose.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// services are compared by name: the Compose service and the chart's workload whose
// main container has the same name.
var services = []string{"ingestor", "normalizer", "detector", "correlator", "api", "refdata", "migrate", "keycloak"}

// perMachine lists variables that are not compared, each with the reason.
var perMachine = map[string]map[string]string{
	"keycloak": {"BGP_SCRIPTS_CERT": "created per machine by make keycloak-key; in Compose it comes from an optional env_file"},
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: driftcheck <compose.json> <rendered-chart.yaml>")
		os.Exit(2)
	}
	problems, err := run(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "driftcheck:", err)
		os.Exit(2)
	}
	if len(problems) > 0 {
		fmt.Println("Compose and the Helm chart disagree:")
		for _, p := range problems {
			fmt.Println("  " + p)
		}
		os.Exit(1)
	}
	fmt.Printf("Compose and the Helm chart give the same environment to %s\n", strings.Join(services, ", "))
}

func run(composePath, chartPath string) ([]string, error) {
	compose, err := composeEnv(composePath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(chartPath) //nolint:gosec // CI tool: paths come from its own arguments
	if err != nil {
		return nil, err
	}
	defer f.Close()
	chart, err := chartEnv(f)
	if err != nil {
		return nil, err
	}
	return compare(compose, chart), nil
}

func compare(compose, chart map[string]map[string]string) []string {
	var problems []string
	for _, svc := range services {
		want, ok := compose[svc]
		if !ok {
			problems = append(problems, svc+": not in Compose")
			continue
		}
		got, ok := chart[svc]
		if !ok {
			problems = append(problems, svc+": not in the chart")
			continue
		}
		for _, key := range sortedKeys(want, got) {
			if perMachine[svc][key] != "" {
				continue
			}
			w, inCompose := want[key]
			g, inChart := got[key]
			switch {
			case !inChart:
				problems = append(problems, fmt.Sprintf("%s: %s is set in Compose but not in the chart", svc, key))
			case !inCompose:
				problems = append(problems, fmt.Sprintf("%s: %s is set in the chart but not in Compose", svc, key))
			case w != g:
				problems = append(problems, fmt.Sprintf("%s: %s is %q in Compose but %q in the chart", svc, key, w, g))
			}
		}
	}
	return problems
}

// composeEnv reads `docker compose config --format json`, where every variable is
// already interpolated with its default.
func composeEnv(path string) (map[string]map[string]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // CI tool: paths come from its own arguments
	if err != nil {
		return nil, err
	}
	var doc struct {
		Services map[string]struct {
			Environment map[string]*string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	env := map[string]map[string]string{}
	for name, svc := range doc.Services {
		env[name] = map[string]string{}
		for k, v := range svc.Environment {
			if v != nil {
				env[name][k] = *v
			}
		}
	}
	return env, nil
}

type envVar struct {
	Name      string `yaml:"name"`
	Value     string `yaml:"value"`
	ValueFrom *struct {
		SecretKeyRef *struct {
			Name string `yaml:"name"`
			Key  string `yaml:"key"`
		} `yaml:"secretKeyRef"`
	} `yaml:"valueFrom"`
}

type container struct {
	Name    string   `yaml:"name"`
	Env     []envVar `yaml:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `yaml:"name"`
		} `yaml:"secretRef"`
	} `yaml:"envFrom"`
}

type podSpec struct {
	Containers []container `yaml:"containers"`
}

type manifest struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Template struct {
			Spec podSpec `yaml:"spec"`
		} `yaml:"template"`
		JobTemplate struct {
			Spec struct {
				Template struct {
					Spec podSpec `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		} `yaml:"jobTemplate"`
	} `yaml:"spec"`
}

// chartEnv reads rendered manifests and returns each main container's environment,
// with values taken from the rendered Secrets.
func chartEnv(r io.Reader) (map[string]map[string]string, error) {
	var docs []manifest
	dec := yaml.NewDecoder(r)
	for {
		var m manifest
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("rendered chart: %w", err)
		}
		docs = append(docs, m)
	}
	secrets := map[string]map[string]string{}
	for _, m := range docs {
		if m.Kind == "Secret" {
			secrets[m.Metadata.Name] = m.StringData
		}
	}
	env := map[string]map[string]string{}
	for _, m := range docs {
		var spec podSpec
		switch m.Kind {
		case "Deployment", "StatefulSet", "Job":
			spec = m.Spec.Template.Spec
		case "CronJob":
			spec = m.Spec.JobTemplate.Spec.Template.Spec
		default:
			continue
		}
		for _, c := range spec.Containers {
			if !slices.Contains(services, c.Name) || env[c.Name] != nil {
				continue
			}
			vars := map[string]string{}
			for _, from := range c.EnvFrom {
				if from.SecretRef == nil {
					continue
				}
				s, ok := secrets[from.SecretRef.Name]
				if !ok {
					return nil, fmt.Errorf("%s: Secret %s is not rendered", c.Name, from.SecretRef.Name)
				}
				for k, v := range s {
					vars[k] = v
				}
			}
			for _, e := range c.Env {
				if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
					ref := e.ValueFrom.SecretKeyRef
					v, ok := secrets[ref.Name][ref.Key]
					if !ok {
						return nil, fmt.Errorf("%s: %s refers to missing Secret key %s/%s", c.Name, e.Name, ref.Name, ref.Key)
					}
					vars[e.Name] = v
					continue
				}
				vars[e.Name] = e.Value
			}
			env[c.Name] = vars
		}
	}
	return env, nil
}

func sortedKeys(maps ...map[string]string) []string {
	seen := map[string]bool{}
	for _, m := range maps {
		for k := range m {
			seen[k] = true
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
