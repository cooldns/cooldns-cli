package commands

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

type globals struct {
	JSON        bool
	APIURL      string
	Token       string
	Profile     string
	ShowVersion bool
}

func extractGlobals(args []string) (globals, []string, error) {
	out := globals{}
	rest := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]

		switch {
		case arg == "--json":
			out.JSON = true
		case arg == "--version" || arg == "-v":
			out.ShowVersion = true
		case arg == "--api-url":
			if i+1 >= len(args) {
				return out, nil, fmt.Errorf("--api-url needs a value")
			}
			i++
			out.APIURL = args[i]
		case strings.HasPrefix(arg, "--api-url="):
			out.APIURL = strings.TrimPrefix(arg, "--api-url=")
		case arg == "--token":
			if i+1 >= len(args) {
				return out, nil, fmt.Errorf("--token needs a value")
			}
			i++
			out.Token = args[i]
		case strings.HasPrefix(arg, "--token="):
			out.Token = strings.TrimPrefix(arg, "--token=")
		case arg == "--profile":
			if i+1 >= len(args) {
				return out, nil, fmt.Errorf("--profile needs a value")
			}
			i++
			out.Profile = args[i]
		case strings.HasPrefix(arg, "--profile="):
			out.Profile = strings.TrimPrefix(arg, "--profile=")
		default:
			rest = append(rest, arg)
		}
	}

	return out, rest, nil
}

type flagSpec struct {
	Bool       bool
	Default    string
	HasDefault bool
}

func parseFlags(args []string, specs map[string]flagSpec) ([]string, map[string]string, error) {
	values := map[string]string{}
	pos := make([]string, 0, len(args))

	for name, spec := range specs {
		if spec.HasDefault {
			values[name] = spec.Default
		}
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]

		if !strings.HasPrefix(arg, "--") {
			pos = append(pos, arg)
			continue
		}

		name := strings.TrimPrefix(arg, "--")
		value := ""
		hasValue := false

		if idx := strings.Index(name, "="); idx >= 0 {
			value = name[idx+1:]
			name = name[:idx]
			hasValue = true
		}

		spec, ok := specs[name]
		if !ok {
			return nil, nil, fmt.Errorf("unknown flag --%s", name)
		}

		if spec.Bool {
			if !hasValue {
				value = "true"
			}
			if value != "true" && value != "false" {
				return nil, nil, fmt.Errorf("--%s expects true or false", name)
			}
			values[name] = value
			continue
		}

		if !hasValue {
			if i+1 >= len(args) {
				return nil, nil, fmt.Errorf("--%s needs a value", name)
			}
			i++
			value = args[i]
		}

		values[name] = value
	}

	return pos, values, nil
}

func flagBool(values map[string]string, name string) bool {
	return values[name] == "true"
}

func newTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
}

func writeJSON(w io.Writer, value any) {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

func dash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}

	return value
}
