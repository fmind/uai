package cli

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/runner"
)

func writeOutput(rt *runner.Runtime, c *ufcli.Command, val any) error {
	if c.Root().String("format") == "text" {
		return writeTextOutput(rt.Stdout, val)
	}
	var raw []byte
	var err error
	if c.Root().Bool("pretty") {
		raw, err = json.Marshal(val, json.Deterministic(true), jsontext.WithIndent("  "))
	} else {
		raw, err = json.Marshal(val, json.Deterministic(true))
	}
	if err != nil {
		return uai.RuntimeError("marshal JSON output", err)
	}
	_, err = rt.Stdout.Write(append(raw, '\n'))
	return err
}

func writeJSONLine(w io.Writer, val any) error {
	raw, err := json.Marshal(val, json.Deterministic(true))
	if err != nil {
		return uai.RuntimeError("marshal JSONL item", err)
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

func writeTextOutput(w io.Writer, val any) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	switch x := val.(type) {
	case map[string]any:
		if items, ok := x["items"].([]any); ok {
			for i, item := range items {
				if m, ok := item.(map[string]any); ok {
					writeMapRow(tw, i, m)
				} else {
					_, _ = fmt.Fprintf(tw, "%d\t%s\n", i+1, uai.EscapeTTYText(fmt.Sprint(item)))
				}
			}
			if trunc, _ := x["truncated"].(bool); trunc {
				_, _ = fmt.Fprintln(tw, "(truncated; refine --limit or --fields)")
			}
			return tw.Flush()
		}
		keys := sortedMapKeys(x)
		for _, k := range keys {
			_, _ = fmt.Fprintf(tw, "%s\t%s\n", uai.EscapeTTYText(k), uai.EscapeTTYText(fmt.Sprint(x[k])))
		}
		return tw.Flush()
	default:
		_, err := fmt.Fprintln(w, uai.EscapeTTYText(fmt.Sprint(val)))
		return err
	}
}

func writeMapRow(tw *tabwriter.Writer, idx int, m map[string]any) {
	keys := sortedMapKeys(m)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, uai.EscapeTTYText(k)+"="+uai.EscapeTTYText(fmt.Sprint(m[k])))
	}
	_, _ = fmt.Fprintf(tw, "%d\t%s\n", idx+1, strings.Join(parts, "\t"))
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
