// Package safeyaml provides hardened go.yaml.in/yaml/v4 parsing enforcing
// depth limits, disabled aliases, single-document streams, unique mapping keys,
// and total node caps.
package safeyaml

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/aliasdata"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

// Safe YAML parser limits.
const (
	MaxYAMLBytes = 64 << 10
	MaxYAMLDepth = 24
	MaxYAMLNodes = 512
)

// UnmarshalStrict parses a single YAML document into dst while enforcing byte,
// depth, alias, duplicate-key, multi-document, and total-node-count bounds.
func UnmarshalStrict(raw []byte, dst any) error {
	if len(raw) > MaxYAMLBytes {
		return fmt.Errorf("YAML input exceeds %d byte limit", MaxYAMLBytes)
	}
	aliasPlug, err := aliasdata.New(aliasdata.WithDisable(true))
	if err != nil {
		return fmt.Errorf("configure aliasdata plugin: %w", err)
	}
	loader, err := yaml.NewLoader(
		bytes.NewReader(raw),
		yaml.WithPlugin(loaderlimits.New(loaderlimits.DepthValue(MaxYAMLDepth)), aliasPlug),
	)
	if err != nil {
		return fmt.Errorf("create YAML loader: %w", err)
	}

	var doc yaml.Node
	if err := loader.Load(&doc); err != nil {
		return fmt.Errorf("parse YAML: %w", err)
	}
	var extra yaml.Node
	if err := loader.Load(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multi-document YAML streams are forbidden")
	}

	nodes := 0
	if err := validateNode(&doc, &nodes); err != nil {
		return err
	}

	// Decode strictly with known fields enabled.
	aliasPlug2, err := aliasdata.New(aliasdata.WithDisable(true))
	if err != nil {
		return fmt.Errorf("configure aliasdata plugin: %w", err)
	}
	strictLoader, err := yaml.NewLoader(
		bytes.NewReader(raw),
		yaml.WithKnownFields(),
		yaml.WithPlugin(loaderlimits.New(loaderlimits.DepthValue(MaxYAMLDepth)), aliasPlug2),
	)
	if err != nil {
		return fmt.Errorf("create strict YAML loader: %w", err)
	}
	if err := strictLoader.Load(dst); err != nil {
		return fmt.Errorf("decode YAML: %w", err)
	}
	return nil
}

func validateNode(n *yaml.Node, count *int) error {
	if n == nil {
		return nil
	}
	*count++
	if *count > MaxYAMLNodes {
		return fmt.Errorf("YAML node count exceeds limit of %d", MaxYAMLNodes)
	}
	if n.Kind == yaml.AliasNode {
		return errors.New("YAML aliases are forbidden")
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind == yaml.ScalarNode {
				if _, dup := seen[k.Value]; dup {
					return fmt.Errorf("duplicate YAML key %q", k.Value)
				}
				seen[k.Value] = struct{}{}
			}
		}
	}
	for _, child := range n.Content {
		if err := validateNode(child, count); err != nil {
			return err
		}
	}
	return nil
}
