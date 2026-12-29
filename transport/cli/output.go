package cli

import (
	"io"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai/runner"
)

func writeOutput(rt *runner.Runtime, c *ufcli.Command, val any) error {
	return runner.WriteOutput(rt, c, val)
}

func writeJSONLine(w io.Writer, val any) error {
	return runner.WriteJSONLine(w, val)
}
