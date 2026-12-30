package main

import (
	"testing"

	"github.com/fmind/uai/surfaces/uaitest"
)

func TestQuickstartAllSurfaces(t *testing.T) {
	t.Parallel()

	app := buildApp()
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"forecast", "get", "--city", "Paris", "--fields", "temp_c"},
		ExpectOutputText: `"temp_c":18`,
		SchemaOpID:       "forecast.get",
	})
	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		PublicURL:   "https://weather.example.com",
		ProbePaths:  []string{"/v1/forecast/Paris?fields=temp_c"},
		OpSchemaID:  "forecast.get",
		ExpectSkill: true,
	})
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://weather.example.com",
		ToolName:         "weather_forecast_get",
		ToolArgs:         map[string]any{"city": "Paris"},
		ExpectOutputText: "Partly cloudy",
		SkillResourceURI: "skill://weather/SKILL.md",
	})
}
