// Command quickstart is a minimal 40-line UAI adapter projecting one typed
// Go operation across CLI, MCP (stdio + Streamable HTTP), HTTP api-agent
// (OpenAPI 3.1.0, /llms.txt, .well-known), HTTP api-native, UTCP, and Skills.
package main

import (
	"context"
	"embed"
	"os"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

type forecastIn struct {
	City string `json:"city" jsonschema:"City name" uai:"minlen=2;example=Paris"`
	Days int    `json:"days,omitzero" jsonschema:"Forecast horizon in days" uai:"min=1;max=7;default=3"`
}

type forecastOut struct {
	City     string `json:"city"`
	Days     int    `json:"days"`
	Summary  string `json:"summary"`
	TempC    int    `json:"temp_c"`
	Advisory string `json:"advisory"`
}

func buildApp() *uai.App {
	app := uai.NewApp("weather", "0.1.0", "Minimal UAI quickstart projecting one typed op to every agent surface")
	app.SkillFS = skillFS
	app.Groups = map[string]string{"forecast": "Query weather forecasts"}

	_ = uai.HandleRead(app, uai.OpSpec[forecastIn, forecastOut]{
		ID:             "forecast.get",
		Summary:        "Get a bounded city forecast",
		HTTPPath:       "/v1/forecast/{city}",
		SupportsFields: true,
		KeepRequired:   []string{"city"},
		Examples:       []uai.Example{{Name: "paris", Input: map[string]any{"city": "Paris", "days": 3}}},
	}, func(_ context.Context, in forecastIn) (forecastOut, error) {
		return forecastOut{
			City:     in.City,
			Days:     in.Days,
			Summary:  "Partly cloudy",
			TempC:    18,
			Advisory: "None",
		}, nil
	})
	return app
}

func main() {
	os.Exit(surfaces.Main(buildApp()))
}
