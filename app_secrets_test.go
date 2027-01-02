package uai_test

import (
	"context"
	"testing"

	"github.com/fmind/uai"
)

type fallbackSecrets map[string]string

func (m fallbackSecrets) Get(_ context.Context, name string) (string, bool, error) {
	v, ok := m[name]
	return v, ok, nil
}

func (m fallbackSecrets) Require(_ context.Context, name string) (string, error) {
	v, ok := m[name]
	if !ok {
		return "", uai.AuthError("missing "+name, "set "+name)
	}
	return v, nil
}

func TestAppSecretsFallback(t *testing.T) {
	t.Parallel()

	type in struct{}
	type out struct {
		Secret string `json:"secret"`
	}
	app := uai.NewApp("sec-fallback", "0.1.0", "App secrets fallback test")
	app.Secrets = fallbackSecrets{"API_KEY": "from-app"}
	uai.MustHandleRead(app, uai.OpSpec[in, out]{
		ID:      "secret.echo",
		Summary: "Resolve secret via App.Secrets fallback",
		Auth:    uai.AuthSpec{Mode: uai.AuthRequired, Secrets: []string{"API_KEY"}},
	}, func(ctx context.Context, _ in) (out, error) {
		val, _, err := uai.ResolveSecret(ctx, nil, "API_KEY", true)
		if err != nil {
			return out{}, err
		}
		return out{Secret: val}, nil
	})

	op, ok := app.Operation("secret.echo")
	if !ok {
		t.Fatal("operation missing")
	}
	res, err := op.Invoke(t.Context(), map[string]any{}, uai.InvokeOptions{})
	if err != nil {
		t.Fatalf("expected App.Secrets fallback to succeed, got %v", err)
	}
	if string(res.JSON) != `{"secret":"from-app"}` {
		t.Fatalf("unexpected result: %s", res.JSON)
	}

	// Explicit context secrets still override App.Secrets.
	ctx := uai.WithSecrets(t.Context(), fallbackSecrets{"API_KEY": "from-ctx"})
	resCtx, err := op.Invoke(ctx, map[string]any{}, uai.InvokeOptions{})
	if err != nil || string(resCtx.JSON) != `{"secret":"from-ctx"}` {
		t.Fatalf("expected context secrets to take precedence, got %s err=%v", resCtx.JSON, err)
	}
}
