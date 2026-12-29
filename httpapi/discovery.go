package httpapi

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/prompt"
)

type rootDiscoveryDoc struct {
	Service     string            `json:"service"`
	Version     string            `json:"version"`
	Description string            `json:"description"`
	Links       map[string]string `json:"links"`
}

type opSchemaDoc struct {
	Schema       string             `json:"$schema"`
	ID           string             `json:"id"`
	InputSchema  *jsonschema.Schema `json:"input_schema"`
	OutputSchema *jsonschema.Schema `json:"output_schema"`
	DryRunSchema *jsonschema.Schema `json:"dry_run_schema,omitempty"`
}

type aiCatalogServer struct {
	Name       string `json:"name"`
	ServerCard string `json:"serverCard"`
	MediaType  string `json:"mediaType"`
}

type aiCatalogResource struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type aiCatalogDoc struct {
	Service     string              `json:"service"`
	Version     string              `json:"version"`
	Description string              `json:"description,omitzero"`
	Servers     []aiCatalogServer   `json:"servers,omitempty"`
	Resources   []aiCatalogResource `json:"resources"`
}

type apiCatalogHref struct {
	Href string `json:"href"`
	Type string `json:"type,omitempty"`
}

type apiCatalogEntry struct {
	Anchor      string           `json:"anchor"`
	Item        []apiCatalogHref `json:"item,omitempty"`
	ServiceDesc []apiCatalogHref `json:"service-desc,omitempty"`
	DescribedBy []apiCatalogHref `json:"describedby,omitempty"`
	Status      []apiCatalogHref `json:"status,omitempty"`
}

type apiCatalogDoc struct {
	Linkset []apiCatalogEntry `json:"linkset"`
}

type promptListResponse struct {
	Prompts    []prompt.Frontmatter `json:"prompts"`
	Limit      int                  `json:"limit"`
	Truncated  bool                 `json:"truncated"`
	NextCursor string               `json:"next_cursor,omitzero"`
}

type promptGetResponse struct {
	Meta   prompt.Frontmatter `json:"meta"`
	Body   string             `json:"body"`
	Schema *jsonschema.Schema `json:"schema"`
}

type promptRenderResponse struct {
	Name     string `json:"name"`
	Rendered string `json:"rendered"`
}

func (s *server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	s.setDiscoveryLinks(w)
	w.Header().Set("Content-Type", "application/openapi+json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.openAPIBytes)
}

func (s *server) handleErrorSchema(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/schema+json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.errorSchema)
}

func (s *server) handleRoot(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Accept")
	s.setDiscoveryLinks(w)
	if acceptsMarkdown(r.Header.Get("Accept")) {
		s.handleLLMsTxt(w, r)
		return
	}
	base := s.effectivePublicBase()
	links := map[string]string{
		"openapi":     base + "/openapi.json",
		"llms":        base + "/llms.txt",
		"api_catalog": base + "/.well-known/api-catalog",
		"ai_catalog":  base + "/.well-known/ai-catalog.json",
		"utcp":        base + "/.well-known/utcp",
		"health":      base + "/health",
	}
	if s.skillBundle != nil {
		links["agent_skills"] = base + "/.well-known/agent-skills/index.json"
	}
	for _, m := range s.cfg.Mounts {
		if m.CatalogAnchor != "" && m.CatalogServiceDesc != "" {
			key := strings.Trim(strings.ReplaceAll(m.CatalogAnchor, "/", "_"), "_")
			links[key] = base + m.CatalogServiceDesc
		}
	}
	writeOKJSON(w, rootDiscoveryDoc{
		Service:     s.app.Name,
		Version:     s.app.Version,
		Description: s.app.Description,
		Links:       links,
	})
}

func acceptsMarkdown(accept string) bool {
	for part := range strings.SplitSeq(accept, ",") {
		media, _, _ := strings.Cut(part, ";")
		if strings.EqualFold(strings.TrimSpace(media), "text/markdown") {
			return true
		}
	}
	return false
}

func (s *server) handleOpSchema(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(r.PathValue("op"), ".json")
	op, ok := s.app.Operation(id)
	if !ok || (!op.Annotations().ReadOnly && !s.cfg.AllowMutations) {
		s.writeProblem(w, uai.NotFoundError("operation schema not found"))
		return
	}
	w.Header().Set("Content-Type", "application/schema+json; charset=utf-8")
	writeOKJSON(w, opSchemaDoc{
		Schema:       uai.JSONSchema202012,
		ID:           op.ID(),
		InputSchema:  op.InputSchema(),
		OutputSchema: op.OutputSchema(),
		DryRunSchema: op.DryRunSchema(),
	})
}

func (s *server) handleLLMsTxt(w http.ResponseWriter, _ *http.Request) {
	s.setDiscoveryLinks(w)
	var b strings.Builder
	title := s.app.Title
	if title == "" {
		title = s.app.Name
	}
	fmt.Fprintf(&b, "# %s\n\n> %s\n\n## Discovery\n\n", title, s.app.Description)
	fmt.Fprintf(&b, "- [OpenAPI 3.1.0](/openapi.json)\n")
	fmt.Fprintf(&b, "- [API Catalog (RFC 9727)](/.well-known/api-catalog)\n")
	fmt.Fprintf(&b, "- [AI Catalog](/.well-known/ai-catalog.json)\n")
	fmt.Fprintf(&b, "- [UTCP Manual](/.well-known/utcp)\n")
	if s.skillBundle != nil {
		fmt.Fprintf(&b, "- [Agent Skills Index](/.well-known/agent-skills/index.json)\n")
	}
	for _, m := range s.cfg.Mounts {
		if m.LLMsTitle != "" && m.LLMsHref != "" {
			fmt.Fprintf(&b, "- [%s](%s)\n", m.LLMsTitle, m.LLMsHref)
		}
	}
	fmt.Fprintf(&b, "\n## Operations\n\n")
	for _, op := range s.app.Operations() {
		if op.HTTPPath() == "" || (!op.Annotations().ReadOnly && !s.cfg.AllowMutations) {
			continue
		}
		fmt.Fprintf(&b, "- `%s %s` (`%s`): %s\n", op.HTTPMethod(), op.HTTPPath(), op.ID(), op.Summary())
	}
	if s.promptCatalog != nil && len(s.promptCatalog.Prompts()) > 0 {
		fmt.Fprintf(&b, "\n## Prompts\n\n")
		for _, p := range s.promptCatalog.Prompts() {
			fmt.Fprintf(&b, "- `%s`: %s\n", p.Meta.Name, p.Meta.Description)
		}
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, b.String())
}

func (s *server) handleAICatalog(w http.ResponseWriter, _ *http.Request) {
	base := s.effectivePublicBase()
	resources := []aiCatalogResource{
		{Type: "application/openapi+json", URL: base + "/openapi.json"},
		{Type: "application/utcp+json", URL: base + "/.well-known/utcp"},
	}
	if s.skillBundle != nil {
		resources = append(resources, aiCatalogResource{Type: "application/agent-skills-index+json", URL: base + "/.well-known/agent-skills/index.json"})
	}
	var servers []aiCatalogServer
	for _, m := range s.cfg.Mounts {
		if m.CatalogServiceDesc == "" {
			continue
		}
		typ := m.CatalogServiceDescType
		if typ == "" {
			typ = "application/json"
		}
		url := base + m.CatalogServiceDesc
		resources = append(resources, aiCatalogResource{Type: typ, URL: url})
		if typ == "application/mcp-server-card+json" {
			servers = append(servers, aiCatalogServer{
				Name:       manifest.DefaultServerName(s.app),
				ServerCard: url,
				MediaType:  typ,
			})
		}
	}
	raw, err := marshalPretty(aiCatalogDoc{
		Service:     s.app.Name,
		Version:     s.app.Version,
		Description: s.app.Description,
		Servers:     servers,
		Resources:   resources,
	})
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *server) handleUTCP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.utcpBytes)
}

func (s *server) handleAPICatalog(w http.ResponseWriter, _ *http.Request) {
	base := s.effectivePublicBase()
	items := []apiCatalogHref{{Href: base + "/v1"}}
	entries := []apiCatalogEntry{
		{
			Anchor:      base + "/.well-known/api-catalog",
			Item:        items,
			ServiceDesc: []apiCatalogHref{{Href: base + "/openapi.json", Type: "application/openapi+json"}},
			DescribedBy: []apiCatalogHref{{Href: base + "/llms.txt", Type: "text/markdown"}},
			Status:      []apiCatalogHref{{Href: base + "/health", Type: "application/json"}},
		},
	}
	for _, m := range s.cfg.Mounts {
		if m.CatalogAnchor == "" {
			continue
		}
		entries[0].Item = append(entries[0].Item, apiCatalogHref{Href: base + m.CatalogAnchor})
		if m.CatalogServiceDesc != "" {
			entries = append(entries, apiCatalogEntry{
				Anchor:      base + m.CatalogAnchor,
				ServiceDesc: []apiCatalogHref{{Href: base + m.CatalogServiceDesc, Type: m.CatalogServiceDescType}},
				Status:      []apiCatalogHref{{Href: base + "/health", Type: "application/json"}},
			})
		}
	}
	raw, err := marshalPretty(apiCatalogDoc{Linkset: entries})
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", `application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *server) handleSkillIndex(w http.ResponseWriter, _ *http.Request) {
	idx, err := s.skillBundle.DiscoveryIndex(s.effectivePublicBase())
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(idx)
}

func (s *server) handleSkillMD(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.skillBundle.SkillMD)
}

func (s *server) handleSkillArchive(w http.ResponseWriter, _ *http.Request) {
	arch, _, err := s.skillBundle.DeterministicArchive()
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.tar.gz"`, s.skillBundle.Slug))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(arch)
}

func (s *server) handlePromptList(w http.ResponseWriter, r *http.Request) {
	all := s.promptCatalog.Prompts()
	offset := 0
	if rawCursor := strings.TrimSpace(r.URL.Query().Get("cursor")); rawCursor != "" {
		n, err := strconv.Atoi(rawCursor)
		if err != nil || n < 0 || n > len(all) {
			s.writeProblem(w, uai.UsageError("invalid prompt pagination cursor", uai.FieldError{Pointer: "/cursor", Message: "must be a valid non-negative offset"}))
			return
		}
		offset = n
	}
	limit := len(all)
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n <= 0 {
			s.writeProblem(w, uai.UsageError("invalid prompt pagination limit", uai.FieldError{Pointer: "/limit", Message: "must be a positive integer"}))
			return
		}
		limit = n
	}
	end := min(offset+limit, len(all))
	list := make([]prompt.Frontmatter, 0, end-offset)
	for _, p := range all[offset:end] {
		list = append(list, p.Meta)
	}
	resp := promptListResponse{
		Prompts:   list,
		Limit:     limit,
		Truncated: end < len(all),
	}
	if end < len(all) {
		resp.NextCursor = strconv.Itoa(end)
	}
	writeOKJSON(w, resp)
}

func (s *server) handlePromptGet(w http.ResponseWriter, r *http.Request) {
	p, ok := s.promptCatalog.Get(r.PathValue("name"))
	if !ok {
		s.writeProblem(w, uai.NotFoundError("prompt not found"))
		return
	}
	writeOKJSON(w, promptGetResponse{
		Meta:   p.Meta,
		Body:   p.Body,
		Schema: p.Schema,
	})
}

func (s *server) handlePromptRender(w http.ResponseWriter, r *http.Request) {
	if err := requireJSONContentType(r, true); err != nil {
		s.writeProblem(w, err)
		return
	}
	p, ok := s.promptCatalog.Get(r.PathValue("name"))
	if !ok {
		s.writeProblem(w, uai.NotFoundError("prompt not found"))
		return
	}
	raw, err := readBoundedBody(w, r.Body, s.cfg.MaxRequestBodyBytes)
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	args := map[string]string{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			s.writeProblem(w, uai.UsageError("invalid JSON argument map"))
			return
		}
	}
	rendered, err := p.Render(args)
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	writeOKJSON(w, promptRenderResponse{Name: p.Meta.Name, Rendered: rendered})
}

func (s *server) setDiscoveryLinks(w http.ResponseWriter) {
	w.Header().Add("Link", `</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json", </.well-known/ai-catalog.json>; rel="describedby"; type="application/json", </llms.txt>; rel="describedby"; type="text/markdown", </openapi.json>; rel="service-desc"; type="application/openapi+json"`)
}

func (s *server) effectivePublicBase() string {
	if s.cfg.PublicURL != "" {
		return s.cfg.PublicURL
	}
	addr := strings.TrimSpace(s.cfg.ListenAddr)
	if addr == "" {
		return "http://127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	if port == "" || port == "0" {
		port = "8080"
	}
	return "http://" + net.JoinHostPort(host, port)
}
