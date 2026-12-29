// Command local demonstrates a non-HTTP, closed-world UAI adapter wrapping a
// local os.Root-confined JSON note store with LocalReadOnlyAnnotations,
// LocalMutatingAnnotations, DryRun preview (<tool>_dry_run in MCP), and UTCP
// CLI call templates.
package main

import (
	"context"
	"embed"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

type noteItem struct {
	ID   string `json:"id"`
	Body string `json:"body"`
}

type listNotesIn struct {
	Prefix string `json:"prefix,omitzero" jsonschema:"Optional note ID prefix filter"`
}

type saveNoteIn struct {
	ID   string `json:"id" jsonschema:"Alphanumeric note ID" uai:"pattern=^[a-z0-9-]+$;minlen=1;maxlen=32"`
	Body string `json:"body" jsonschema:"Note text" uai:"minlen=1;maxlen=512"`
}

type deleteNoteIn struct {
	ID string `json:"id" jsonschema:"Note ID to remove" uai:"pattern=^[a-z0-9-]+$"`
}

type deleteNoteOut struct {
	Deleted string `json:"deleted"`
}

func buildApp(storeDir string) *uai.App {
	app := uai.NewApp("notes", "0.1.0", "Closed-world local JSON notebook UAI example (zero HTTP origins)")
	app.SkillFS = skillFS
	app.Groups = map[string]string{"notes": "Read and update local notes"}

	_ = uai.Handle(app, uai.OpSpec[listNotesIn, uai.Page[noteItem]]{
		ID:             "notes.list",
		Summary:        "List local notes in the confined notebook directory",
		Annotations:    uai.LocalReadOnlyAnnotations(),
		SupportsFields: true,
		KeepRequired:   []string{"id"},
	}, func(_ context.Context, in listNotesIn) (uai.Page[noteItem], error) {
		items, err := readNotes(storeDir, in.Prefix)
		if err != nil {
			return uai.Page[noteItem]{}, err
		}
		return uai.Page[noteItem]{Items: items, Limit: len(items)}, nil
	})

	_ = uai.Handle(app, uai.OpSpec[saveNoteIn, noteItem]{
		ID:          "notes.save",
		Summary:     "Create or update a local note",
		Annotations: uai.LocalMutatingAnnotations(false, true),
		DryRun: func(_ context.Context, in saveNoteIn) (uai.DryRunResult, error) {
			return uai.DryRunResult{
				DryRun:         true,
				PlannedActions: []uai.DryRunAction{{Action: "WRITE", Target: in.ID + ".json", Summary: "Save local note"}},
			}, nil
		},
	}, func(_ context.Context, in saveNoteIn) (noteItem, error) {
		item := noteItem(in)
		if err := writeNote(storeDir, item); err != nil {
			return noteItem{}, err
		}
		return item, nil
	})

	_ = uai.Handle(app, uai.OpSpec[deleteNoteIn, deleteNoteOut]{
		ID:          "notes.delete",
		Summary:     "Delete a local note by ID",
		Annotations: uai.LocalMutatingAnnotations(true, true),
		DryRun: func(_ context.Context, in deleteNoteIn) (uai.DryRunResult, error) {
			return uai.DryRunResult{
				DryRun:         true,
				PlannedActions: []uai.DryRunAction{{Action: "DELETE", Target: in.ID + ".json", Summary: "Remove local note"}},
			}, nil
		},
	}, func(_ context.Context, in deleteNoteIn) (deleteNoteOut, error) {
		if err := removeNote(storeDir, in.ID); err != nil {
			return deleteNoteOut{}, err
		}
		return deleteNoteOut{Deleted: in.ID}, nil
	})
	return app
}

func readNotes(dir, prefix string) ([]noteItem, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, uai.IOError("prepare notes directory", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, uai.IOError("list notes directory", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, uai.IOError("open notes root", err)
	}
	defer func() { _ = root.Close() }()

	items := make([]noteItem, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if prefix != "" && !strings.HasPrefix(id, prefix) {
			continue
		}
		raw, err := root.ReadFile(entry.Name())
		if err != nil {
			return nil, uai.IOError("read note", err)
		}
		var item noteItem
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, uai.RuntimeError("decode note JSON", err)
		}
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b noteItem) int { return strings.Compare(a.ID, b.ID) })
	return items, nil
}

func writeNote(dir string, item noteItem) error {
	raw, err := json.Marshal(item, json.Deterministic(true))
	if err != nil {
		return uai.RuntimeError("encode note JSON", err)
	}
	_, err = uai.WriteFileConfined(dir, item.ID+".json", "application/json", strings.NewReader(string(raw)+"\n"), 16<<10, true)
	return err
}

func removeNote(dir, id string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return uai.NotFoundError("note not found")
		}
		return uai.IOError("open notes root", err)
	}
	defer func() { _ = root.Close() }()
	if err := root.Remove(id + ".json"); err != nil {
		if os.IsNotExist(err) {
			return uai.NotFoundError("note not found")
		}
		return uai.IOError("delete note", err)
	}
	return nil
}

func defaultStoreDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		return ".uai-notes"
	}
	return filepath.Join(base, "uai-notes")
}

func main() {
	os.Exit(surfaces.Main(buildApp(defaultStoreDir())))
}
