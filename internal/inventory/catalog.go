package inventory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Catalog holds the hand-authored annotations, keyed by Item.ID().
//
// This is the only irreplaceable artifact in the system: collection can be
// rebuilt from the machine at any time, but nothing can regenerate a sentence
// explaining what a tool is for. It is therefore written atomically, never
// written by a probe, and never pruned automatically — an orphaned annotation is
// surfaced for a human to delete, not silently discarded.
type Catalog struct {
	mu     sync.RWMutex
	path   string
	byID   map[string]Annotation
	loaded bool
}

// catalogFile is the on-disk shape. Version guards future format changes.
type catalogFile struct {
	Version     int                   `json:"version"`
	Annotations map[string]Annotation `json:"annotations"`
}

const catalogVersion = 1

func CatalogPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "toolprint", "inventory-catalog.json")
}

func NewCatalog(path string) *Catalog {
	return &Catalog{path: path, byID: map[string]Annotation{}}
}

// Load reads the catalog. A missing file is not an error — it is simply an empty
// catalog, which is the correct state on a first run: everything enumerated then
// shows up as undocumented, which is exactly the intended starting point.
func (c *Catalog) Load() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byID = map[string]Annotation{}
	c.loaded = true

	data, err := os.ReadFile(c.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var f catalogFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("catalog %s: %w", c.path, err)
	}
	if f.Version > catalogVersion {
		return fmt.Errorf("catalog %s: version %d is newer than supported %d",
			c.path, f.Version, catalogVersion)
	}
	for id, a := range f.Annotations {
		c.byID[id] = a
	}
	return nil
}

// Save writes atomically via a temp file and rename, so an interrupted write
// cannot truncate hand-written prose.
func (c *Catalog) Save() error {
	c.mu.RLock()
	f := catalogFile{Version: catalogVersion, Annotations: map[string]Annotation{}}
	for id, a := range c.byID {
		f.Annotations[id] = a
	}
	c.mu.RUnlock()

	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.path), ".inventory-catalog-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, c.path)
}

func (c *Catalog) Get(id string) (Annotation, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	a, ok := c.byID[id]
	return a, ok
}

// Set stores an annotation. An entirely empty annotation is treated as a
// deletion so that clearing a description in the UI removes the record rather
// than leaving a hollow one that would still read as "documented".
func (c *Catalog) Set(id string, a Annotation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.Purpose == "" && a.Category == "" && len(a.Tags) == 0 && !a.Hide && !a.Pinned && !a.Favorite {
		delete(c.byID, id)
		return
	}
	c.byID[id] = a
}

func (c *Catalog) Delete(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.byID, id)
}

// All returns a copy, so callers cannot mutate the catalog by accident.
func (c *Catalog) All() map[string]Annotation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]Annotation, len(c.byID))
	for id, a := range c.byID {
		out[id] = a
	}
	return out
}

func (c *Catalog) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.byID)
}
