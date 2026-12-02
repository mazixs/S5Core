// Package diagnosticstest provides helpers for integration tests of the latency recorder.
package diagnosticstest

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"uuid"
)

// SaveIncident requests a manual incident, stops the recorder once it takes
// the marker, and returns the path of the committed events file.
func SaveIncident(t testing.TB, dir string, stop func()) string {
	t.Helper()
	id := uuid.New().String()
	if err := os.WriteFile(filepath.Join(dir, "trigger.json"), []byte(`{"incident_id":"`+id+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	events := filepath.Join(dir, id+".events.jsonl")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		partial, err := filepath.Glob(events + ".*.partial")
		if err != nil {
			t.Fatal(err)
		}
		if len(partial) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorder did not take incident marker %s", id)
		}
	}
	stop()
	// Stop may return while the worker is syncing to disk. The final
	// manifest is published only after this incident's events are committed.
	manifest := filepath.Join(dir, id+".manifest.json")
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		_, err := os.Stat(manifest)
		if err == nil {
			return events
		}
		if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatalf("waiting for committed incident manifest: %v", err)
		}
	}
}
