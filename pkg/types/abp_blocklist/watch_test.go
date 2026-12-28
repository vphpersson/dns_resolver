package abp_blocklist

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A list is loaded again when an updater replaces it by a rename, and one that
// cannot be loaded leaves the last in force.
func TestSource_Watch(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "list.txt")
	replace := func(content string) {
		t.Helper()
		if err := os.WriteFile(path+".new", []byte(content), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatalf("rename: %v", err)
		}
	}
	replace("||old.example^\n")
	source := New("test", path)
	source.maxFileSize = 64
	if _, err := source.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- source.Watch(ctx) }()

	// Done over until it is seen, as Watch may not watch yet.
	deadline := time.Now().Add(5 * time.Second)
	for !source.IsBlocked("new.example.") {
		if time.Now().After(deadline) {
			t.Fatal("the new list was not loaded")
		}
		replace("||new.example^\n")
		time.Sleep(20 * time.Millisecond)
	}
	if source.IsBlocked("old.example.") {
		t.Fatal("the old list is still in force")
	}

	replace("||much.too.long.example^\n||more.example^\n||and.more.example^\n||and.yet.more.example^\n")
	time.Sleep(100 * time.Millisecond)
	if !source.IsBlocked("new.example.") {
		t.Fatal("a list that cannot be loaded put the last out of force")
	}

	cancel()
	if err := <-ended; err != nil {
		t.Fatalf("watch: %v", err)
	}
}

func TestSource_WatchWithoutDirectory(t *testing.T) {
	t.Parallel()

	if err := New("test", filepath.Join(t.TempDir(), "none", "list.txt")).Watch(t.Context()); err == nil {
		t.Fatal("watched a directory that is not there")
	}
}
