package hosts

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The file is loaded again when it is replaced by a rename as when it is
// written in place, and a removed one leaves the names as they were.
func TestHosts_Watch(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "hosts")
	write := func(path string, address string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(address+" name.home.arpa\n"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
	}
	write(path, "192.0.2.1")
	h := New(path, 0)
	if err := h.Reload(t.Context()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	address := func() string {
		query := new(dns.Msg)
		query.SetQuestion("name.home.arpa.", dns.TypeA)
		reply := h.Resolve(query)
		if reply == nil || len(reply.Answer) != 1 {
			return ""
		}
		a, ok := reply.Answer[0].(*dns.A)
		if !ok {
			return ""
		}
		return a.A.String()
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- h.Watch(ctx) }()

	steps := []struct {
		name string
		do   func()
		want string
	}{
		{name: "written in place", do: func() { write(path, "192.0.2.2") }, want: "192.0.2.2"},
		{
			name: "replaced by a rename",
			do: func() {
				write(path+".new", "192.0.2.3")
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatalf("rename: %v", err)
				}
			},
			want: "192.0.2.3",
		},
		{name: "removed", do: func() { _ = os.Remove(path) }, want: "192.0.2.3"},
		{name: "made again", do: func() { write(path, "192.0.2.4") }, want: "192.0.2.4"},
	}
	for _, step := range steps {
		// Done over until it is seen, as Watch may not watch yet.
		deadline := time.Now().Add(5 * time.Second)
		for {
			step.do()
			time.Sleep(20 * time.Millisecond)
			if address() == step.want {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the name is at %q; want %s", step.name, address(), step.want)
			}
		}
	}

	cancel()
	if err := <-ended; err != nil {
		t.Fatalf("watch: %v", err)
	}
}

// A directory that is not there fails at once; one lost later leaves the names
// answered, and does not end what else the resolver does.
func TestHosts_WatchWithoutDirectory(t *testing.T) {
	t.Parallel()

	if err := New(filepath.Join(t.TempDir(), "none", "hosts"), 0).Watch(t.Context()); err == nil {
		t.Fatal("watched a directory that is not there")
	}

	directory := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	ended := make(chan error, 1)
	go func() { ended <- New(filepath.Join(directory, "hosts"), 0).Watch(t.Context()) }()
	time.Sleep(100 * time.Millisecond)
	if err := os.Remove(directory); err != nil {
		t.Fatalf("remove: %v", err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("watch: %v; want it logged only", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lost directory was watched on")
	}
}
