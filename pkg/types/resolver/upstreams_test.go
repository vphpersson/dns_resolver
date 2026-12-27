package resolver

import (
	"context"
	"crypto/x509"
	dnsResolverErrors "dns_resolver/pkg/errors"
	"dns_resolver/pkg/types/resolver_config"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

const (
	firstAddress  = "192.0.2.1:853"
	secondAddress = "192.0.2.2:853"
)

var errRefused = errors.New("connection refused")

// fakeDialer dials by what each address is set to do, recording every dial.
type fakeDialer struct {
	mutex   sync.Mutex
	down    map[string]bool
	stalled map[string]bool
	dialed  []string
}

func (d *fakeDialer) dial(ctx context.Context, address string) (*dns.Conn, error) {
	d.mutex.Lock()
	d.dialed = append(d.dialed, address)
	down, stalled := d.down[address], d.stalled[address]
	d.mutex.Unlock()

	if stalled {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if down {
		return nil, errRefused
	}
	return new(dns.Conn), nil
}

// takeDialed returns the addresses dialed since it was last called.
func (d *fakeDialer) takeDialed() []string {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	dialed := d.dialed
	d.dialed = nil
	return dialed
}

func (d *fakeDialer) setDown(address string, down bool) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.down[address] = down
}

func TestUpstreams_Connect(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		down    []string
		stalled []string
		dialed  []string
		wantErr bool
	}{
		{name: "the first is preferred", dialed: []string{firstAddress}},
		{name: "the first refuses", down: []string{firstAddress}, dialed: []string{firstAddress, secondAddress}},
		{name: "the first does not answer", stalled: []string{firstAddress}, dialed: []string{firstAddress, secondAddress}},
		{name: "the fallback being down goes unnoticed", down: []string{secondAddress}, dialed: []string{firstAddress}},
		{name: "both refuse", down: []string{firstAddress, secondAddress}, dialed: []string{firstAddress, secondAddress}, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dialer := &fakeDialer{down: map[string]bool{}, stalled: map[string]bool{}}
				for _, address := range testCase.down {
					dialer.down[address] = true
				}
				for _, address := range testCase.stalled {
					dialer.stalled[address] = true
				}
				servers := newUpstreams([]string{firstAddress, secondAddress}, dialer.dial)

				ctx, cancel := context.WithTimeout(t.Context(), resolver_config.DefaultRequestTimeout)
				defer cancel()
				_, err := servers.connect(ctx)
				if (err != nil) != testCase.wantErr {
					t.Fatalf("connect error = %v; want error: %t", err, testCase.wantErr)
				}
				if testCase.wantErr && !errors.Is(err, errRefused) {
					t.Fatalf("connect error = %v; want it to wrap the dials' errors", err)
				}
				if dialed := dialer.takeDialed(); !slices.Equal(dialed, testCase.dialed) {
					t.Fatalf("dialed %v; want %v", dialed, testCase.dialed)
				}
				// What is left has to cover the exchange.
				if deadline, _ := ctx.Deadline(); time.Until(deadline) < time.Second {
					t.Fatalf("%v left for the exchange; want at least 1s", time.Until(deadline))
				}
			})
		})
	}
}

// An address that failed is passed over until its retry is due, then tried
// again and, once reached, preferred again.
func TestUpstreams_FailedAddressIsRetriedLater(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dialer := &fakeDialer{down: map[string]bool{firstAddress: true}}
		servers := newUpstreams([]string{firstAddress, secondAddress}, dialer.dial)

		connect := func(step string, want ...string) {
			t.Helper()
			if _, err := servers.connect(t.Context()); err != nil {
				t.Fatalf("%s: connect: %v", step, err)
			}
			if dialed := dialer.takeDialed(); !slices.Equal(dialed, want) {
				t.Fatalf("%s: dialed %v; want %v", step, dialed, want)
			}
		}

		connect("first failure", firstAddress, secondAddress)
		connect("remembered", secondAddress)
		time.Sleep(upstreamRetryInterval)
		connect("retried, still down", firstAddress, secondAddress)
		connect("remembered again", secondAddress)

		dialer.setDown(firstAddress, false)
		connect("back, not yet retried", secondAddress)
		time.Sleep(upstreamRetryInterval)
		connect("retried, back", firstAddress)
		connect("preferred again", firstAddress)

		// With the second failing too, one known to fail is still tried.
		dialer.setDown(firstAddress, true)
		connect("down again", firstAddress, secondAddress)
		dialer.setDown(firstAddress, false)
		dialer.setDown(secondAddress, true)
		connect("the remembered one is the last resort", secondAddress, firstAddress)
	})
}

// When a failed address is due a retry, one request finds out whether it is
// back; those beside it are not made to wait too.
func TestUpstreams_OneRequestRetries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dialer := &fakeDialer{stalled: map[string]bool{firstAddress: true}}
		servers := newUpstreams([]string{firstAddress, secondAddress}, dialer.dial)
		if _, err := servers.connect(t.Context()); err != nil {
			t.Fatalf("connect: %v", err)
		}
		dialer.takeDialed()
		time.Sleep(upstreamRetryInterval)

		var group sync.WaitGroup
		for range 10 {
			group.Go(func() {
				if _, err := servers.connect(t.Context()); err != nil {
					t.Errorf("connect: %v", err)
				}
			})
		}
		group.Wait()

		var retries int
		for _, address := range dialer.takeDialed() {
			if address == firstAddress {
				retries++
			}
		}
		if retries != 1 {
			t.Fatalf("%d of 10 requests retried the failed address; want 1", retries)
		}
	})
}

// A caller that gave up says nothing of the address it was dialing.
func TestUpstreams_CancelledDialIsNotAFailure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dialer := &fakeDialer{stalled: map[string]bool{firstAddress: true}}
		servers := newUpstreams([]string{firstAddress, secondAddress}, dialer.dial)

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(100*time.Millisecond, cancel)
		if _, err := servers.connect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("connect error = %v; want context.Canceled", err)
		}
		if dialed := dialer.takeDialed(); !slices.Equal(dialed, []string{firstAddress}) {
			t.Fatalf("dialed %v; want only the first", dialed)
		}
		if order := servers.order(); order[0] != firstAddress {
			t.Fatalf("order after a cancelled dial = %v; want the first still preferred", order)
		}
	})
}

func TestNew_ServerAddresses(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		mode      string
		addresses []string
		wantErr   bool
		wantIs    error
	}{
		{name: "one", mode: "dot", addresses: []string{firstAddress}},
		{name: "two", mode: "dot", addresses: []string{firstAddress, secondAddress}},
		{name: "ipv6", mode: "dot", addresses: []string{"[2001:db8::1]:853"}},
		{name: "none", mode: "dot", wantErr: true},
		{name: "empty", mode: "dot", addresses: []string{""}, wantErr: true},
		{name: "fallback without a port", mode: "dot", addresses: []string{firstAddress, "192.0.2.2"}, wantErr: true},
		{name: "fallback with an empty port", mode: "dot", addresses: []string{firstAddress, "192.0.2.2:"}, wantErr: true},
		{name: "fallback without a host", mode: "dot", addresses: []string{firstAddress, ":853"}, wantErr: true},
		{name: "one over doq", mode: "doq", addresses: []string{firstAddress}},
		{name: "two over doq", mode: "doq", addresses: []string{firstAddress, secondAddress}, wantErr: true, wantIs: dnsResolverErrors.ErrMultipleServers},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(t.Context(), testCase.mode, testCase.addresses, testServerName)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("new error = %v; want error: %t", err, testCase.wantErr)
			}
			if testCase.wantIs != nil && !errors.Is(err, testCase.wantIs) {
				t.Fatalf("new error = %v; want %v", err, testCase.wantIs)
			}
		})
	}
}

func newFailoverResolver(t *testing.T, roots *x509.CertPool, addresses ...string) *Resolver {
	t.Helper()
	resolver, err := New(
		t.Context(), "dot", addresses, testServerName,
		resolver_config.WithMinIdleConnections(0),
		resolver_config.WithIdleTimeout(time.Minute),
		resolver_config.WithKeepAliveInterval(0),
	)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}
	resolver.DotConfig.Client.TLSConfig.RootCAs = roots
	t.Cleanup(func() { _ = resolver.Close() })
	return resolver
}

// refusingAddress is an address nothing listens on.
func refusingAddress(t *testing.T) string {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}

func TestServeDNS_FailsOver(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		first func(t *testing.T) string
	}{
		{name: "refused", first: refusingAddress},
		{name: "handshake never answered", first: func(t *testing.T) string { return startStalledUpstream(t).address }},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			second := startUpstream(t, answerWith("198.51.100.2"))
			resolver := newFailoverResolver(t, second.roots, testCase.first(t), second.address)

			reply := ask(resolver, "udp", newQuery("name.example.", dns.TypeA))
			if reply == nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
				t.Fatalf("reply = %v; want the second server's answer", reply)
			}
			if a, ok := reply.Answer[0].(*dns.A); !ok || a.A.String() != "198.51.100.2" {
				t.Fatalf("answer = %v; want 198.51.100.2", reply.Answer[0])
			}
		})
	}
}

// The outage of 2026-12-27: the upstream drops the pooled connection a request
// is given and refuses the next. The log line is read as Elasticsearch would,
// which refuses a key given twice.
//
//nolint:paralleltest // It replaces the default logger.
func TestServeDNS_FailsOverFromAPooledConnection(t *testing.T) {
	sink := new(lockedBuffer)
	previous := slog.Default()
	slog.SetDefault(productionLogger(sink))
	t.Cleanup(func() { slog.SetDefault(previous) })

	first := startUpstream(t, answerWith("198.51.100.1"))
	second := startUpstream(t, answerWith("198.51.100.2"))
	resolver := newFailoverResolver(t, first.roots, first.address, second.address)
	if reply := ask(resolver, "udp", newQuery("before.example.", dns.TypeA)); reply == nil || reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("before: rcode = %s; want NOERROR", rcodeOf(reply))
	}
	if second.accepted.Load() != 0 {
		t.Fatal("the second server was dialed while the first was up")
	}

	first.stop(t)
	resolver.DotConfig.Client.TLSConfig.RootCAs = second.roots

	reply := ask(resolver, "udp", newQuery("after.example.", dns.TypeA))
	if reply == nil || reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("after: rcode = %s; want NOERROR from the second server", rcodeOf(reply))
	}

	host, port, err := net.SplitHostPort(first.address)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	var found int
	for _, line := range sink.lines() {
		if !strings.Contains(line, "dns_upstream_failed") {
			continue
		}
		found++
		assertUniqueKeys(t, line)

		var document struct {
			Server struct {
				Address string      `json:"address"`
				Ip      string      `json:"ip"`
				Port    json.Number `json:"port"`
			} `json:"server"`
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &document); err != nil {
			t.Fatalf("unmarshal %s: %v", line, err)
		}
		if document.Server.Address != host || document.Server.Ip != host || document.Server.Port.String() != port {
			t.Errorf("server = %+v; want %s", document.Server, first.address)
		}
		if !strings.Contains(line, "connection refused") {
			t.Errorf("the line does not say why: %s", line)
		}
	}
	if found != 1 {
		t.Fatalf("%d lines tell of the failed upstream; want 1", found)
	}
}

// assertUniqueKeys fails when the object on line gives a top-level key twice.
func assertUniqueKeys(t *testing.T, line string) {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(line))
	if _, err := decoder.Token(); err != nil {
		t.Fatalf("token: %v", err)
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			t.Fatalf("token: %v", err)
		}
		key, _ := token.(string)
		if seen[key] {
			t.Errorf("key %q is given twice: %s", key, line)
		}
		seen[key] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			t.Fatalf("decode %q: %v", key, err)
		}
	}
}
