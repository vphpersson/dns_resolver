package resolver

import (
	"dns_resolver/pkg/types/cache"
	"dns_resolver/pkg/types/resolver_config"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// keepExpired caches the answer to a query for name's A record as of an hour
// ago, by when it has expired.
func keepExpired(t *testing.T, r *Resolver, name string, answer answerFunc) {
	t.Helper()
	then := time.Now().Add(-time.Hour)
	key := cache.Key{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if !r.Cache.Set(key, answer(newQuery(name, dns.TypeA)), &then) {
		t.Fatal("the answer was not cached")
	}
}

// With the upstream out of reach, a name is answered from its expired answer,
// for a short time, rather than with SERVFAIL. What the upstream does answer,
// be it SERVFAIL, is passed on.
func TestServeDNS_Stale(t *testing.T) {
	t.Parallel()

	const name = "name.example."
	kept := answerWith("192.0.2.1")

	testCases := []struct {
		name string
		// kept is the expired answer, if any.
		kept answerFunc
		// answer is the upstream's; without one it is out of reach.
		answer    answerFunc
		listed    string
		options   []resolver_config.Option
		wantRcode int
		wantA     string
		wantStale uint64
		wantFail  uint64
	}{
		{name: "out of reach", kept: kept, wantA: "192.0.2.1", wantStale: 1},
		{name: "out of reach, nothing kept", wantRcode: dns.RcodeServerFailure, wantFail: 1},
		{
			name: "out of reach, keeping none", kept: kept,
			options:   []resolver_config.Option{resolver_config.WithCacheMaxStale(0)},
			wantRcode: dns.RcodeServerFailure, wantFail: 1,
		},
		{name: "answering", kept: kept, answer: answerWith("198.51.100.2"), wantA: "198.51.100.2"},
		{name: "answering SERVFAIL", kept: kept, answer: answerRcode(dns.RcodeServerFailure), wantRcode: dns.RcodeServerFailure, wantFail: 1},
		{name: "blocked since", kept: answerCname("tracker.bad.example."), listed: "bad.example.", wantStale: 1},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			answer := testCase.answer
			if answer == nil {
				answer = answerWith("198.51.100.99")
			}
			upstream := startUpstream(t, answer)
			resolver := newTestResolver(t, upstream, testCase.options...)
			if testCase.answer == nil {
				upstream.stop(t)
			}
			if testCase.listed != "" {
				blocklist := &testBlocklist{}
				blocklist.add(testCase.listed)
				resolver.SetBlocklist("test", blocklist)
			}
			if testCase.kept != nil {
				keepExpired(t, resolver, name, testCase.kept)
			}

			reply := ask(resolver, "udp", newQuery(name, dns.TypeA))
			if reply == nil || reply.Rcode != testCase.wantRcode {
				t.Fatalf("rcode = %s; want %s", rcodeOf(reply), dns.RcodeToString[testCase.wantRcode])
			}
			if testCase.listed != "" && !isBlockedReply(reply) {
				t.Fatalf("reply = %v; want it blocked", reply)
			}
			if testCase.wantA != "" {
				if len(reply.Answer) != 1 {
					t.Fatalf("answer = %v; want one record", reply.Answer)
				}
				a, ok := reply.Answer[0].(*dns.A)
				if !ok || a.A.String() != testCase.wantA {
					t.Fatalf("answer = %v; want %s", reply.Answer[0], testCase.wantA)
				}
				if testCase.wantStale == 1 && a.Hdr.Ttl != 30 {
					t.Fatalf("ttl = %d; want 30", a.Hdr.Ttl)
				}
			}

			metrics := resolver.Metrics()
			if metrics.StaleAnswered != testCase.wantStale || metrics.ResponseServfail != testCase.wantFail {
				t.Fatalf(
					"stale answered = %d, servfail = %d; want %d and %d",
					metrics.StaleAnswered, metrics.ResponseServfail, testCase.wantStale, testCase.wantFail,
				)
			}
		})
	}
}

// A request refused for the requests already waiting on the upstream, in all
// or of its client, is answered from an expired answer too, and at once.
func TestServeDNS_StaleWhenOverloaded(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		option resolver_config.Option
	}{
		{name: "in all", option: resolver_config.WithMaxInFlight(1)},
		{name: "of the client", option: resolver_config.WithMaxInFlightPerClient(1)},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			upstream := startUpstream(t, func(*dns.Msg) *dns.Msg { return nil })
			resolver := newTestResolver(t, upstream, testCase.option, resolver_config.WithRequestTimeout(2*time.Second))
			keepExpired(t, resolver, "name.example.", answerWith("192.0.2.1"))

			slow := make(chan *dns.Msg, 1)
			go func() { slow <- ask(resolver, "udp", newQuery("slow.example.", dns.TypeA)) }()
			waitFor(t, "the slow query to reach the upstream", func() bool { return upstream.receivedFor("slow.example.") > 0 })

			start := time.Now()
			reply := ask(resolver, "udp", newQuery("name.example.", dns.TypeA))
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Fatalf("reply took %s; want it at once", elapsed)
			}
			if reply == nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
				t.Fatalf("reply = %v; want the expired answer", reply)
			}
			if sent := upstream.receivedFor("name.example."); sent != 0 {
				t.Fatalf("the refused query reached the upstream %d times", sent)
			}
			<-slow
		})
	}
}
