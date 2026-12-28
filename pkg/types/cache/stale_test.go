package cache

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func negativeMsg(name string, rcode int) *dns.Msg {
	m := msgWithRcode(name, rcode)
	m.Ns = []dns.RR{soa("example.", 60, 60)}
	return m
}

// An answer is kept past its expiry for GetStale alone, as long as the cache is
// told to, and by the janitor as by a lookup.
func TestGetStale(t *testing.T) {
	t.Parallel()

	const name = "a.example."
	testCases := []struct {
		name    string
		options []Option
		message *dns.Msg
		// expiredFor is how long after the answer expired it is asked for.
		expiredFor time.Duration
		want       bool
	}{
		{name: "just expired", message: answerMsg(name, 60), expiredFor: time.Second, want: true},
		{name: "within the default", message: answerMsg(name, 60), expiredFor: 23 * time.Hour, want: true},
		{name: "past the default", message: answerMsg(name, 60), expiredFor: 24 * time.Hour},
		{name: "within the option", options: []Option{WithMaxStale(time.Hour)}, message: answerMsg(name, 60), expiredFor: 59 * time.Minute, want: true},
		{name: "past the option", options: []Option{WithMaxStale(time.Hour)}, message: answerMsg(name, 60), expiredFor: time.Hour},
		{name: "none kept", options: []Option{WithMaxStale(0)}, message: answerMsg(name, 60), expiredFor: time.Second},
		{name: "negative option keeps the default", options: []Option{WithMaxStale(-1)}, message: answerMsg(name, 60), expiredFor: time.Hour, want: true},
		{name: "no records of the type", message: negativeMsg(name, dns.RcodeSuccess), expiredFor: time.Second, want: true},
		{name: "no such name", message: negativeMsg(name, dns.RcodeNameError), expiredFor: time.Second},
	}

	for _, testCase := range testCases {
		for _, swept := range []bool{false, true} {
			t.Run(testCase.name+map[bool]string{false: "", true: ", swept"}[swept], func(t *testing.T) {
				t.Parallel()

				synctest.Test(t, func(t *testing.T) {
					c := New(testCase.options...)
					if !c.Set(keyFor(name), testCase.message, nil) {
						t.Fatal("the answer was not cached")
					}
					time.Sleep(time.Minute + testCase.expiredFor)

					if swept {
						// The janitor leaves an entry at the very end of its time to the next round.
						time.Sleep(time.Nanosecond)
						c.sweep()
						if entries := c.Stats().Entries; (entries == 1) != testCase.want {
							t.Fatalf("entries after the sweep = %d; want one kept: %t", entries, testCase.want)
						}
					}
					if _, ok, _ := c.Get(keyFor(name)); ok {
						t.Fatal("Get gave an expired answer")
					}

					message, ok, _ := c.GetStale(keyFor(name))
					if ok != testCase.want || (message != nil) != testCase.want {
						t.Fatalf("GetStale = %v, %t; want one: %t", message, ok, testCase.want)
					}
					wantHits := uint64(0)
					if testCase.want {
						wantHits = 1
					}
					if got := c.Stats().StaleHits; got != wantHits {
						t.Fatalf("stale hits = %d; want %d", got, wantHits)
					}
				})
			})
		}
	}
}

// What the upstream said last is what counts: an expired answer is not given
// once a newer one replaced it, cached itself or not. A failure says nothing
// of the name and leaves it.
func TestGetStale_Superseded(t *testing.T) {
	t.Parallel()

	const name = "a.example."
	truncated := answerMsg(name, 60)
	truncated.Truncated = true

	testCases := []struct {
		name string
		then func(c *Cache)
		want bool
	}{
		{name: "nothing since", then: func(*Cache) {}, want: true},
		{name: "a failure", then: func(c *Cache) { c.Set(keyFor(name), msgWithRcode(name, dns.RcodeServerFailure), nil) }, want: true},
		{name: "a truncated answer", then: func(c *Cache) { c.Set(keyFor(name), truncated, nil) }, want: true},
		{name: "no such name", then: func(c *Cache) { c.Set(keyFor(name), negativeMsg(name, dns.RcodeNameError), nil) }},
		{name: "no such name, uncached", then: func(c *Cache) { c.Set(keyFor(name), msgWithRcode(name, dns.RcodeNameError), nil) }},
		{name: "an answer not to be cached", then: func(c *Cache) { c.Set(keyFor(name), answerMsg(name, 0), nil) }},
		{name: "deleted", then: func(c *Cache) { c.DeleteName(name) }},
		{name: "flushed", then: func(c *Cache) { c.Flush() }},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				c := New()
				c.Set(keyFor(name), answerMsg(name, 60), nil)
				time.Sleep(time.Hour)
				testCase.then(c)
				time.Sleep(2 * time.Hour)

				if _, ok, _ := c.GetStale(keyFor(name)); ok != testCase.want {
					t.Fatalf("GetStale found one: %t; want %t", ok, testCase.want)
				}
			})
		})
	}
}
