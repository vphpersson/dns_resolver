package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	dnsUtilsContext "github.com/altshiftab/dns_utils/pkg/context"
	dnsUtilsTypes "github.com/altshiftab/dns_utils/pkg/types"
	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/miekg/dns"
)

const (
	// failoverDialTimeout bounds dialing an address that has another to fall
	// back on. It leaves room for one retransmitted SYN, sent after a second.
	failoverDialTimeout = 1500 * time.Millisecond
	// upstreamRetryInterval is how long an address that could not be dialed is
	// tried only after the others.
	upstreamRetryInterval = 30 * time.Second
)

type dialFunc func(ctx context.Context, address string) (*dns.Conn, error)

// upstreams dials the first of the upstream's addresses that can be reached,
// in order of preference, remembering for a while which could not.
type upstreams struct {
	addresses []string
	dial      dialFunc

	mutex sync.Mutex
	// retryAt holds the addresses whose last dial failed, by when each is next
	// tried in its order of preference.
	retryAt map[string]time.Time
}

func newUpstreams(addresses []string, dial dialFunc) *upstreams {
	return &upstreams{addresses: addresses, dial: dial, retryAt: make(map[string]time.Time)}
}

// checkServerAddresses reports an address that could never be dialed. A
// mistyped fallback would otherwise show only once it was needed.
func checkServerAddresses(addresses []string) error {
	if len(addresses) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("dns servers"))
	}
	for _, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return altshiftErrors.NewWithTrace(fmt.Errorf("net split host port: %w", err), address)
		}
		if host == "" {
			return altshiftErrors.NewWithTrace(empty_error.New("dns server host"), address)
		}
		if port == "" {
			return altshiftErrors.NewWithTrace(empty_error.New("dns server port"), address)
		}
	}
	return nil
}

// order returns the addresses in the order to try them: those not known to
// fail by preference, then the rest. An address due a retry is put first for
// one caller only, so that if it is still down, one request waits for it.
func (u *upstreams) order() []string {
	u.mutex.Lock()
	defer u.mutex.Unlock()

	now := time.Now()
	ordered := make([]string, 0, len(u.addresses))
	var failed []string
	for _, address := range u.addresses {
		retryAt, ok := u.retryAt[address]
		if ok && now.Before(retryAt) {
			failed = append(failed, address)
			continue
		}
		if ok {
			u.retryAt[address] = now.Add(upstreamRetryInterval)
		}
		ordered = append(ordered, address)
	}
	return append(ordered, failed...)
}

// markFailed records that address could not be dialed, reporting whether that
// is news.
func (u *upstreams) markFailed(address string) bool {
	u.mutex.Lock()
	defer u.mutex.Unlock()

	_, known := u.retryAt[address]
	u.retryAt[address] = time.Now().Add(upstreamRetryInterval)
	return !known
}

// markReached records that address was dialed, reporting whether it had been
// failing.
func (u *upstreams) markReached(address string) bool {
	u.mutex.Lock()
	defer u.mutex.Unlock()

	_, known := u.retryAt[address]
	delete(u.retryAt, address)
	return known
}

// connect returns a connection to the first address that can be dialed.
func (u *upstreams) connect(ctx context.Context) (*dns.Conn, error) {
	if len(u.addresses) == 1 {
		return u.dial(ctx, u.addresses[0])
	}

	// The logged event is the address's, not the question's. The question's DNS
	// context would add a second server object once it has seen an exchange.
	logCtx := dnsUtilsContext.WithDnsContextValue(ctx, &dnsUtilsTypes.DnsContext{})

	addresses := u.order()
	var dialErrors []error
	for i, address := range addresses {
		connection, err := u.dialWithin(ctx, address, len(addresses)-i-1)
		if err == nil {
			if u.markReached(address) {
				slog.InfoContext(
					logCtx,
					"",
					upstreamAttr(address),
					makeEventGroup(
						"dns_upstream_recovered",
						"An upstream DNS server that could not be reached was reached again.",
						"success",
						"connection", "info",
					),
				)
			}
			return connection, nil
		}
		dialErrors = append(dialErrors, err)

		// The caller giving up says nothing of the address.
		if ctx.Err() != nil {
			break
		}
		if u.markFailed(address) {
			slog.WarnContext(
				altshiftContext.WithError(logCtx, err),
				"",
				upstreamAttr(address),
				makeEventGroup(
					"dns_upstream_failed",
					"An upstream DNS server could not be reached; the others are tried before it for a while.",
					"failure",
					"connection", "error",
				),
			)
		}
	}
	return nil, errors.Join(dialErrors...)
}

// dialWithin dials address, leaving time for the remaining addresses and for
// the exchange itself.
func (u *upstreams) dialWithin(ctx context.Context, address string, remaining int) (*dns.Conn, error) {
	if remaining == 0 {
		return u.dial(ctx, address)
	}

	timeout := failoverDialTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)/time.Duration(remaining+2))
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return u.dial(dialCtx, address)
}

// upstreamAttr names an upstream address by ECS's server fields.
func upstreamAttr(address string) slog.Attr {
	host, portString, err := net.SplitHostPort(address)
	if err != nil {
		return slog.Group("server", slog.String("address", address))
	}
	attrs := []any{slog.String("address", host)}
	if net.ParseIP(host) != nil {
		attrs = append(attrs, slog.String("ip", host))
	}
	if port, err := strconv.Atoi(portString); err == nil {
		attrs = append(attrs, slog.Int("port", port))
	}
	return slog.Group("server", attrs...)
}
