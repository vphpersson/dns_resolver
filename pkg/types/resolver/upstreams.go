package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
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
	// failoverDialTimeout bounds reaching an address that has another to fall
	// back on.
	failoverDialTimeout = 1500 * time.Millisecond
	// failoverDialMinimum is the least time in which not being reached counts
	// against an address: a SYN lost is sent again after a second.
	failoverDialMinimum = 1200 * time.Millisecond
	// upstreamRetryInterval is how long an address that could not be reached is
	// tried only after the others.
	upstreamRetryInterval = 30 * time.Second
)

type (
	dialFunc func(ctx context.Context, address string) (*dns.Conn, error)
	// pingFunc reports whether the server at the other end of the connection
	// answers queries.
	pingFunc func(ctx context.Context, connection *dns.Conn) error
)

// upstreams connects to the first of the upstream's addresses that can be
// reached, in order of preference, remembering for a while which could not.
type upstreams struct {
	addresses []string
	dial      dialFunc
	ping      pingFunc

	mutex sync.Mutex
	// retryAt holds the addresses that could not be reached last time, by when
	// each is next tried in its order of preference.
	retryAt map[string]time.Time
	// suspects holds the addresses a query timed out on. A server can accept
	// connections and answer nothing, but a timeout can also be the name's
	// fault, so the next connection is pinged to tell.
	suspects map[string]struct{}
}

func newUpstreams(addresses []string, dial dialFunc, ping pingFunc) *upstreams {
	return &upstreams{
		addresses: addresses,
		dial:      dial,
		ping:      ping,
		retryAt:   make(map[string]time.Time),
		suspects:  make(map[string]struct{}),
	}
}

// checkServerAddresses reports an address that could never be dialed. A
// mistyped fallback would otherwise show only once it was needed.
func checkServerAddresses(ctx context.Context, addresses []string) error {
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
		portNumber, err := net.DefaultResolver.LookupPort(ctx, "tcp", port)
		if err != nil {
			return altshiftErrors.NewWithTrace(fmt.Errorf("lookup port: %w", err), address)
		}
		// An empty port is looked up as zero.
		if portNumber == 0 {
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
	var healthyAhead bool
	for _, address := range u.addresses {
		retryAt, ok := u.retryAt[address]
		switch {
		case !ok:
			healthyAhead = true
		case now.Before(retryAt):
			failed = append(failed, address)
			continue
		case healthyAhead:
			// Nothing will dial it to find out whether it is back, so what is
			// known of it lapses; its next failure is news again.
			delete(u.retryAt, address)
			u.suspects[address] = struct{}{}
		default:
			u.retryAt[address] = now.Add(upstreamRetryInterval)
		}
		ordered = append(ordered, address)
	}
	return append(ordered, failed...)
}

// suspect records that a query to the server at remoteAddress timed out,
// reporting whether there is another to turn to. An address given as a
// hostname is not recognised by it.
func (u *upstreams) suspect(remoteAddress net.Addr) bool {
	if u == nil || len(u.addresses) < 2 || remoteAddress == nil {
		return false
	}
	remote, err := netip.ParseAddrPort(remoteAddress.String())
	if err != nil {
		return false
	}
	for _, address := range u.addresses {
		if addrPort, err := netip.ParseAddrPort(address); err == nil && addrPort == remote {
			u.mutex.Lock()
			u.suspects[address] = struct{}{}
			u.mutex.Unlock()
			return true
		}
	}
	return false
}

// mustPing reports whether a connection to address proves nothing until a
// query is answered over it.
func (u *upstreams) mustPing(address string) bool {
	u.mutex.Lock()
	defer u.mutex.Unlock()

	_, failed := u.retryAt[address]
	_, suspected := u.suspects[address]
	return failed || suspected
}

// markFailed records that address could not be reached, reporting whether that
// is news.
func (u *upstreams) markFailed(address string) bool {
	u.mutex.Lock()
	defer u.mutex.Unlock()

	_, known := u.retryAt[address]
	u.retryAt[address] = time.Now().Add(upstreamRetryInterval)
	return !known
}

// markReached records that address was reached, reporting whether it had been
// failing.
func (u *upstreams) markReached(address string) bool {
	u.mutex.Lock()
	defer u.mutex.Unlock()

	_, known := u.retryAt[address]
	delete(u.retryAt, address)
	delete(u.suspects, address)
	return known
}

// connect returns a connection to the first address that can be reached.
func (u *upstreams) connect(ctx context.Context) (*dns.Conn, error) {
	if len(u.addresses) == 1 {
		return u.dial(ctx, u.addresses[0])
	}

	// The logged event is the address's, not the question's. The question's DNS
	// context would add a second server object once it has seen an exchange.
	logCtx := dnsUtilsContext.WithDnsContextValue(ctx, &dnsUtilsTypes.DnsContext{})

	addresses := u.order()
	var reachErrors []error
	for i, address := range addresses {
		connection, conclusive, err := u.reachWithin(ctx, address, len(addresses)-i-1)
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
		reachErrors = append(reachErrors, err)

		// The caller giving up says nothing of the address.
		if ctx.Err() != nil {
			break
		}
		if conclusive && u.markFailed(address) {
			slog.WarnContext(
				altshiftContext.WithError(logCtx, err),
				"",
				upstreamAttr(address),
				makeEventGroup(
					"dns_upstream_failed",
					"An upstream DNS server did not connect or did not answer; the others are tried before it for a while.",
					"failure",
					"connection", "error",
				),
			)
		}
	}
	return nil, errors.Join(reachErrors...)
}

// reachWithin reaches address, leaving time for the remaining addresses and for
// the exchange itself. The bool reports whether a failure is the address's, as
// against too little time having been left for it.
func (u *upstreams) reachWithin(ctx context.Context, address string, remaining int) (*dns.Conn, bool, error) {
	if remaining == 0 {
		connection, err := u.reach(ctx, address)
		return connection, true, err
	}

	timeout := failoverDialTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)/time.Duration(remaining+2))
	}
	reachCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := u.reach(reachCtx, address)
	return connection, timeout >= failoverDialMinimum || !isTimeout(err), err
}

// reach dials address and, where a connection alone would not show that the
// server answers, asks it something.
func (u *upstreams) reach(ctx context.Context, address string) (*dns.Conn, error) {
	mustPing := u.mustPing(address)
	connection, err := u.dial(ctx, address)
	if err != nil || !mustPing {
		return connection, err
	}
	if err := u.ping(ctx, connection); err != nil {
		_ = connection.Close()
		return nil, altshiftErrors.New(fmt.Errorf("ping: %w", err), address)
	}
	return connection, nil
}

// isTimeout reports whether err is of time having run out.
func isTimeout(err error) bool {
	netErr, ok := errors.AsType[net.Error](err)
	return ok && netErr.Timeout()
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
