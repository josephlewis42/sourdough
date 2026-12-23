package safehttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"code.dny.dev/ssrf"
)

const (
	DefaultHopTimeout   = 30 * time.Second
	DefaultMaxBodyBytes = 10 * (1024 * 1024) // 10 MiB
	DefaultMaxRedirects = 5
	DefaultDialTimeout  = 10 * time.Second
)

type AddrCheckResult int

const (
	// AddrCheckResultNext means use the next filter.
	AddrCheckResultNext AddrCheckResult = iota
	// AddrCheckResultAllow explicitly allows a request.
	AddrCheckResultAllow
	// AddrCheckResultDeny explicitly denies a request.
	AddrCheckResultDeny
)

var (
	// ErrBlocked is returned for blocked addresses.
	ErrBlocked = errors.New("safehttp: destination not allowed")

	// baseline SSRF guards, explicitly allow any port, but deny
	// non-TCP connections, and IANA special purposes IPV4/6 addresses.
	ssrfGuardian = ssrf.New(ssrf.WithAnyPort())
)

// Options for the client.
type Options struct {
	// CheckAddr is called back when an address is looked up.
	CheckAddr func(netip.Addr) AddrCheckResult

	// CheckHost returns error if the host should not be fetchable.
	CheckHost func(*url.URL) error

	// HopTimeout sets a timeout for each hop in a request.
	// A request may take up to `(MaxRedirects+1)*HopTimeout`.
	// Zero means DefaultHopTimeout.
	HopTimeout time.Duration

	// DialTimeout sets the timeout for address resolution and dialing.
	// Zero means DefaultDialTimeout.
	DialTimeout time.Duration

	// Maximum response body size to read in bytes.
	// Zero means to use DefaultMaxBodyBytes.
	MaxBodyBytes int64

	// MaxRedirects is the number of redirects to follow.
	MaxRedirects int

	// OnBlock is a callback called for each blocked address.
	OnBlock func(target, reason string)
}

func (opts *Options) setDefaults() {
	if opts.HopTimeout == 0 {
		opts.HopTimeout = DefaultHopTimeout
	}
	if opts.MaxBodyBytes == 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if opts.MaxRedirects == 0 {
		opts.MaxRedirects = DefaultMaxRedirects
	}
	if opts.DialTimeout == 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if nil == opts.CheckAddr {
		opts.CheckAddr = func(netip.Addr) AddrCheckResult {
			return AddrCheckResultNext
		}
	}
	if nil == opts.CheckHost {
		opts.CheckHost = func(*url.URL) error {
			return nil
		}
	}
}

// refuse calls OnBlock if set and returns a formatted error.
func (opts *Options) refuse(target, reason string) error {
	if opts.OnBlock != nil {
		opts.OnBlock(target, reason)
	}

	return fmt.Errorf("%w: %s (%s)", ErrBlocked, target, reason)
}

// dialerControl implements net.Dialer.Control and blocks
// denied requests
func (opts *Options) dialerControl(network, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return opts.refuse(address, "invalid address")
	}

	// Swap IPv4 in IPv6 to the ultimate destination for rule parsing.
	addr := addrPort.Addr().Unmap()
	if v4, ok := unmapEmbeddedIPv4(addr); ok {
		addr, network = v4, "tcp4"
	}

	switch opts.CheckAddr(addr) {
	case AddrCheckResultAllow: // Explicitly allowed.
		return nil
	case AddrCheckResultDeny: // Explicitly denied
		return opts.refuse(address, "denied by policy")
	case AddrCheckResultNext:
		// No decision, fall through to SSRF library.
		break
	}

	// SSRF fallback check
	target := netip.
		AddrPortFrom(addr, addrPort.Port()).
		String()
	if err := ssrfGuardian.Safe(network, target, nil); err != nil {
		return opts.refuse(address, err.Error())
	}

	// Passed both user specified route and SSRF library.
	return nil
}

// New returns a client that refuses blocked destinations.
func New(opts Options) (*http.Client, error) {
	opts.setDefaults()

	dialer := &net.Dialer{
		Timeout: opts.DialTimeout,
		Control: opts.dialerControl,
	}
	transport := &http.Transport{
		// Don't proxy, otherwise all dials go to the proxy and bypass protection.
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           20,
		IdleConnTimeout:        90 * time.Second,
	}
	return &http.Client{
		// The timeout is applied per request by limited, so WithLimits can
		// change it. http.Client.Timeout can't be changed per request.
		Transport: &limitedRoundTripper{
			next: transport,
			opts: opts,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if opts.MaxRedirects < 0 {
				return http.ErrUseLastResponse
			}
			if len(via) > opts.MaxRedirects {
				return opts.refuse(
					req.URL.String(),
					fmt.Sprintf("more than %d redirects", opts.MaxRedirects),
				)
			}
			return nil
		},
	}, nil
}

// Limits override a client's settings for the scope of a context.
// Zero fields keep defaults.
type Limits struct {
	HopTimeout   time.Duration
	MaxBodyBytes int64
}

type limitsKey struct{}

// WithLimits returns ctx carrying limits for requests made with it.
func WithLimits(ctx context.Context, limits Limits) context.Context {
	return context.WithValue(ctx, limitsKey{}, limits)
}

// limitedRoundTripper caps response bodies and timeouts.
type limitedRoundTripper struct {
	next http.RoundTripper
	opts Options
}

var _ http.RoundTripper = (*limitedRoundTripper)(nil)

func (l *limitedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return nil, l.opts.refuse(req.URL.String(), "only http and https are allowed")
	}
	if hostErr := l.opts.CheckHost(req.URL); hostErr != nil {
		return nil, l.opts.refuse(req.URL.String(), hostErr.Error())
	}

	max := l.opts.MaxBodyBytes
	timeout := l.opts.HopTimeout
	if overrideLimits, ok := req.Context().Value(limitsKey{}).(Limits); ok {
		if overrideLimits.MaxBodyBytes > 0 {
			max = overrideLimits.MaxBodyBytes
		}
		if overrideLimits.HopTimeout > 0 {
			timeout = overrideLimits.HopTimeout
		}
	}

	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	res, err := l.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	if res.ContentLength > max {
		res.Body.Close()
		cancel()
		return nil, &http.MaxBytesError{Limit: max}
	}
	res.Body = &cancelOnClose{
		ReadCloser: http.MaxBytesReader(nil, res.Body, max),
		cancel:     cancel,
	}
	return res, nil
}

// cancelOnClose ends the request's deadline when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	defer c.cancel()
	return c.ReadCloser.Close()
}
