package safehttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowLoopback lets clients reach httptest servers, which listen on 127.0.0.1.
func allowLoopback(addr netip.Addr) AddrCheckResult {
	if addr.IsLoopback() {
		return AddrCheckResultAllow
	}
	return AddrCheckResultNext
}

// newTestServer serves the paths the client tests request.
func newTestServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ten-bytes":
			io.WriteString(w, "0123456789") // small writes get a Content-Length
		case "/ten-bytes-streamed":
			w.(http.Flusher).Flush() // flushing first means no Content-Length
			io.WriteString(w, "0123456789")
		case "/slow":
			time.Sleep(150 * time.Millisecond)
			io.WriteString(w, "late")
		case "/hops":
			// Redirects n times before answering.
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))
			if n > 0 {
				http.Redirect(w, r, "/hops?n="+strconv.Itoa(n-1), http.StatusFound)
				return
			}
			io.WriteString(w, "arrived")
		case "/redirect-private":
			http.Redirect(w, r, "http://10.0.0.1/", http.StatusFound)
		case "/redirect-file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// get fetches u and reads the whole body, returning what was read even on error.
func get(ctx context.Context, client *http.Client, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return string(body), err
}

func TestOptions_setDefaults(t *testing.T) {
	cases := map[string]struct {
		opts             Options
		wantHopTimeout   time.Duration
		wantDialTimeout  time.Duration
		wantMaxBodyBytes int64
		wantMaxRedirects int
	}{
		"zero values get defaults": {
			opts:             Options{},
			wantHopTimeout:   DefaultHopTimeout,
			wantDialTimeout:  DefaultDialTimeout,
			wantMaxBodyBytes: DefaultMaxBodyBytes,
			wantMaxRedirects: DefaultMaxRedirects,
		},
		"set values are kept": {
			opts: Options{
				HopTimeout:   time.Minute,
				DialTimeout:  3 * time.Second,
				MaxBodyBytes: 42,
				MaxRedirects: 2,
			},
			wantHopTimeout:   time.Minute,
			wantDialTimeout:  3 * time.Second,
			wantMaxBodyBytes: 42,
			wantMaxRedirects: 2,
		},
		"negative MaxRedirects is kept to disable redirects": {
			opts:             Options{MaxRedirects: -1},
			wantHopTimeout:   DefaultHopTimeout,
			wantDialTimeout:  DefaultDialTimeout,
			wantMaxBodyBytes: DefaultMaxBodyBytes,
			wantMaxRedirects: -1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.opts.setDefaults()

			assert.Equal(t, tc.wantHopTimeout, tc.opts.HopTimeout, "HopTimeout")
			assert.Equal(t, tc.wantDialTimeout, tc.opts.DialTimeout, "DialTimeout")
			assert.Equal(t, tc.wantMaxBodyBytes, tc.opts.MaxBodyBytes, "MaxBodyBytes")
			assert.Equal(t, tc.wantMaxRedirects, tc.opts.MaxRedirects, "MaxRedirects")
		})
	}
}

func TestOptions_setDefaults_checks(t *testing.T) {
	t.Run("missing checks defer to the SSRF guard", func(t *testing.T) {
		opts := Options{}
		opts.setDefaults()

		assert.Equal(t, AddrCheckResultNext, opts.CheckAddr(netip.MustParseAddr("8.8.8.8")))
		assert.NoError(t, opts.CheckHost(&url.URL{Scheme: "https", Host: "example.com"}))
	})

	t.Run("set checks are kept", func(t *testing.T) {
		opts := Options{
			CheckAddr: func(netip.Addr) AddrCheckResult { return AddrCheckResultDeny },
			CheckHost: func(*url.URL) error { return errors.New("no") },
		}
		opts.setDefaults()

		assert.Equal(t, AddrCheckResultDeny, opts.CheckAddr(netip.MustParseAddr("8.8.8.8")))
		assert.EqualError(t, opts.CheckHost(&url.URL{Scheme: "https", Host: "example.com"}), "no")
	})
}

func TestOptions_refuse(t *testing.T) {
	cases := map[string]struct {
		onBlock bool
	}{
		"without OnBlock": {onBlock: false},
		"with OnBlock":    {onBlock: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var gotTarget, gotReason string
			opts := Options{}
			if tc.onBlock {
				opts.OnBlock = func(target, reason string) {
					gotTarget, gotReason = target, reason
				}
			}

			err := opts.refuse("10.0.0.1:80", "private")

			assert.ErrorIs(t, err, ErrBlocked)
			assert.EqualError(t, err, "safehttp: destination not allowed: 10.0.0.1:80 (private)")
			if tc.onBlock {
				assert.Equal(t, "10.0.0.1:80", gotTarget)
				assert.Equal(t, "private", gotReason)
			}
		})
	}
}

func TestOptions_dialerControl_allowed(t *testing.T) {
	cases := map[string]struct {
		checkAddr func(netip.Addr) AddrCheckResult
		network   string
		address   string
	}{
		"public IPv4":                   {network: "tcp4", address: "8.8.8.8:443"},
		"public IPv4 on any port":       {network: "tcp4", address: "8.8.8.8:8080"},
		"public IPv4 near 10/8":         {network: "tcp4", address: "93.184.216.34:443"},
		"just outside 172.16/12":        {network: "tcp4", address: "172.32.0.1:443"},
		"just outside 100.64/10":        {network: "tcp4", address: "100.128.0.1:443"},
		"just outside 192.0.0/24":       {network: "tcp4", address: "192.0.1.1:443"},
		"public IPv6":                   {network: "tcp6", address: "[2606:4700:4700::1111]:443"},
		"another public IPv6":           {network: "tcp6", address: "[2a00:1450:4001::1]:443"},
		"NAT64 of a public IPv4":        {network: "tcp6", address: "[64:ff9b::808:808]:443"},
		"6to4 of a public IPv4":         {network: "tcp6", address: "[2002:0808:0808::1]:443"},
		"IPv4-mapped public IPv6":       {network: "tcp6", address: "[::ffff:8.8.8.8]:443"},
		"loopback allowed by CheckAddr": {checkAddr: allowLoopback, network: "tcp4", address: "127.0.0.1:443"},
		"CheckAddr sees IPv4 inside an IPv4-mapped address": {
			checkAddr: allowLoopback,
			network:   "tcp6",
			address:   "[::ffff:127.0.0.1]:443",
		},
		"CheckAddr sees IPv4 inside a NAT64 address": {
			checkAddr: allowLoopback,
			network:   "tcp6",
			address:   "[64:ff9b::7f00:1]:443",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			opts := Options{CheckAddr: tc.checkAddr}
			opts.setDefaults()

			err := opts.dialerControl(tc.network, tc.address, nil)

			assert.NoError(t, err)
		})
	}
}

func TestOptions_dialerControl_blocked(t *testing.T) {
	denyAll := func(netip.Addr) AddrCheckResult { return AddrCheckResultDeny }
	allowNAT64Prefix := func(addr netip.Addr) AddrCheckResult {
		if netip.MustParsePrefix("64:ff9b::/96").Contains(addr) {
			return AddrCheckResultAllow
		}
		return AddrCheckResultNext
	}

	cases := map[string]struct {
		checkAddr  func(netip.Addr) AddrCheckResult
		network    string
		address    string
		wantReason string
	}{
		"this network":               {network: "tcp4", address: "0.0.0.0:443", wantReason: "prohibited IP address"},
		"private 10/8":               {network: "tcp4", address: "10.1.2.3:443", wantReason: "prohibited IP address"},
		"carrier-grade NAT":          {network: "tcp4", address: "100.64.0.1:443", wantReason: "prohibited IP address"},
		"loopback":                   {network: "tcp4", address: "127.0.0.1:443", wantReason: "prohibited IP address"},
		"top of loopback":            {network: "tcp4", address: "127.255.255.254:443", wantReason: "prohibited IP address"},
		"cloud metadata":             {network: "tcp4", address: "169.254.169.254:80", wantReason: "prohibited IP address"},
		"private 172.16/12":          {network: "tcp4", address: "172.16.0.1:443", wantReason: "prohibited IP address"},
		"top of private 172.16/12":   {network: "tcp4", address: "172.31.255.255:443", wantReason: "prohibited IP address"},
		"IETF protocol assignments":  {network: "tcp4", address: "192.0.0.8:443", wantReason: "prohibited IP address"},
		"TEST-NET-1":                 {network: "tcp4", address: "192.0.2.1:443", wantReason: "prohibited IP address"},
		"private 192.168/16":         {network: "tcp4", address: "192.168.1.1:443", wantReason: "prohibited IP address"},
		"benchmarking":               {network: "tcp4", address: "198.18.0.1:443", wantReason: "prohibited IP address"},
		"TEST-NET-2":                 {network: "tcp4", address: "198.51.100.7:443", wantReason: "prohibited IP address"},
		"TEST-NET-3":                 {network: "tcp4", address: "203.0.113.9:443", wantReason: "prohibited IP address"},
		"multicast":                  {network: "tcp4", address: "224.0.0.1:443", wantReason: "prohibited IP address"},
		"admin-scoped multicast":     {network: "tcp4", address: "239.1.1.1:443", wantReason: "prohibited IP address"},
		"reserved 240/4":             {network: "tcp4", address: "240.0.0.1:443", wantReason: "prohibited IP address"},
		"broadcast":                  {network: "tcp4", address: "255.255.255.255:443", wantReason: "prohibited IP address"},
		"loopback on another port":   {network: "tcp4", address: "127.0.0.1:8080", wantReason: "prohibited IP address"},
		"IPv6 unspecified":           {network: "tcp6", address: "[::]:443", wantReason: "prohibited IP address"},
		"IPv6 loopback":              {network: "tcp6", address: "[::1]:443", wantReason: "prohibited IP address"},
		"IPv4-compatible loopback":   {network: "tcp6", address: "[::127.0.0.1]:443", wantReason: "prohibited IP address"},
		"IPv4-mapped loopback":       {network: "tcp6", address: "[::ffff:127.0.0.1]:443", wantReason: "prohibited IP address"},
		"IPv4-mapped metadata":       {network: "tcp6", address: "[::ffff:169.254.169.254]:443", wantReason: "prohibited IP address"},
		"IPv4-translated loopback":   {network: "tcp6", address: "[::ffff:0:7f00:1]:443", wantReason: "prohibited IP address"},
		"unique local fc00::/8":      {network: "tcp6", address: "[fc00::1]:443", wantReason: "prohibited IP address"},
		"unique local fd00::/8":      {network: "tcp6", address: "[fd12:3456::1]:443", wantReason: "prohibited IP address"},
		"link local":                 {network: "tcp6", address: "[fe80::1]:443", wantReason: "prohibited IP address"},
		"site local":                 {network: "tcp6", address: "[fec0::1]:443", wantReason: "prohibited IP address"},
		"IPv6 multicast":             {network: "tcp6", address: "[ff02::1]:443", wantReason: "prohibited IP address"},
		"IPv6 documentation":         {network: "tcp6", address: "[2001:db8::1]:443", wantReason: "prohibited IP address"},
		"IPv6 documentation 3fff/20": {network: "tcp6", address: "[3fff::1]:443", wantReason: "prohibited IP address"},
		"Teredo":                     {network: "tcp6", address: "[2001::1]:443", wantReason: "prohibited IP address"},
		"ORCHIDv2":                   {network: "tcp6", address: "[2001:20::1]:443", wantReason: "prohibited IP address"},
		"outside global unicast":     {network: "tcp6", address: "[5f00::1]:443", wantReason: "prohibited IP address"},
		"NAT64 of metadata":          {network: "tcp6", address: "[64:ff9b::a9fe:a9fe]:443", wantReason: "prohibited IP address"},
		"local-use NAT64":            {network: "tcp6", address: "[64:ff9b:1::a9fe:a9fe]:443", wantReason: "prohibited IP address"},
		"6to4 of loopback":           {network: "tcp6", address: "[2002:7f00:1::]:443", wantReason: "prohibited IP address"},
		"6to4 of private 10/8":       {network: "tcp6", address: "[2002:0a00:0001::1]:443", wantReason: "prohibited IP address"},
		"unparseable address":        {network: "tcp4", address: "not-an-address", wantReason: "invalid address"},
		"public IPv4 denied by CheckAddr": {
			checkAddr:  denyAll,
			network:    "tcp4",
			address:    "8.8.8.8:443",
			wantReason: "denied by policy",
		},
		"allowing the NAT64 prefix doesn't allow the IPv4 inside it": {
			checkAddr:  allowNAT64Prefix,
			network:    "tcp6",
			address:    "[64:ff9b::a9fe:a9fe]:443",
			wantReason: "prohibited IP address",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var gotReasons []string
			opts := Options{
				CheckAddr: tc.checkAddr,
				OnBlock: func(_, reason string) {
					gotReasons = append(gotReasons, reason)
				},
			}
			opts.setDefaults()

			err := opts.dialerControl(tc.network, tc.address, nil)

			assert.ErrorIs(t, err, ErrBlocked)
			assert.ErrorContains(t, err, tc.wantReason)
			require.Len(t, gotReasons, 1, "OnBlock calls")
			assert.Contains(t, gotReasons[0], tc.wantReason)
		})
	}
}

package safehttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
}

func ExampleNew() {
	// A service on the loopback interface, which outside users must not reach
	// through our server.
	internal := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "secret")
		}),
	)
	defer internal.Close()

	client, err := New(Options{})
	if err != nil {
		panic(err)
	}

	_, err = client.Get(internal.URL)
	fmt.Println(errors.Is(err, ErrBlocked))
	// Output: true
}

func ExampleOptions_checkAddr() {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from loopback")
	}))
	defer local.Close()

	client, err := safehttp.New(
		safehttp.Options{
		// Allow loopback, deny one public range, and leave every other
		// address to the built-in SSRF checks.
		CheckAddr: func(addr netip.Addr) safehttp.AddrCheckResult {
			switch {
			case addr.IsLoopback():
				return safehttp.AddrCheckResultAllow
			case netip.MustParsePrefix("93.184.216.0/24").Contains(addr):
				return safehttp.AddrCheckResultDeny
			default:
				return safehttp.AddrCheckResultNext
			}
		},
	})
	if err != nil {
		panic(err)
	}

	res, err := client.Get(local.URL)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	fmt.Println(string(body))
	// Output: hello from loopback
}

func ExampleOptions_checkHost() {
	client, err := safehttp.New(safehttp.Options{
		CheckHost: func(u *url.URL) error {
			if strings.HasSuffix(u.Hostname(), ".internal") {
				return errors.New("internal hosts are not fetchable")
			}
			return nil
		},
		OnBlock: func(target, reason string) {
			fmt.Println("blocked", target, "because", reason)
		},
	})
	if err != nil {
		panic(err)
	}

	// Refused before any DNS lookup.
	_, err = client.Get("http://billing.internal/invoices")
	fmt.Println(errors.Is(err, safehttp.ErrBlocked))
	// Output:
	// blocked http://billing.internal/invoices because internal hosts are not fetchable
	// true
}

func ExampleWithLimits() {
	podcast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("x", 2000))
	}))
	defer podcast.Close()

	client, err := safehttp.New(safehttp.Options{
		CheckAddr: func(addr netip.Addr) safehttp.AddrCheckResult {
			if addr.IsLoopback() {
				return safehttp.AddrCheckResultAllow
			}
			return safehttp.AddrCheckResultNext
		},
		MaxBodyBytes: 1000,
	})
	if err != nil {
		panic(err)
	}

	// Raise the body limit for this one download only.
	ctx := safehttp.WithLimits(context.Background(), safehttp.Limits{MaxBodyBytes: 5000})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, podcast.URL, nil)
	if err != nil {
		panic(err)
	}
	res, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	fmt.Println(len(body), err)
	// Output: 2000 <nil>
}

func TestNew_ignoresProxyEnvironment(t *testing.T) {
	client, err := New(Options{})
	require.NoError(t, err)

	transport := client.Transport.(*limitedRoundTripper).next.(*http.Transport)

	assert.Nil(t, transport.Proxy)
}

func TestClient_allowed(t *testing.T) {
	srv := newTestServer(t)

	cases := map[string]struct {
		opts     Options
		limits   *Limits
		path     string
		wantBody string
	}{
		"loopback allowed by CheckAddr": {
			opts:     Options{CheckAddr: allowLoopback},
			path:     "/ten-bytes",
			wantBody: "0123456789",
		},
		"declared length at MaxBodyBytes": {
			opts:     Options{CheckAddr: allowLoopback, MaxBodyBytes: 10},
			path:     "/ten-bytes",
			wantBody: "0123456789",
		},
		"streamed length at MaxBodyBytes": {
			opts:     Options{CheckAddr: allowLoopback, MaxBodyBytes: 10},
			path:     "/ten-bytes-streamed",
			wantBody: "0123456789",
		},
		"WithLimits raises MaxBodyBytes": {
			opts:     Options{CheckAddr: allowLoopback, MaxBodyBytes: 5},
			limits:   &Limits{MaxBodyBytes: 10},
			path:     "/ten-bytes",
			wantBody: "0123456789",
		},
		"WithLimits raises HopTimeout": {
			opts:     Options{CheckAddr: allowLoopback, HopTimeout: 50 * time.Millisecond},
			limits:   &Limits{HopTimeout: time.Second},
			path:     "/slow",
			wantBody: "late",
		},
		"default MaxRedirects follows five redirects": {
			opts:     Options{CheckAddr: allowLoopback},
			path:     "/hops?n=5",
			wantBody: "arrived",
		},
		"custom MaxRedirects follows that many redirects": {
			opts:     Options{CheckAddr: allowLoopback, MaxRedirects: 2},
			path:     "/hops?n=2",
			wantBody: "arrived",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client, err := New(tc.opts)
			require.NoError(t, err)
			ctx := context.Background()
			if tc.limits != nil {
				ctx = WithLimits(ctx, *tc.limits)
			}

			body, err := get(ctx, client, srv+tc.path)

			require.NoError(t, err)
			assert.Equal(t, tc.wantBody, body)
		})
	}
}

func TestClient_blocked(t *testing.T) {
	srv := newTestServer(t)
	srvPort := netip.MustParseAddrPort(strings.TrimPrefix(srv, "http://")).Port()
	refuseLocalhost := func(u *url.URL) error {
		if u.Hostname() == "localhost" {
			return errors.New("localhost is not fetchable")
		}
		return nil
	}

	cases := map[string]struct {
		opts       Options
		url        string
		wantReason string
	}{
		"loopback by default": {
			opts:       Options{},
			url:        srv + "/ten-bytes",
			wantReason: "prohibited IP address",
		},
		"public address denied by CheckAddr": {
			opts:       Options{CheckAddr: func(netip.Addr) AddrCheckResult { return AddrCheckResultDeny }},
			url:        "http://93.184.216.34/",
			wantReason: "denied by policy",
		},
		"host refused by CheckHost before DNS, even if its address is allowed": {
			opts:       Options{CheckAddr: allowLoopback, CheckHost: refuseLocalhost},
			url:        "http://localhost:" + strconv.Itoa(int(srvPort)) + "/ten-bytes",
			wantReason: "localhost is not fetchable",
		},
		"non-HTTP scheme": {
			opts:       Options{},
			url:        "ftp://example.com/",
			wantReason: "only http and https are allowed",
		},
		"redirect to a private address": {
			opts:       Options{CheckAddr: allowLoopback},
			url:        srv + "/redirect-private",
			wantReason: "prohibited IP address",
		},
		"redirect to a file URL": {
			opts:       Options{CheckAddr: allowLoopback},
			url:        srv + "/redirect-file",
			wantReason: "only http and https are allowed",
		},
		"more redirects than the default MaxRedirects": {
			opts:       Options{CheckAddr: allowLoopback},
			url:        srv + "/hops?n=6",
			wantReason: "more than 5 redirects",
		},
		"more redirects than a custom MaxRedirects": {
			opts:       Options{CheckAddr: allowLoopback, MaxRedirects: 2},
			url:        srv + "/hops?n=3",
			wantReason: "more than 2 redirects",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var gotReasons []string
			tc.opts.OnBlock = func(_, reason string) {
				gotReasons = append(gotReasons, reason)
			}
			client, err := New(tc.opts)
			require.NoError(t, err)

			_, err = get(context.Background(), client, tc.url)

			assert.ErrorIs(t, err, ErrBlocked)
			assert.ErrorContains(t, err, tc.wantReason)
			require.Len(t, gotReasons, 1, "OnBlock calls")
			assert.Contains(t, gotReasons[0], tc.wantReason)
		})
	}
}

func TestClient_negativeMaxRedirectsReturnsTheRedirect(t *testing.T) {
	srv := newTestServer(t)
	client, err := New(Options{CheckAddr: allowLoopback, MaxRedirects: -1})
	require.NoError(t, err)

	res, err := client.Get(srv + "/redirect-private")
	require.NoError(t, err)
	defer res.Body.Close()

	assert.Equal(t, http.StatusFound, res.StatusCode)
	assert.Equal(t, "http://10.0.0.1/", res.Header.Get("Location"))
}

func TestClient_bodyTooLarge(t *testing.T) {
	srv := newTestServer(t)

	cases := map[string]struct {
		opts     Options
		limits   *Limits
		path     string
		wantBody string
	}{
		"declared length over MaxBodyBytes": {
			opts:     Options{CheckAddr: allowLoopback, MaxBodyBytes: 9},
			path:     "/ten-bytes",
			wantBody: "",
		},
		"streamed length over MaxBodyBytes returns what fit": {
			opts:     Options{CheckAddr: allowLoopback, MaxBodyBytes: 9},
			path:     "/ten-bytes-streamed",
			wantBody: "012345678",
		},
		"WithLimits lowers MaxBodyBytes": {
			opts:     Options{CheckAddr: allowLoopback},
			limits:   &Limits{MaxBodyBytes: 9},
			path:     "/ten-bytes",
			wantBody: "",
		},
		"WithLimits zero MaxBodyBytes keeps the client's": {
			opts:     Options{CheckAddr: allowLoopback, MaxBodyBytes: 9},
			limits:   &Limits{HopTimeout: time.Second},
			path:     "/ten-bytes",
			wantBody: "",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client, err := New(tc.opts)
			require.NoError(t, err)
			ctx := context.Background()
			if tc.limits != nil {
				ctx = WithLimits(ctx, *tc.limits)
			}

			body, err := get(ctx, client, srv+tc.path)

			var tooBig *http.MaxBytesError
			assert.ErrorAs(t, err, &tooBig)
			assert.Equal(t, tc.wantBody, body)
		})
	}
}

func TestClient_hopTimeout(t *testing.T) {
	srv := newTestServer(t)

	cases := map[string]struct {
		opts   Options
		limits *Limits
	}{
		"HopTimeout exceeded": {
			opts: Options{CheckAddr: allowLoopback, HopTimeout: 50 * time.Millisecond},
		},
		"WithLimits lowers HopTimeout": {
			opts:   Options{CheckAddr: allowLoopback, HopTimeout: time.Second},
			limits: &Limits{HopTimeout: 50 * time.Millisecond},
		},
		"WithLimits zero HopTimeout keeps the client's": {
			opts:   Options{CheckAddr: allowLoopback, HopTimeout: 50 * time.Millisecond},
			limits: &Limits{MaxBodyBytes: 1000},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client, err := New(tc.opts)
			require.NoError(t, err)
			ctx := context.Background()
			if tc.limits != nil {
				ctx = WithLimits(ctx, *tc.limits)
			}

			_, err = get(ctx, client, srv+"/slow")

			assert.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}
