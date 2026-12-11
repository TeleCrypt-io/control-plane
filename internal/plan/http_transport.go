package plan

import (
	"context"
	"net"
	"net/http"
)

const (
	ListenerSocket = "/run/plan/http.sock"
	EgressSocket   = "/run/plan-egress/http.sock"
	CashierOrigin  = "http://cashier"
	MASOrigin      = "http://mas"
)

// SocketTransport keeps every credential-bearing request on the mounted local socket.
func SocketTransport(path string) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}
	return transport
}

func noProxyTransport() http.RoundTripper {
	return noProxyRoundTripper(http.DefaultTransport)
}

func noProxyRoundTripper(roundTripper http.RoundTripper) http.RoundTripper {
	if roundTripper == nil {
		roundTripper = http.DefaultTransport
	}
	transport, ok := roundTripper.(*http.Transport)
	if !ok {
		return roundTripper
	}
	transport = transport.Clone()
	transport.Proxy = nil
	return transport
}
