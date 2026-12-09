// Package probetest is what a test that drives a whole binary needs to watch its
// listeners from outside: one probe read, one reachability check, and the
// translation of a bind address into somewhere a client can dial.
//
// A test that wants to know where the probe server is does not reserve a port
// itself and hand it over: the gap between releasing a port and the binary
// binding it is a race another process can win. It sets HEALTH_PORT to 0 and asks
// the probe where it landed, through probez.Addr() from inside a seam that runs
// once the probe server listens.
package probetest

import (
	"context"
	"net"
	"net/http"
	"time"
)

// clientTimeout bounds one probe read.
const clientTimeout = 2 * time.Second

// Client is an HTTP client for reading probes: bounded, and without keep-alive,
// so a server that closes is seen as closed rather than answered from a pooled
// connection.
func Client() *http.Client {
	return &http.Client{Timeout: clientTimeout, Transport: &http.Transport{DisableKeepAlives: true}}
}

// Status reads one probe path and returns its HTTP status, or 0 when nothing
// answered.
func Status(ctx context.Context, client *http.Client, address, path string) int {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ClientAddress(address)+path, http.NoBody)
	if err != nil {
		return 0
	}

	response, err := client.Do(request)
	if err != nil {
		return 0
	}

	_ = response.Body.Close()

	return response.StatusCode
}

// Accepts reports whether address still takes a connection.
func Accepts(ctx context.Context, address string) bool {
	var dialer net.Dialer

	dialer.Timeout = time.Second

	conn, err := dialer.DialContext(ctx, "tcp", ClientAddress(address))
	if err != nil {
		return false
	}

	_ = conn.Close()

	return true
}

// ClientAddress turns a bind address into a destination: a wildcard host is not
// one.
func ClientAddress(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}

	return net.JoinHostPort("127.0.0.1", port)
}
