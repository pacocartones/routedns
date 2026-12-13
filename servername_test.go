package rdns

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The server-name option has to be used in the TLS handshake instead of the name in the endpoint.
func TestResolverServerName(t *testing.T) {
	const timeout = 2 * time.Second
	tests := []struct {
		protocol  string
		newClient func(addr string) (Resolver, error)
	}{
		{"doq", func(addr string) (Resolver, error) {
			tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "localhost")
			require.NoError(t, err)
			return NewDoQClient("test-doq", addr, DoQClientOptions{TLSConfig: tlsConfig, QueryTimeout: timeout})
		}},
		{"doh-quic", func(addr string) (Resolver, error) {
			tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "localhost")
			require.NoError(t, err)
			return NewDoHClient("test-doh-quic", "https://"+addr+"/dns-query", DoHClientOptions{TLSConfig: tlsConfig, QueryTimeout: timeout, Transport: "quic"})
		}},
		{"dot", func(addr string) (Resolver, error) {
			tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "localhost")
			require.NoError(t, err)
			host, port, err := net.SplitHostPort(addr)
			require.NoError(t, err)
			// The test certificate is not valid for the name in the endpoint.
			return NewDoTClient("test-dot", net.JoinHostPort("dns.example.com", port), DoTClientOptions{TLSConfig: tlsConfig, BootstrapAddr: host, QueryTimeout: timeout})
		}},
	}
	for _, test := range tests {
		t.Run(test.protocol, func(t *testing.T) {
			serverNames := make(chan string, 1)
			upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				select {
				case serverNames <- ci.TLSServerName:
				default:
				}
				return nxdomain(q), nil
			}}
			addr := startTestListener(t, test.protocol, ListenOptions{}, false, upstream)
			c, err := test.newClient(addr)
			require.NoError(t, err)
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err = c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, "localhost", <-serverNames)
		})
	}
}
