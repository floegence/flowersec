package flowersec_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8"
	"github.com/floegence/flowersec/flowersec-go/v8/controlplane"
)

func TestAuthenticatedTunnelCarriers(t *testing.T) {
	serverTLS, roots := acceptorListenerTLS(t)
	bound, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bound.Close() })
	endpoint := "wss://" + bound.Addr().String() + flowersec.WebSocketTunnelAuthPath
	listener := flowersec.NewWebSocketTunnelListener()
	raw, err := flowersec.NewAuthenticatedRawQUICTunnelListener(flowersec.RawQUICListenerOptions{Address: "127.0.0.1:0", TLSConfig: serverTLS.Clone()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	wt, err := flowersec.NewAuthenticatedWebTransportTunnelListener(flowersec.WebTransportListenerOptions{Address: "127.0.0.1:0", TLSConfig: serverTLS.Clone(), CheckOrigin: func(request *http.Request) bool { return request.Header.Get("Origin") == "https://consumer.example" }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wt.Close() })
	rawEndpoint := "quic://" + raw.Address()
	wtEndpoint := "https://" + wt.Address() + "/flowersec/webtransport/tunnel-auth/v1"
	var records sync.Map
	runtime, err := flowersec.NewTunnelRuntime(flowersec.TunnelRuntimeOptions{
		AllowedOrigins: []string{"https://consumer.example"}, Listeners: []flowersec.TunnelListener{listener, raw, wt}, IngressEndpoints: map[flowersec.TunnelListener]string{listener: endpoint, raw: rawEndpoint, wt: wtEndpoint},
		AuthorizeAuthenticated: func(_ context.Context, req controlplane.AuthenticatedTunnelRequest) (controlplane.TunnelAuthorizationResponse, error) {
			stored, ok := records.LoadAndDelete(req.LookupKey())
			if !ok {
				return controlplane.TunnelAuthorizationResponse{}, errors.New("credential unavailable")
			}
			return controlplane.AuthorizeAuthenticatedTunnelRuntime(req, stored.(controlplane.AuthenticatedTunnelRecord), rand.Text())
		}, Release: func(context.Context, string) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := serveWebSocketTestListener(bound, runtime.Handler(), serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	serveCtx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runtime.Serve(serveCtx) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("relay shutdown timeout")
		}
	})
	identity := func() (*flowersec.EndpointIdentity, *flowersec.EndpointPublicKey) {
		local, err := flowersec.GenerateEndpointIdentity()
		if err != nil {
			t.Fatal(err)
		}
		public, err := local.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return local, public
	}
	first, firstPublic := identity()
	second, secondPublic := identity()
	_, unknown := identity()
	for index, endpoints := range [][2]string{{endpoint, endpoint}, {rawEndpoint, wtEndpoint}, {wtEndpoint, rawEndpoint}} {
		suite := uint16(index + 1)
		for _, mode := range []controlplane.TunnelAuthMode{controlplane.TunnelAuthResponder, controlplane.TunnelAuthMutual} {
			for _, wrong := range []bool{false, true} {
				t.Run(fmt.Sprintf("suite%d/%s/wrong=%t", suite, mode, wrong), func(t *testing.T) {
					pair, err := controlplane.NewIssuer().IssueAuthenticatedTunnelPair(controlplane.AuthenticatedTunnelIssueOptions{
						Session: controlplane.AuthenticatedTunnelSessionOptions{AuthMode: mode, Suite: suite, ChannelID: "work"}, FirstEndpoints: mustEndpointSet(t, endpoints[0]), SecondEndpoints: mustEndpointSet(t, endpoints[1]), RendezvousGroupID: "group", ListenerAudience: "relay", FirstEndpointID: "first", SecondEndpointID: "second",
					})
					if err != nil {
						t.Fatal(err)
					}
					expected := secondPublic
					if wrong {
						expected = unknown
					}
					authA, err := flowersec.NewTunnelAuthInitiator(expected)
					if err != nil {
						t.Fatal(err)
					}
					authB, err := flowersec.NewTunnelAuthResponder(second)
					if err != nil {
						t.Fatal(err)
					}
					if mode == controlplane.TunnelAuthMutual {
						authA, err = flowersec.NewTunnelAuthMutualInitiator(first, expected)
						if err != nil {
							t.Fatal(err)
						}
						authB, err = flowersec.NewTunnelAuthMutualResponder(second, firstPublic)
						if err != nil {
							t.Fatal(err)
						}
					}
					var spent atomic.Int32
					var handled atomic.Int32
					handlers := flowersec.NewRPCHandlers()
					if err := handlers.HandleRequest(7001, func(_ context.Context, request json.RawMessage) (any, *flowersec.RPCError) {
						handled.Add(1)
						return request, nil
					}); err != nil {
						t.Fatal(err)
					}
					type result struct {
						session flowersec.Session
						err     error
					}
					results := make(chan result, 2)
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					for index, leg := range []controlplane.IssuedAuthenticatedTunnelArtifact{pair.First, pair.Second} {
						records.Store(leg.LookupKey(), leg.AuthorizationRecord())
						parsed, err := flowersec.ParseTunnelAuthArtifact(leg.ArtifactJSON())
						if err != nil {
							t.Fatal(err)
						}
						lease, err := flowersec.NewTunnelAuthLease(parsed, func(context.Context) error { spent.Add(1); return nil })
						if err != nil {
							t.Fatal(err)
						}
						auth := []flowersec.TunnelAuth{authA, authB}[index]
						go func() {
							established, err := flowersec.ConnectAuthenticatedTunnel(ctx, lease, auth, flowersec.TunnelAuthOptions{ConnectorOptions: flowersec.ConnectorOptions{TrustRoots: roots, Origin: "https://consumer.example", RPCHandlers: handlers}, Suite: suite, ExpectedAudience: "relay", ExpectedChannel: "work"})
							results <- result{established, err}
						}()
					}
					left, right := <-results, <-results
					if spent.Load() != 2 {
						cancel()
						t.Fatalf("%s wrong=%t: spent %d, errors %v, %v", mode, wrong, spent.Load(), left.err, right.err)
					}
					if wrong {
						var leftError, rightError *flowersec.ConnectError
						if !errors.As(left.err, &leftError) || !errors.As(right.err, &rightError) || (leftError.Code() != flowersec.ConnectEndpointAuthFailed && rightError.Code() != flowersec.ConnectEndpointAuthFailed) {
							t.Fatalf("endpoint error classification: %v, %v", left.err, right.err)
						}
						if left.err == nil || right.err == nil || left.session != nil || right.session != nil || handled.Load() != 0 {
							cancel()
							t.Fatal("untrusted identity established a session")
						}
					} else {
						if left.err != nil || right.err != nil {
							cancel()
							t.Fatalf("%s: %v %v", mode, left.err, right.err)
						}
						if _, err := left.session.ProbeLiveness(ctx); err != nil {
							cancel()
							t.Fatal(err)
						}
						if err := right.session.Rekey(ctx); err != nil {
							cancel()
							t.Fatal(err)
						}
						for _, session := range []flowersec.Session{left.session, right.session} {
							var reply string
							if err := session.RPC().Call(ctx, 7001, "through-relay", &reply); err != nil || reply != "through-relay" {
								t.Fatalf("RPC after rekey: %v", err)
							}
						}
						if handled.Load() != 2 {
							t.Fatal("unexpected number of RPC calls")
						}
						if _, err := left.session.ProbeLiveness(ctx); err != nil {
							cancel()
							t.Fatal(err)
						}
						left.session.Close()
						right.session.Close()
					}
					cancel()
				})
			}
		}
	}
}
