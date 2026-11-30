package sqlite

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	flowersec "github.com/floegence/flowersec/flowersec-go/v8"
	"github.com/floegence/flowersec/flowersec-go/v8/controlplane"
)

func TestAuthenticatedTunnelConcurrentRedemption(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	path := createProbeDatabase(t)
	open := func() *Store {
		t.Helper()
		store, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		return store
	}
	publisher := open()
	bound, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bound.Close() })
	url := "wss://" + bound.Addr().String() + flowersec.WebSocketTunnelAuthPath
	listener := flowersec.NewWebSocketTunnelListener()
	requests := make(chan controlplane.AuthenticatedTunnelRequest, 2)
	runtime, err := flowersec.NewTunnelRuntime(flowersec.TunnelRuntimeOptions{
		AllowedOrigins: []string{probeOrigin}, Listeners: []flowersec.TunnelListener{listener},
		IngressEndpoints: map[flowersec.TunnelListener]string{listener: url},
		AuthorizeAuthenticated: func(_ context.Context, req controlplane.AuthenticatedTunnelRequest) (controlplane.TunnelAuthorizationResponse, error) {
			requests <- req
			return controlplane.TunnelAuthorizationResponse{}, errors.New("admission captured")
		}, Release: func(context.Context, string) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	server, err := flowersec.NewWebSocketHTTPServer(flowersec.WebSocketHTTPServerOptions{Handler: runtime.Handler(), TLSConfig: &tls.Config{Certificates: cert.TLS.Certificates}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(bound) }()
	t.Cleanup(func() { server.Close(); <-done })
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	endpoints, err := controlplane.NewEndpointSet(controlplane.EndpointConfig{ID: "ws", URL: url, TLS: controlplane.CAPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := controlplane.NewIssuer().IssueAuthenticatedTunnelPair(controlplane.AuthenticatedTunnelIssueOptions{
		Endpoints: endpoints, Session: controlplane.AuthenticatedTunnelSessionOptions{AuthMode: controlplane.TunnelAuthResponder, Suite: 1, ChannelID: "work"},
		ListenerAudience: "relay", RendezvousGroupID: "group", FirstEndpointID: "client", SecondEndpointID: "server",
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := flowersec.GenerateEndpointIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, err := identity.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := flowersec.NewTunnelAuthInitiator(public)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := flowersec.NewTunnelAuthResponder(identity)
	if err != nil {
		t.Fatal(err)
	}
	for index, leg := range []controlplane.IssuedAuthenticatedTunnelArtifact{pair.First, pair.Second} {
		record := leg.AuthorizationRecord()
		if err := publisher.PublishAuthenticatedTunnel(ctx, record); err != nil {
			t.Fatal(err)
		}
		if err := publisher.PublishAuthenticatedTunnel(ctx, record); err == nil {
			t.Fatal("duplicate publication succeeded")
		}
		artifact, err := flowersec.ParseTunnelAuthArtifact(leg.ArtifactJSON())
		if err != nil {
			t.Fatal(err)
		}
		lease, err := publisher.TunnelAuthLease(artifact)
		if err != nil {
			t.Fatal(err)
		}
		auth := []flowersec.TunnelAuth{initiator, responder}[index]
		options := flowersec.TunnelAuthOptions{ConnectorOptions: flowersec.ConnectorOptions{Origin: probeOrigin, TrustRoots: roots}}
		if _, err := flowersec.ConnectAuthenticatedTunnel(ctx, lease, auth, options); err == nil {
			t.Fatal("capture endpoint unexpectedly accepted session")
		}
	}
	nextRequest := func() controlplane.AuthenticatedTunnelRequest {
		t.Helper()
		select {
		case request := <-requests:
			return request
		case <-ctx.Done():
			t.Fatal("missing admission request")
			return controlplane.AuthenticatedTunnelRequest{}
		}
	}
	first, second := nextRequest(), nextRequest()
	if first.LookupKey() != pair.First.LookupKey() || second.LookupKey() != pair.Second.LookupKey() {
		t.Fatal("admission lookup differs from published credential")
	}
	start := make(chan struct{})
	allowed := make(chan bool, 2)
	for _, store := range []*Store{open(), open()} {
		go func() {
			<-start
			decision, err := store.AuthorizeAuthenticatedTunnel(ctx, first)
			allowed <- err == nil && decision.Allowed()
		}()
	}
	close(start)
	if <-allowed == <-allowed {
		t.Fatal("expected exactly one allowed redemption across two database connections")
	}
	reopened := open()
	if decision, _ := reopened.AuthorizeAuthenticatedTunnel(ctx, first); decision.Allowed() {
		t.Fatal("reopened store accepted spent admission")
	}
	if err := reopened.PublishAuthenticatedTunnel(ctx, pair.First.AuthorizationRecord()); err == nil {
		t.Fatal("republication restored a consumed admission")
	}
	if decision, err := reopened.AuthorizeAuthenticatedTunnel(ctx, second); err != nil || !decision.Allowed() {
		t.Fatalf("independent leg lost its admission: %v", err)
	}
}
