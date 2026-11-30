package flowersec_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	flowersec "github.com/floegence/flowersec/flowersec-go/v7"
	"github.com/floegence/flowersec/flowersec-go/v7/controlplane"
)

func TestDirectRequestBindingLifetime(t *testing.T) {
	type listenerKey struct{}
	const origin = "https://consumer.example"
	var record controlplane.AuthorizationRecord
	started := make(chan context.Context, 1)
	revocations := make(chan context.CancelFunc, 1)
	released := make(chan struct{}, 2)
	acceptor, err := flowersec.NewAcceptor(flowersec.AcceptorOptions{
		CheckOrigin: func(request *http.Request) bool {
			return request.Context().Value(listenerKey{}) == origin && request.Header.Get("Origin") == origin
		},
		Authorize: func(ctx context.Context, request controlplane.RuntimeAuthorizationRequest) (controlplane.AuthorizationResponse, error) {
			if ctx.Value(listenerKey{}) != origin {
				return controlplane.AuthorizationResponse{}, errors.New("missing listener identity")
			}
			return controlplane.AuthorizeRuntime(request, record, "bound-lease")
		},
		OnSession: func(ctx context.Context, _ flowersec.Session, _ string) error {
			started <- ctx
			<-ctx.Done()
			return ctx.Err()
		},
		Release: func(context.Context, string) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, _ := acceptorListenerTLS(t)
	server, err := serveWebSocketTestOptions(listener, flowersec.WebSocketHTTPServerOptions{
		Handler: acceptor.Handler(), TLSConfig: serverTLS,
		BindDirectRequest: func(admission context.Context, request *http.Request) (context.Context, func(), error) {
			if _, ok := admission.Deadline(); !ok || request.TLS == nil {
				return nil, nil, errors.New("missing bounded TLS admission")
			}
			lifetime, revoke := context.WithCancel(context.WithValue(request.Context(), listenerKey{}, origin))
			if request.Header.Get("Origin") == origin {
				revocations <- revoke
			}
			request.Header.Set("Origin", origin)
			return lifetime, func() { revoke(); released <- struct{}{} }, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	issued, err := controlplane.NewIssuer().IssueDirect(controlplane.DirectIssueOptions{
		Session:           controlplane.SessionOptions{ChannelID: "bound-session", ExpiresAt: time.Now().Add(time.Minute)},
		Endpoints:         mustEndpointSet(t, websocketURL(server.URL, flowersec.WebSocketDirectPath)),
		RendezvousGroupID: "bound-group", ListenerAudience: "test", UpstreamAddress: "127.0.0.1:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	record = issued.AuthorizationRecord()
	if conn, err := connectIssuedResult(server, issued, "https://other.example"); err == nil {
		_ = conn.Close()
		t.Fatal("accepted a different Origin")
	}
	awaitRelease := func() {
		t.Helper()
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("listener binding was not released")
		}
	}
	awaitRelease()
	conn := connectIssued(t, server, issued, origin)
	defer conn.Close()
	select {
	case ctx := <-started:
		if _, ok := ctx.Deadline(); ok || ctx.Err() != nil || ctx.Value(listenerKey{}) != origin {
			t.Fatal("session lost the listener lifetime or inherited the admission deadline")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not start")
	}
	(<-revocations)()
	awaitRelease()
}
