package flowersec_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8"
	"github.com/floegence/flowersec/flowersec-go/v8/controlplane"
)

func TestAuthenticatedTunnelNodeInterop(t *testing.T) {
	testAuthenticatedTunnelPeerInterop(t, nil)
}

func TestAuthenticatedTunnelRustInterop(t *testing.T) {
	peer := os.Getenv("FLOWERSEC_TEST_ENDPOINT_RUST_PEER")
	if peer == "" {
		t.Skip("requires the Rust server parity peer")
	}
	testAuthenticatedTunnelPeerInterop(t, []string{peer, "authenticated-tunnel"})
}

func TestAuthenticatedTunnelSwiftInterop(t *testing.T) {
	peer := os.Getenv("FLOWERSEC_TEST_ENDPOINT_SWIFT_PEER")
	if peer == "" {
		t.Skip("requires the Apple Swift WSS runtime")
	}
	testAuthenticatedTunnelPeerInterop(t, []string{peer, "authenticated-tunnel"})
}

func testAuthenticatedTunnelPeerInterop(t *testing.T, peerCommand []string) {
	browser := os.Getenv("FLOWERSEC_TEST_BROWSER_ENDPOINT_AUTH") == "1"
	webtransport := os.Getenv("FLOWERSEC_TEST_ENDPOINT_WEBTRANSPORT") == "1"
	rawQUIC := os.Getenv("FLOWERSEC_TEST_ENDPOINT_RAW_QUIC") == "1"
	if rawQUIC && (browser || webtransport) {
		t.Fatal("raw QUIC requires a native peer and a single selected carrier")
	}
	if len(peerCommand) == 0 && !browser && os.Getenv("FLOWERSEC_TEST_NODE_ENDPOINT_AUTH") != "1" {
		t.Skip("requires built TypeScript SDK")
	}
	serverTLS, authority := endpointInteropTLS(t)
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	bound, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bound.Close() })
	endpoint := "wss://" + bound.Addr().String() + flowersec.WebSocketTunnelAuthPath
	origin := "https://consumer.example"
	if browser {
		origin = "https://" + bound.Addr().String()
	}
	listener := flowersec.NewWebSocketTunnelListener()
	listeners := []flowersec.TunnelListener{listener}
	ingresses := map[flowersec.TunnelListener]string{listener: endpoint}
	remoteURL := endpoint
	if rawQUIC {
		transport, err := flowersec.NewAuthenticatedRawQUICTunnelListener(flowersec.RawQUICListenerOptions{Address: "127.0.0.1:0", TLSConfig: serverTLS.Clone()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { transport.Close() })
		remoteURL = "quic://" + transport.Address()
		listeners = append(listeners, transport)
		ingresses[transport] = remoteURL
	}
	if webtransport {
		transport, err := flowersec.NewAuthenticatedWebTransportTunnelListener(flowersec.WebTransportListenerOptions{
			Address: "127.0.0.1:0", TLSConfig: serverTLS.Clone(), CheckOrigin: func(req *http.Request) bool { return req.Header.Get("Origin") == origin },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { transport.Close() })
		remoteURL = "https://" + transport.Address() + "/flowersec/webtransport/tunnel-auth/v1"
		listeners = append(listeners, transport)
		ingresses[transport] = remoteURL
	}
	var records sync.Map
	runtime, err := flowersec.NewTunnelRuntime(flowersec.TunnelRuntimeOptions{
		AllowedOrigins: []string{origin}, Listeners: listeners,
		IngressEndpoints: ingresses,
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
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><title>Flowersec interop</title>"))
	})
	server, err := serveWebSocketTestOptions(bound, flowersec.WebSocketHTTPServerOptions{Handler: runtime.Handler(), ApplicationHandler: mux, TLSConfig: serverTLS})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	if webtransport || rawQUIC {
		serveCtx, stop := context.WithCancel(t.Context())
		finished := make(chan error, 1)
		go func() { finished <- runtime.Serve(serveCtx) }()
		t.Cleanup(func() {
			stop()
			if err := <-finished; !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		})
	}
	local, err := flowersec.GenerateEndpointIdentity()
	if err != nil {
		t.Fatal(err)
	}
	localPublic, err := local.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	publicBytes, err := localPublic.ExportPublic()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := flowersec.GenerateEndpointIdentity()
	if err != nil {
		t.Fatal(err)
	}
	remotePublic, err := remote.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, err := remote.ExportPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privateBytes)
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Raw})
	remoteEndpoints := mustEndpointSet(t, remoteURL)
	if webtransport && browser {
		leaf := server.Certificate()
		policy, err := controlplane.PinPolicy(controlplane.CertificatePin{SHA256: sha256.Sum256(leaf.Raw), NotAfter: leaf.NotAfter})
		if err != nil {
			t.Fatal(err)
		}
		remoteEndpoints, err = controlplane.NewEndpointSet(controlplane.EndpointConfig{ID: "wt", URL: remoteURL, TLS: policy})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []controlplane.TunnelAuthMode{controlplane.TunnelAuthResponder, controlplane.TunnelAuthMutual} {
		for _, suite := range []uint16{1, 2, 3} {
			for _, nodeRole := range []int{1, 2} {
				t.Run(fmt.Sprintf("%s/suite%d/role%d", mode, suite, nodeRole), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
					defer cancel()
					firstEndpoints, secondEndpoints := remoteEndpoints, mustEndpointSet(t, endpoint)
					if nodeRole == 2 {
						firstEndpoints, secondEndpoints = secondEndpoints, firstEndpoints
					}
					pair, err := controlplane.NewIssuer().IssueAuthenticatedTunnelPair(controlplane.AuthenticatedTunnelIssueOptions{
						Session:        controlplane.AuthenticatedTunnelSessionOptions{ChannelID: "work", AuthMode: mode, Suite: suite},
						FirstEndpoints: firstEndpoints, SecondEndpoints: secondEndpoints, RendezvousGroupID: "group", ListenerAudience: "relay", FirstEndpointID: "one", SecondEndpointID: "two",
					})
					if err != nil {
						t.Fatal(err)
					}
					for _, leg := range []controlplane.IssuedAuthenticatedTunnelArtifact{pair.First, pair.Second} {
						records.Store(leg.LookupKey(), leg.AuthorizationRecord())
					}
					goLeg, nodeLeg := pair.Second, pair.First
					var auth flowersec.TunnelAuth
					mutual := mode == controlplane.TunnelAuthMutual
					if nodeRole == 1 {
						if mutual {
							auth, err = flowersec.NewTunnelAuthMutualResponder(local, remotePublic)
						} else {
							auth, err = flowersec.NewTunnelAuthResponder(local)
						}
					} else {
						goLeg, nodeLeg = pair.First, pair.Second
						if mutual {
							auth, err = flowersec.NewTunnelAuthMutualInitiator(local, remotePublic)
						} else {
							auth, err = flowersec.NewTunnelAuthInitiator(remotePublic)
						}
					}
					if err != nil {
						t.Fatal(err)
					}
					request := map[string]any{"ticket": string(nodeLeg.ArtifactJSON()), "lookupKey": nodeLeg.LookupKey(), "role": nodeRole, "mutual": mutual, "suite": suite, "identity": privateBytes, "peer": publicBytes, "root": string(root), "origin": origin, "webTransport": webtransport}
					if browser {
						request["leaf"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
					}
					input, err := json.Marshal(request)
					if err != nil {
						t.Fatal(err)
					}
					script := "../flowersec-ts/scripts/tunnel-auth-peer.mjs"
					if browser {
						script = "../flowersec-ts/scripts/tunnel-auth-browser-peer.mjs"
					}
					cmd := exec.CommandContext(ctx, "node", script)
					if len(peerCommand) != 0 {
						cmd = exec.CommandContext(ctx, peerCommand[0], peerCommand[1:]...)
					}
					cmd.Stdin = bytes.NewReader(input)
					var output bytes.Buffer
					cmd.Stderr = &output
					stdout, err := cmd.StdoutPipe()
					if err != nil {
						t.Fatal(err)
					}
					if err := cmd.Start(); err != nil {
						t.Fatal(err)
					}
					defer func() {
						if t.Failed() {
							cancel()
						}
						if err := cmd.Wait(); err != nil {
							t.Errorf("interop peer: %v %s", err, output.String())
						}
					}()
					parsed, err := flowersec.ParseTunnelAuthArtifact(goLeg.ArtifactJSON())
					if err != nil {
						t.Fatal(err)
					}
					lease, err := flowersec.NewTunnelAuthLease(parsed, func(context.Context) error { return nil })
					if err != nil {
						t.Fatal(err)
					}
					handlers := flowersec.NewRPCHandlers()
					called := make(chan struct{}, 1)
					if err := handlers.HandleRequest(7002, func(_ context.Context, payload json.RawMessage) (any, *flowersec.RPCError) {
						called <- struct{}{}
						return payload, nil
					}); err != nil {
						t.Fatal(err)
					}
					session, err := flowersec.ConnectAuthenticatedTunnel(ctx, lease, auth, flowersec.TunnelAuthOptions{ConnectorOptions: flowersec.ConnectorOptions{Origin: origin, TrustRoots: roots, RPCHandlers: handlers}, Suite: suite})
					if err != nil {
						t.Fatal(err)
					}
					select {
					case <-called:
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
						t.Fatalf("peer RPC confirmation: %v", err)
					}
					var reply string
					if err := session.RPC().Call(ctx, 7001, "go-to-node", &reply); err != nil || reply != "go-to-node" {
						t.Fatalf("Go RPC: %v", err)
					}
					stream, err := session.OpenStream(ctx, "endpoint.echo", flowersec.EmptyStreamMetadata())
					if err != nil {
						t.Fatal(err)
					}
					defer stream.Close()
					if _, err := stream.Write([]byte{0, 255, 42}); err != nil {
						t.Fatal(err)
					}
					if err := stream.CloseWrite(); err != nil {
						t.Fatal(err)
					}
					response, err := io.ReadAll(io.LimitReader(stream, 4))
					if err != nil || !bytes.Equal(response, []byte{42, 255, 0}) {
						t.Fatalf("peer byte stream: %x, %v", response, err)
					}
					if err := session.Close(); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

func endpointInteropTLS(t *testing.T) (*tls.Config, *x509.Certificate) {
	t.Helper()
	now := time.Now()
	authority := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Flowersec Interop Root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	authorityKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	authority, err = x509.ParseCertificate(authorityDER)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority, &key.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	return config, authority
}
