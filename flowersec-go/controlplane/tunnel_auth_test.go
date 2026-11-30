package controlplane

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/artifactv3"
)

func TestAuthenticatedTunnelAdmission(t *testing.T) {
	endpoints, err := NewEndpointSet(EndpointConfig{ID: "ingress", URL: "wss://relay.example/flowersec/tunnel-auth/v1", TLS: CAPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []TunnelAuthMode{TunnelAuthResponder, TunnelAuthMutual} {
		for _, suite := range []uint16{1, 2, 3} {
			entropy := bytes.NewReader(append(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)...))
			issuer := newIssuerForTest(entropy, time.Now().UTC().Truncate(time.Second))
			pair, err := issuer.IssueAuthenticatedTunnelPair(AuthenticatedTunnelIssueOptions{
				Session:        AuthenticatedTunnelSessionOptions{AuthMode: mode, Suite: suite, ChannelID: "channel"},
				AuthorityScope: "partition", RendezvousGroupID: "group", ListenerAudience: "relay", FirstEndpointID: "one", SecondEndpointID: "two", Endpoints: endpoints,
			})
			if err != nil || entropy.Len() != 0 || pair.First.LookupKey() == pair.Second.LookupKey() {
				t.Fatalf("issue %s/%d: %v", mode, suite, err)
			}
			for _, leg := range []IssuedAuthenticatedTunnelArtifact{pair.First, pair.Second} {
				ticket := leg.ArtifactJSON()
				if bytes.Contains(ticket, []byte("psk")) {
					t.Fatal("ticket contains a PSK")
				}
				if _, err := artifactv3.ParseArtifactJSON(ticket); err == nil {
					t.Fatal("v5 accepted endpoint-auth ticket")
				}
				artifact, err := artifactv3.TunnelAuthV1.ParseArtifactJSON(ticket)
				if err != nil || artifact.Session.AuthMode != string(mode) || artifact.Session.DefaultSuite != suite {
					t.Fatalf("ticket projection: %v", err)
				}
				raw, err := artifactv3.TunnelAuthV1.MarshalArtifactRequest(*artifact, "ingress")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := artifactv3.ParseRequest(raw); err == nil {
					t.Fatal("v5 accepted FTB1")
				}
				envelope, err := json.Marshal(map[string]string{"ftb1_base64url": base64.RawURLEncoding.EncodeToString(raw), "carrier": "websocket", "remote_address": "endpoint"})
				if err != nil {
					t.Fatal(err)
				}
				request, err := ParseAuthenticatedTunnelRequest(envelope)
				if err != nil || request.LookupKey() != leg.LookupKey() {
					t.Fatalf("lookup key: %v", err)
				}
				encoded, err := leg.AuthorizationRecord().Encode()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseAuthorizationRecord(encoded); err == nil {
					t.Fatal("v5 accepted endpoint-auth record")
				}
				restored, err := ParseAuthenticatedTunnelRecord(encoded)
				if err != nil {
					t.Fatal(err)
				}
				decision, err := AuthorizeAuthenticatedTunnelRuntime(request, restored, "lease")
				if err != nil || !decision.Allowed() || bytes.Contains(decision.JSON(), []byte(artifact.Path.Token)) || bytes.Contains(decision.JSON(), []byte("session")) {
					t.Fatalf("relay projection: %v", err)
				}
			}
		}
	}
}
