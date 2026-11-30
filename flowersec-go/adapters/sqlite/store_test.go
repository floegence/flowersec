package sqlite_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/floegence/flowersec/flowersec-go/adapters/sqlite/v8"
	"github.com/floegence/flowersec/flowersec-go/v8/controlplane"
)

func TestTunnelRotationPersistsExclusiveGrantsAndBothBarriers(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "rotation.db")
	store, err := sqlite.Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := controlplane.NewEndpointSet(controlplane.EndpointConfig{ID: "ws", URL: "wss://edge.example/flowersec/v5/tunnel", TLS: controlplane.CAPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	options := controlplane.TunnelIssueOptions{Endpoints: endpoints, Session: controlplane.SessionOptions{ChannelID: "channel"}, AuthorityScope: "issuer", ListenerAudience: "listener", RendezvousGroupID: "initial", FirstEndpointID: "device", SecondEndpointID: "server"}
	group, err := store.BeginTunnelRotation(ctx, options)
	if err != nil || group == "initial" {
		t.Fatalf("begin: %q %v", group, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if again, err := store.BeginTunnelRotation(ctx, options); err != nil || again != group {
		t.Fatalf("retry: %q %v", again, err)
	}
	first, err := store.ClaimTunnelRotation(ctx, group, "device")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimTunnelRotation(ctx, group, "device"); !errors.Is(err, sqlite.ErrRotationConflict) {
		t.Fatalf("redelivery: %v", err)
	}
	if _, err := store.ClaimTunnelRotation(ctx, group, "stranger"); !errors.Is(err, sqlite.ErrRotationConflict) {
		t.Fatalf("unrecognized endpoint: %v", err)
	}
	second, err := store.ClaimTunnelRotation(ctx, group, "server")
	if err != nil || bytes.Equal(first, second) {
		t.Fatalf("second grant: %v", err)
	}
	if _, err := store.AcknowledgeTunnelRotation(ctx, group, "device", true); !errors.Is(err, sqlite.ErrRotationConflict) {
		t.Fatalf("premature drain: %v", err)
	}
	for _, drained := range []bool{false, true} {
		for index, endpoint := range []string{"server", "device"} {
			both, err := store.AcknowledgeTunnelRotation(ctx, group, endpoint, drained)
			if err != nil || both != (index == 1) {
				t.Fatalf("barrier: %t %v", both, err)
			}
		}
	}
	options.RendezvousGroupID = group
	if next, err := store.BeginTunnelRotation(ctx, options); err != nil || next == group {
		t.Fatalf("next generation: %q %v", next, err)
	}
}

func TestPublishedCredentialSurvivesReopen(t *testing.T) {
	endpoints, err := controlplane.NewEndpointSet(controlplane.EndpointConfig{
		ID: "ws", URL: "wss://edge.example/flowersec/v5/direct", TLS: controlplane.CAPolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := controlplane.NewIssuer().IssueDirect(controlplane.DirectIssueOptions{
		Session: controlplane.SessionOptions{ChannelID: "sqlite-test"}, Endpoints: endpoints,
		RendezvousGroupID: "group", ListenerAudience: "listener", UpstreamAddress: "127.0.0.1:9000",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "credentials.db")
	store, err := sqlite.Create(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	record := issued.AuthorizationRecord()
	if err := errors.Join(store.Publish(ctx, record), store.Close()); err != nil {
		t.Fatalf("publish and close: %v", err)
	}
	reopened, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := reopened.Revoke(ctx, issued.LookupKey()); err != nil {
		t.Fatalf("revoke persisted credential: %v", err)
	}
	if err := reopened.Publish(ctx, record); err == nil {
		t.Fatal("published a second record with the revoked credential's key")
	}
}
