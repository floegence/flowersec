package flowersec

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v7/internal/protocolv3"
)

func TestRotateWhileOldOperationStillOwnsSession(t *testing.T) {
	serverTLS, roots := controllerNetworkTLS(t)
	source := &networkRestartSource{serverTLS: serverTLS}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	controller, err := NewRotatingConnectionController(source, ConnectionControllerOptions{Connector: ConnectorOptions{TrustRoots: roots}}, SessionRotationOptions{MinimumRemaining: protocolv3.MaxStreamLedgerSlots - 1})
	if err != nil {
		t.Fatal(err)
	}
	controller.Start(ctx)
	t.Cleanup(func() { closeController(t, controller); source.stopAll() })
	_, err = controller.WaitForSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for generation := 0; generation < 2; generation++ {
		old, finish, err := controller.AcquireSession(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer finish()
		stream, err := old.OpenStream(ctx, "rotation-operation", StreamMetadata{})
		if err != nil {
			t.Fatal(err)
		}
		for snapshot := controller.Snapshot(); snapshot.CurrentSession == old || snapshot.CurrentSession == nil; {
			if snapshot.State == ConnectionFailed {
				t.Fatalf("replacement failed: %v", snapshot.Diagnostic())
			}
			snapshot, err = controller.WaitForSnapshotChange(ctx, snapshot)
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err := old.ProbeLiveness(ctx); err != nil {
			t.Fatalf("in-flight operation lost its session: %v", err)
		}
		server := source.waitServer(t, generation)
		server.mu.Lock()
		secure := server.secure
		server.mu.Unlock()
		incoming, err := secure.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte{byte(generation + 1)}, 1024)
		if _, err := stream.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := stream.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		upload, err := io.ReadAll(incoming.Stream)
		if err != nil || !bytes.Equal(upload, payload) {
			t.Fatalf("old generation upload: %d bytes, %v", len(upload), err)
		}
		if err := incoming.Stream.Close(); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		finish()
		if _, err := old.WaitTermination(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := source.acquireCount(); got != 3 {
		t.Fatalf("issued %d leases, want 3", got)
	}
}
