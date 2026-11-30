package flowersec

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/artifactv3"
	"github.com/floegence/flowersec/flowersec-go/v8/internal/protocolv3"
	"github.com/floegence/flowersec/flowersec-go/v8/internal/sessionv3"
)

type SessionRotationOptions struct {
	MinimumRemaining uint64
	SetupBudget      time.Duration
	DrainTimeout     time.Duration
	Ready            func(context.Context, Session) error
	Drain            func(context.Context, Session) error
}

type managedGeneration struct {
	session    Session
	operations int
	retired    bool
	empty      chan struct{}
}

type rotationBinding struct {
	kind                                          artifactv3.PathKind
	channel, audience, local, peer, group, lookup string
	role                                          uint8
	scopes                                        [32]byte
}

func generationBinding(artifact *artifactv3.Artifact) rotationBinding {
	path := artifact.Path
	scoped, _ := json.Marshal(artifact.Scoped)
	return rotationBinding{kind: path.Kind, channel: artifact.Session.ChannelID, audience: path.ListenerAudience, local: path.LocalEndpointInstanceID, peer: path.ExpectedPeerEndpointInstanceID, group: path.RendezvousGroupID, role: path.Role, lookup: artifact.LookupKey(), scopes: sha256.Sum256(scoped)}
}

type managedRotation struct {
	options  SessionRotationOptions
	active   *managedGeneration
	binding  rotationBinding
	draining chan struct{}
}

func NewRotatingConnectionController(source ArtifactSource, options ConnectionControllerOptions, rotation SessionRotationOptions) (*ConnectionController, error) {
	if rotation.MinimumRemaining == 0 {
		rotation.MinimumRemaining = 4096
	}
	if rotation.SetupBudget == 0 {
		rotation.SetupBudget = 10 * time.Second
	}
	if rotation.MinimumRemaining >= protocolv3.MaxStreamLedgerSlots || rotation.SetupBudget < 0 || rotation.DrainTimeout < 0 {
		return nil, ErrInvalidConnectionController
	}
	controller, err := NewConnectionController(source, options)
	if err != nil {
		return nil, err
	}
	controller.rotation = &managedRotation{options: rotation}
	return controller, nil
}

func (rotation *managedRotation) accepts(artifact *artifactv3.Artifact) bool {
	if artifact.Path.Kind == artifactv3.PathTunnel && (rotation.options.Ready == nil || rotation.options.Drain == nil) {
		return false
	}
	current, next := rotation.binding, generationBinding(artifact)
	if current.lookup == "" {
		return true
	}
	return current.canReplaceWith(next)
}

func (current rotationBinding) canReplaceWith(next rotationBinding) bool {
	if current.lookup == next.lookup || (next.kind == artifactv3.PathTunnel && current.group == next.group) {
		return false
	}
	current.lookup, current.group = next.lookup, next.group
	return current == next
}

func validHybridFallback(previous, next *artifactv3.Artifact) bool {
	if previous == nil || next == nil || previous.Session.DefaultSuite != uint16(protocolv3.SuiteXWing) || next.Session.DefaultSuite == uint16(protocolv3.SuiteXWing) || previous.Session.E2EEPSK == next.Session.E2EEPSK || !generationBinding(previous).canReplaceWith(generationBinding(next)) {
		return false
	}
	_, _, before, err := artifactv3.CanonicalizeCandidates(previous.Path.Kind, previous.Path.Candidates)
	if err != nil {
		return false
	}
	_, _, after, err := artifactv3.CanonicalizeCandidates(next.Path.Kind, next.Path.Candidates)
	return err == nil && before == after
}

func (rotation *managedRotation) waitForReplacement(ctx context.Context, current Session) bool {
	session, ok := current.(*opaqueSessionV3)
	if !ok {
		return false
	}
	watch := sessionv3.WatchStreamBudget(session.inner, rotation.options.MinimumRemaining, rotation.options.SetupBudget)
	select {
	case <-watch:
		select {
		case <-session.inner.Termination():
			return false
		default:
			return ctx.Err() == nil
		}
	case <-session.inner.Termination():
		return false
	case <-ctx.Done():
		return false
	}
}

func (rotation *managedRotation) publish(ctx context.Context, session Session, artifact *artifactv3.Artifact) {
	old := rotation.active
	rotation.active = &managedGeneration{session: session, empty: make(chan struct{})}
	rotation.binding = generationBinding(artifact)
	if old == nil {
		return
	}
	old.retired = true
	if old.operations == 0 {
		close(old.empty)
	}
	finished := make(chan struct{})
	rotation.draining = finished
	go func() {
		defer close(finished)
		drain := ctx
		var cancel context.CancelFunc
		if rotation.options.DrainTimeout > 0 {
			drain, cancel = context.WithTimeout(ctx, rotation.options.DrainTimeout)
			defer cancel()
		}
		select {
		case <-old.empty:
			if drain.Err() == nil && rotation.options.Drain != nil {
				_ = rotation.options.Drain(drain, old.session)
			}
		case <-drain.Done():
		}
		_ = old.session.Close()
	}()
}

func (controller *ConnectionController) waitForRotationSlot(ctx context.Context) bool {
	if done := controller.rotation.draining; done != nil {
		select {
		case <-done:
			controller.rotation.draining = nil
		case <-ctx.Done():
			return false
		}
	}
	return true
}

func (controller *ConnectionController) stopRotation() {
	controller.cancel()
	if done := controller.rotation.draining; done != nil {
		<-done
	}
}

func (controller *ConnectionController) AcquireSession(ctx context.Context) (Session, func(), error) {
	if controller == nil || controller.rotation == nil {
		return nil, nil, ErrInvalidConnectionController
	}
	if ctx == nil {
		ctx = context.Background()
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	current := controller.rotation.active
	if controller.closing || current == nil || controller.currentSession != current.session || controller.snapshot.State == ConnectionFailed || controller.snapshot.State == ConnectionClosed {
		return nil, nil, &SessionError{code: SessionClosed}
	}
	session, ok := current.session.(*opaqueSessionV3)
	if !ok || !sessionv3.CanAllocateStream(session.inner) {
		return nil, nil, &SessionError{code: SessionResourceExhausted}
	}
	current.operations++
	return current.session, sync.OnceFunc(func() {
		controller.mu.Lock()
		defer controller.mu.Unlock()
		current.operations--
		if current.retired && current.operations == 0 {
			close(current.empty)
		}
	}), nil
}
