package flowersec

import (
	"context"
	"fmt"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/artifactv3"
	"github.com/floegence/flowersec/flowersec-go/v8/internal/tunnelauth"
)

type EndpointIdentity = tunnelauth.Identity
type EndpointPublicKey = tunnelauth.PublicKey

func GenerateEndpointIdentity() (*EndpointIdentity, error) { return tunnelauth.GenerateIdentity() }
func ImportEndpointPrivate(raw []byte) (*EndpointIdentity, error) {
	return tunnelauth.ImportIdentity(raw)
}
func ImportEndpointPublic(raw []byte) (*EndpointPublicKey, error) {
	return tunnelauth.ImportPublicKey(raw)
}

type TunnelAuth struct {
	credentials *tunnelauth.Credentials
}

func NewTunnelAuthInitiator(trustedResponder *EndpointPublicKey) (TunnelAuth, error) {
	credentials, err := tunnelauth.NewCredentials(1, tunnelauth.Responder, nil, trustedResponder)
	return TunnelAuth{credentials}, err
}

func NewTunnelAuthResponder(identity *EndpointIdentity) (TunnelAuth, error) {
	credentials, err := tunnelauth.NewCredentials(2, tunnelauth.Responder, identity, nil)
	return TunnelAuth{credentials}, err
}

func NewTunnelAuthMutualInitiator(identity *EndpointIdentity, trustedResponder *EndpointPublicKey) (TunnelAuth, error) {
	credentials, err := tunnelauth.NewCredentials(1, tunnelauth.Mutual, identity, trustedResponder)
	return TunnelAuth{credentials}, err
}

func NewTunnelAuthMutualResponder(identity *EndpointIdentity, trustedInitiator *EndpointPublicKey) (TunnelAuth, error) {
	credentials, err := tunnelauth.NewCredentials(2, tunnelauth.Mutual, identity, trustedInitiator)
	return TunnelAuth{credentials}, err
}

func (auth TunnelAuth) matches(artifact *artifactv3.Artifact) bool {
	return artifact != nil && artifact.Profile == artifactv3.TunnelAuthProfile && auth.credentials.Matches(artifact.Path.Role, tunnelauth.Mode(artifact.Session.AuthMode))
}

type TunnelAuthArtifact struct{ artifact Artifact }
type TunnelAuthLease struct{ lease ArtifactLease }

func (artifact TunnelAuthArtifact) LookupKey() string { return artifact.artifact.LookupKey() }

func (TunnelAuthArtifact) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, "Flowersec.TunnelAuthArtifact")
}
func (TunnelAuthLease) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, "Flowersec.TunnelAuthLease")
}

func ParseTunnelAuthArtifact(raw []byte) (TunnelAuthArtifact, error) {
	value, err := artifactv3.TunnelAuthV1.ParseArtifactJSON(raw)
	if err != nil {
		return TunnelAuthArtifact{}, ErrInvalidArtifact
	}
	return TunnelAuthArtifact{Artifact{value}}, nil
}

func NewTunnelAuthLease(artifact TunnelAuthArtifact, commitSpend func(context.Context) error) (TunnelAuthLease, error) {
	lease, err := NewArtifactLease(artifact.artifact, commitSpend)
	return TunnelAuthLease{lease}, err
}

func NewTunnelAuthLeaseWithRetirement(artifact TunnelAuthArtifact, commitSpend, retire func(context.Context) error) (TunnelAuthLease, error) {
	lease, err := NewArtifactLeaseWithRetirement(artifact.artifact, commitSpend, retire)
	return TunnelAuthLease{lease}, err
}

type TunnelAuthOptions struct {
	ConnectorOptions
	Suite                             uint16
	ExpectedChannel, ExpectedAudience string
}

type tunnelAuthPolicy struct {
	auth              TunnelAuth
	suite             uint16
	channel, audience string
}

func (options TunnelAuthOptions) policy(auth TunnelAuth) (*tunnelAuthPolicy, error) {
	suite := options.Suite
	if suite == 0 {
		suite = 1
	}
	if auth.credentials == nil || suite > 3 || options.KeyExchange != KeyExchangeClassic {
		return nil, ErrInvalidConnectorOptions
	}
	return &tunnelAuthPolicy{auth: auth, suite: suite, channel: options.ExpectedChannel, audience: options.ExpectedAudience}, nil
}

func (policy *tunnelAuthPolicy) matches(artifact *artifactv3.Artifact) bool {
	return policy.auth.matches(artifact) && policy.suite == artifact.Session.DefaultSuite && (policy.channel == "" || policy.channel == artifact.Session.ChannelID) && (policy.audience == "" || policy.audience == artifact.Path.ListenerAudience)
}

func ConnectAuthenticatedTunnel(ctx context.Context, lease TunnelAuthLease, auth TunnelAuth, options TunnelAuthOptions) (Session, error) {
	policy, err := options.policy(auth)
	if err != nil || !policy.matches(lease.lease.artifact.value) {
		return nil, &ConnectError{code: ConnectArtifactInvalid, disposition: terminalDisposition()}
	}
	lease.lease.auth = policy
	connection := options.ConnectorOptions
	connection.EnableHybridKeyExchange = policy.suite == 3
	return Connect(ctx, lease.lease, connection)
}

type TunnelAuthArtifactSource interface {
	Acquire(context.Context) (TunnelAuthLease, *ArtifactSourceError)
}

type authenticatedTicketSource struct {
	source TunnelAuthArtifactSource
	policy *tunnelAuthPolicy
}

func (source authenticatedTicketSource) Acquire(ctx context.Context) (ArtifactLease, *ArtifactSourceError) {
	lease, failure := source.source.Acquire(ctx)
	lease.lease.auth = source.policy
	return lease.lease, failure
}

type TunnelAuthControllerOptions struct {
	TunnelAuthOptions
	MaximumAttempts uint64
}

func NewAuthenticatedTunnelController(source TunnelAuthArtifactSource, auth TunnelAuth, options TunnelAuthControllerOptions) (*ConnectionController, error) {
	policy, err := options.policy(auth)
	if source == nil || err != nil {
		return nil, ErrInvalidConnectorOptions
	}
	connection := options.ConnectorOptions
	connection.EnableHybridKeyExchange = policy.suite == 3
	return NewConnectionController(authenticatedTicketSource{source, policy}, ConnectionControllerOptions{Connector: connection, MaximumAttempts: options.MaximumAttempts})
}
