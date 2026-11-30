package controlplane

import (
	"fmt"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/artifactv3"
)

type TunnelAuthMode string

const (
	TunnelAuthResponder TunnelAuthMode = "responder"
	TunnelAuthMutual    TunnelAuthMode = "mutual"
)

type AuthenticatedTunnelSessionOptions struct {
	AuthMode          TunnelAuthMode
	Suite             uint16
	ChannelID         string
	ExpiresAt         time.Time
	IdleTimeout       time.Duration
	MaxInboundStreams uint16
}

type AuthenticatedTunnelIssueOptions struct {
	Session                                             AuthenticatedTunnelSessionOptions
	Endpoints                                           EndpointSet
	FirstEndpoints, SecondEndpoints                     EndpointSet
	AuthorityScope, RendezvousGroupID, ListenerAudience string
	FirstEndpointID, SecondEndpointID                   string
	AllowReplacement                                    bool
	FirstMetadata, SecondMetadata                       ArtifactMetadata
}

type AuthenticatedTunnelRecord struct{ record AuthorizationRecord }

func (record AuthenticatedTunnelRecord) LookupKey() string       { return record.record.LookupKey() }
func (record AuthenticatedTunnelRecord) Encode() ([]byte, error) { return record.record.Encode() }
func (AuthenticatedTunnelRecord) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, "Flowersec.AuthenticatedTunnelRecord")
}

type IssuedAuthenticatedTunnelArtifact struct{ issued IssuedArtifact }

func (issued IssuedAuthenticatedTunnelArtifact) ArtifactJSON() []byte {
	return issued.issued.ArtifactJSON()
}
func (issued IssuedAuthenticatedTunnelArtifact) LookupKey() string { return issued.issued.LookupKey() }
func (issued IssuedAuthenticatedTunnelArtifact) AuthorizationRecord() AuthenticatedTunnelRecord {
	return AuthenticatedTunnelRecord{issued.issued.record}
}
func (IssuedAuthenticatedTunnelArtifact) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, "Flowersec.IssuedAuthenticatedTunnelArtifact")
}

type IssuedAuthenticatedTunnelPair struct {
	First, Second IssuedAuthenticatedTunnelArtifact
}

func (issuer *Issuer) IssueAuthenticatedTunnelPair(options AuthenticatedTunnelIssueOptions) (IssuedAuthenticatedTunnelPair, error) {
	session := options.Session
	pair, err := issuer.issueTunnelPair(TunnelIssueOptions{
		Session:   SessionOptions{ChannelID: session.ChannelID, ExpiresAt: session.ExpiresAt, IdleTimeout: session.IdleTimeout, MaxInboundStreams: session.MaxInboundStreams},
		Endpoints: options.Endpoints, FirstEndpoints: options.FirstEndpoints, SecondEndpoints: options.SecondEndpoints,
		AuthorityScope: options.AuthorityScope, RendezvousGroupID: options.RendezvousGroupID, ListenerAudience: options.ListenerAudience,
		FirstEndpointID: options.FirstEndpointID, SecondEndpointID: options.SecondEndpointID, AllowReplacement: options.AllowReplacement,
		FirstMetadata: options.FirstMetadata, SecondMetadata: options.SecondMetadata,
	}, artifactv3.TunnelAuthV1, session.AuthMode, session.Suite)
	if err != nil {
		return IssuedAuthenticatedTunnelPair{}, err
	}
	return IssuedAuthenticatedTunnelPair{IssuedAuthenticatedTunnelArtifact{pair.First}, IssuedAuthenticatedTunnelArtifact{pair.Second}}, nil
}

func ParseAuthenticatedTunnelRecord(raw []byte) (AuthenticatedTunnelRecord, error) {
	record, err := parseProfileRecord(artifactv3.TunnelAuthV1, raw)
	return AuthenticatedTunnelRecord{record}, err
}

type AuthenticatedTunnelRequest struct{ request RuntimeAuthorizationRequest }

func (request AuthenticatedTunnelRequest) LookupKey() string { return request.request.LookupKey() }
func (AuthenticatedTunnelRequest) Format(state fmt.State, verb rune) {
	fmt.Fprint(state, "Flowersec.AuthenticatedTunnelRequest")
}

func ParseAuthenticatedTunnelRequest(raw []byte) (AuthenticatedTunnelRequest, error) {
	request, err := parseProfileRuntimeRequest(artifactv3.TunnelAuthV1, raw)
	return AuthenticatedTunnelRequest{request}, err
}

func AuthorizeAuthenticatedTunnelRuntime(request AuthenticatedTunnelRequest, record AuthenticatedTunnelRecord, leaseID string) (TunnelAuthorizationResponse, error) {
	return authorizeProfileTunnelAt(artifactv3.TunnelAuthV1, request.request, record.record, leaseID, time.Now())
}
