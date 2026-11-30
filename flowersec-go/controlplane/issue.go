package controlplane

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/artifactv3"
)

const (
	defaultArtifactLifetime = time.Minute
	maxArtifactLifetime     = 5 * time.Minute
	defaultIdleTimeout      = time.Minute
	defaultMaxInbound       = 32
)

// SessionOptions contains carrier-neutral session policy. Cryptographic suites,
// keys, protocol deadlines, and contract hashes are selected internally.
type SessionOptions struct {
	HybridKeyExchange bool
	ChannelID         string
	ExpiresAt         time.Time
	IdleTimeout       time.Duration
	MaxInboundStreams uint16
}

// Scope is bounded application metadata authenticated by the artifact.
type Scope struct {
	Name     string
	Version  uint16
	Critical bool
	Payload  json.RawMessage
}

// ArtifactMetadata carries bounded application scopes and diagnostic tags.
type ArtifactMetadata struct {
	Scopes          []Scope
	CorrelationTags map[string]string
}

// DirectIssueOptions issues one artifact for a Flowersec runtime listener. The
// upstream is application traffic, not a Flowersec carrier endpoint.
type DirectIssueOptions struct {
	Session           SessionOptions
	Endpoints         EndpointSet
	RendezvousGroupID string
	ListenerAudience  string
	UpstreamAddress   string
	Metadata          ArtifactMetadata
}

// TunnelIssueOptions issues the two complementary opaque artifacts for one
// rendezvous. Endpoint roles and attach credentials remain internal.
type TunnelIssueOptions struct {
	Session SessionOptions
	// Endpoints applies one deployment's endpoint set to both sides. To grant
	// different ingresses, leave it empty and supply both role-specific sets.
	Endpoints                       EndpointSet
	FirstEndpoints, SecondEndpoints EndpointSet
	// AuthorityScope is the trusted control-plane pairing partition. It stays
	// in the authorization records and is never taken from a peer's admission.
	AuthorityScope    string
	RendezvousGroupID string
	ListenerAudience  string
	FirstEndpointID   string
	SecondEndpointID  string
	AllowReplacement  bool
	FirstMetadata     ArtifactMetadata
	SecondMetadata    ArtifactMetadata
}

// Issuer creates single-use connection artifacts using the system cryptographic random source.
type Issuer struct {
	random io.Reader
	now    func() time.Time
}

// NewIssuer creates a production artifact issuer.
func NewIssuer() *Issuer {
	return &Issuer{random: rand.Reader, now: time.Now}
}

func newIssuerForTest(random io.Reader, now time.Time) *Issuer {
	return &Issuer{random: random, now: func() time.Time { return now }}
}

// IssuedArtifact contains only explicit opaque serialization boundaries and a
// matching authorization record. Generic formatting never reveals secrets.
type IssuedArtifact struct {
	record AuthorizationRecord
}

func (issued *IssuedArtifact) bindDirectProfile(profile string) {
	issued.record.directProfile = profile
	if issued.record.issued != nil {
		issued.record.issued.directProfile = profile
	}
}

// ArtifactJSON returns a defensive copy suitable for the artifact acquisition
// response body consumed by ParseArtifact.
func (issued IssuedArtifact) ArtifactJSON() []byte {
	return slices.Clone(issued.record.artifactJSON)
}

// AuthorizationRecord returns the opaque server-side authorization record.
func (issued IssuedArtifact) AuthorizationRecord() AuthorizationRecord {
	return issued.record
}

// LookupKey returns the non-secret credential hash used to locate the record
// when a Flowersec runtime submits an authorization request.
func (issued IssuedArtifact) LookupKey() string {
	return issued.record.LookupKey()
}

func (IssuedArtifact) String() string               { return "Flowersec.IssuedArtifact" }
func (IssuedArtifact) GoString() string             { return "controlplane.IssuedArtifact" }
func (IssuedArtifact) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }

// IssuedTunnelPair contains the artifacts for the two endpoint IDs supplied to
// IssueTunnelPair. Neither value exposes its role or peer binding.
type IssuedTunnelPair struct {
	First  IssuedArtifact
	Second IssuedArtifact
}

// IssueDirect creates one direct artifact and its matching opaque record.
func (issuer *Issuer) IssueDirect(options DirectIssueOptions) (IssuedArtifact, error) {
	issuanceNow, err := issuer.issuanceTime()
	if err != nil {
		return IssuedArtifact{}, err
	}
	contract, err := issuer.session(options.Session, issuanceNow)
	if err != nil {
		return IssuedArtifact{}, err
	}
	candidates, err := options.Endpoints.candidates(artifactv3.PathDirect, issuanceNow)
	if err != nil {
		return IssuedArtifact{}, err
	}
	if !validTCPAddress(options.UpstreamAddress) {
		return IssuedArtifact{}, ErrInvalidControlPlaneInput
	}
	credential, err := issuer.credential()
	if err != nil {
		return IssuedArtifact{}, err
	}
	artifact := artifactv3.Artifact{
		Version: 5, Profile: artifactv3.Profile, Session: contract,
		Path: artifactv3.ArtifactPath{
			Kind: artifactv3.PathDirect, RendezvousGroupID: options.RendezvousGroupID,
			ListenerAudience: options.ListenerAudience, RoutingToken: credential, Candidates: candidates,
		},
	}
	issued, err := issuedArtifact(artifact, options.Metadata, options.UpstreamAddress, "", false)
	if err == nil && usesProfileCandidate(&artifact) {
		issued.bindDirectProfile(artifactv3.Profile)
	}
	return issued, err
}

// IssueTunnelPair creates complementary artifacts with independent one-time
// credentials and one shared encrypted session contract.
func (issuer *Issuer) IssueTunnelPair(options TunnelIssueOptions) (IssuedTunnelPair, error) {
	return issuer.issueTunnelPair(options, artifactv3.TransportV5, "", 0)
}

func (issuer *Issuer) issueTunnelPair(options TunnelIssueOptions, profile artifactv3.WireProfile, mode TunnelAuthMode, suite uint16) (IssuedTunnelPair, error) {
	issuanceNow, err := issuer.issuanceTime()
	if err != nil {
		return IssuedTunnelPair{}, err
	}
	contract, err := issuer.profileSession(options.Session, issuanceNow, profile, mode, suite)
	if err != nil {
		return IssuedTunnelPair{}, err
	}
	sets := [2]EndpointSet{options.FirstEndpoints, options.SecondEndpoints}
	if len(options.Endpoints.endpoints) > 0 {
		if len(sets[0].endpoints) > 0 || len(sets[1].endpoints) > 0 {
			return IssuedTunnelPair{}, ErrInvalidControlPlaneInput
		}
		sets = [2]EndpointSet{options.Endpoints, options.Endpoints}
	}
	var candidates [2][]artifactv3.Candidate
	for i, set := range sets {
		if len(set.endpoints) == 0 {
			return IssuedTunnelPair{}, ErrInvalidControlPlaneInput
		}
		candidates[i], err = set.profileCandidates(profile, artifactv3.PathTunnel, issuanceNow)
		if err != nil {
			return IssuedTunnelPair{}, err
		}
	}
	scope := options.AuthorityScope
	if scope == "" { // Without a named authority grant, isolate this issuance from all other pairs.
		scope, err = issuer.credential()
		if err != nil {
			return IssuedTunnelPair{}, err
		}
	}
	if !leaseIDPattern.MatchString(scope) {
		return IssuedTunnelPair{}, ErrInvalidControlPlaneInput
	}
	firstCredential, err := issuer.credential()
	if err != nil {
		return IssuedTunnelPair{}, err
	}
	secondCredential, err := issuer.credential()
	if err != nil {
		return IssuedTunnelPair{}, err
	}
	build := func(role uint8, local, peer, credential string, metadata ArtifactMetadata) (IssuedArtifact, error) {
		artifact := artifactv3.Artifact{
			Version: int(profile), Profile: profile.Name(), Session: contract,
			Path: artifactv3.ArtifactPath{
				Kind: artifactv3.PathTunnel, RendezvousGroupID: options.RendezvousGroupID,
				ListenerAudience: options.ListenerAudience, Role: role,
				LocalEndpointInstanceID: local, ExpectedPeerEndpointInstanceID: peer,
				Token: credential, Candidates: candidates[role-1],
			},
		}
		return issueProfileArtifact(profile, artifact, metadata, "", scope, options.AllowReplacement)
	}
	first, err := build(1, options.FirstEndpointID, options.SecondEndpointID, firstCredential, options.FirstMetadata)
	if err != nil {
		return IssuedTunnelPair{}, err
	}
	second, err := build(2, options.SecondEndpointID, options.FirstEndpointID, secondCredential, options.SecondMetadata)
	if err != nil {
		return IssuedTunnelPair{}, err
	}
	return IssuedTunnelPair{First: first, Second: second}, nil
}

func (issuer *Issuer) issuanceTime() (time.Time, error) {
	if issuer == nil || issuer.random == nil || issuer.now == nil {
		return time.Time{}, ErrIssuanceFailed
	}
	now := issuer.now().UTC()
	if now.IsZero() {
		return time.Time{}, ErrIssuanceFailed
	}
	return now, nil
}

func (issuer *Issuer) session(options SessionOptions, now time.Time) (artifactv3.SessionContract, error) {
	return issuer.profileSession(options, now, artifactv3.TransportV5, "", 0)
}

func (issuer *Issuer) profileSession(options SessionOptions, now time.Time, profile artifactv3.WireProfile, mode TunnelAuthMode, suite uint16) (artifactv3.SessionContract, error) {
	if issuer == nil || issuer.random == nil || now.IsZero() {
		return artifactv3.SessionContract{}, ErrIssuanceFailed
	}
	expiresAt := options.ExpiresAt.UTC()
	if options.ExpiresAt.IsZero() {
		expiresAt = now.Add(defaultArtifactLifetime)
	}
	if !expiresAt.After(now) || expiresAt.After(now.Add(maxArtifactLifetime)) {
		return artifactv3.SessionContract{}, ErrInvalidControlPlaneInput
	}
	// The wire contract carries whole Unix seconds. Round future sub-second
	// expiries up so issuance cannot create an immediately expired artifact.
	expiresUnix := expiresAt.Unix()
	if time.Unix(expiresUnix, 0).Before(expiresAt) {
		expiresUnix++
	}
	normalizedExpiry := time.Unix(expiresUnix, 0).UTC()
	if !normalizedExpiry.After(now) || normalizedExpiry.After(now.Add(maxArtifactLifetime)) {
		return artifactv3.SessionContract{}, ErrInvalidControlPlaneInput
	}
	idle := options.IdleTimeout
	if idle == 0 {
		idle = defaultIdleTimeout
	}
	if idle < 0 || idle%time.Second != 0 || idle/time.Second > math.MaxUint32 {
		return artifactv3.SessionContract{}, ErrInvalidControlPlaneInput
	}
	maxInbound := options.MaxInboundStreams
	if maxInbound == 0 {
		maxInbound = defaultMaxInbound
	}
	contract := artifactv3.SessionContract{
		ChannelID: options.ChannelID, InitExpireAtUnixSeconds: expiresUnix,
		IdleTimeoutSeconds: uint32(idle / time.Second), EstablishTimeoutSeconds: 30,
		RekeyPrepareTimeoutSeconds: 10, RekeyCompletionTimeoutSeconds: 30,
		MaxInboundStreams: maxInbound,
		AllowedSuites:     []uint16{1, 2}, DefaultSuite: 1,
	}
	if profile == artifactv3.TunnelAuthV1 {
		contract.AuthMode = string(mode)
		contract.AllowedSuites, contract.DefaultSuite = []uint16{suite}, suite
	} else {
		if _, err := io.ReadFull(issuer.random, contract.E2EEPSK[:]); err != nil {
			return artifactv3.SessionContract{}, ErrIssuanceFailed
		}
		if options.HybridKeyExchange {
			contract.AllowedSuites, contract.DefaultSuite = []uint16{3}, 3
		}
	}
	hash, _, err := profile.ComputeSessionContractHash(contract)
	if err != nil {
		return artifactv3.SessionContract{}, ErrInvalidControlPlaneInput
	}
	contract.ContractHash = hash
	return contract, nil
}

func (issuer *Issuer) credential() (string, error) {
	var value [32]byte
	if _, err := io.ReadFull(issuer.random, value[:]); err != nil {
		return "", ErrIssuanceFailed
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func applyMetadata(artifact *artifactv3.Artifact, metadata ArtifactMetadata) {
	artifact.Scoped = make([]artifactv3.ScopeMetadata, 0, len(metadata.Scopes))
	for _, scope := range metadata.Scopes {
		artifact.Scoped = append(artifact.Scoped, artifactv3.ScopeMetadata{
			Scope: scope.Name, ScopeVersion: scope.Version, Critical: scope.Critical,
			Payload: slices.Clone(scope.Payload),
		})
	}
	keys := make([]string, 0, len(metadata.CorrelationTags))
	for key := range metadata.CorrelationTags {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	artifact.Correlation = artifactv3.CorrelationContext{Version: artifact.Version, Tags: make([]artifactv3.CorrelationTag, 0, len(keys))}
	for _, key := range keys {
		artifact.Correlation.Tags = append(artifact.Correlation.Tags, artifactv3.CorrelationTag{Key: key, Value: metadata.CorrelationTags[key]})
	}
}

func issuedArtifact(artifact artifactv3.Artifact, metadata ArtifactMetadata, directUpstream, authorityScope string, allowReplacement bool) (IssuedArtifact, error) {
	return issueProfileArtifact(artifactv3.TransportV5, artifact, metadata, directUpstream, authorityScope, allowReplacement)
}

func issueProfileArtifact(profile artifactv3.WireProfile, artifact artifactv3.Artifact, metadata ArtifactMetadata, directUpstream, authorityScope string, allowReplacement bool) (IssuedArtifact, error) {
	applyMetadata(&artifact, metadata)
	encoded, err := profile.MarshalArtifactJSON(artifact)
	if err != nil {
		return IssuedArtifact{}, ErrInvalidControlPlaneInput
	}
	record, err := newAuthorizationRecord(&artifact, encoded, directUpstream, allowReplacement)
	if err != nil {
		return IssuedArtifact{}, err
	}
	record.authorityScope = authorityScope
	if canPublishIssued(&artifact, directUpstream) {
		record.issued = &issuedPublication{
			artifact: &artifact, artifactHash: sha256.Sum256(encoded), lookupKey: record.lookupKey,
			directUpstream: directUpstream, authorityScope: authorityScope, allowReplacement: allowReplacement,
		}
	}
	return IssuedArtifact{record: record}, nil
}

// Without scoped payloads the validated artifact has a fixed JSON shape. URLs
// and the upstream are the only caller strings not already restricted to ASCII.
func canPublishIssued(artifact *artifactv3.Artifact, upstream string) bool {
	if len(artifact.Scoped) != 0 || !utf8.ValidString(upstream) {
		return false
	}
	for _, candidate := range artifact.Path.Candidates {
		if !utf8.ValidString(candidate.URL) {
			return false
		}
	}
	return true
}

func validTCPAddress(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 512 {
		return false
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil || host == "" || portText == "" || strings.ContainsAny(host, " \t\r\n") {
		return false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	return err == nil && port != 0
}
