package artifactv3

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
)

const (
	AdmissionBindingLabelV3   = "flowersec-v5-admission\x00"
	AcceptorAdmissionsLabelV3 = "flowersec-v5-acceptor-admissions\x00"
)

type directRequestWire struct {
	CandidateSetHashBase64URL    string               `json:"candidate_set_hash_b64u"`
	Candidates                   []CanonicalCandidate `json:"candidates"`
	ChannelID                    string               `json:"channel_id"`
	ChosenCandidateID            string               `json:"chosen_candidate_id"`
	ListenerAudience             string               `json:"listener_audience"`
	Profile                      string               `json:"profile"`
	RendezvousGroupID            string               `json:"rendezvous_group_id"`
	RoutingToken                 string               `json:"routing_token"`
	SessionContractHashBase64URL string               `json:"session_contract_hash_b64u"`
}

type tunnelRequestWire struct {
	AttachToken                  string               `json:"attach_token"`
	CandidateSetHashBase64URL    string               `json:"candidate_set_hash_b64u"`
	Candidates                   []CanonicalCandidate `json:"candidates"`
	ChannelID                    string               `json:"channel_id"`
	ChosenCandidateID            string               `json:"chosen_candidate_id"`
	EndpointInstanceID           string               `json:"endpoint_instance_id"`
	ListenerAudience             string               `json:"listener_audience"`
	Profile                      string               `json:"profile"`
	RendezvousGroupID            string               `json:"rendezvous_group_id"`
	Role                         uint8                `json:"role"`
	SessionContractHashBase64URL string               `json:"session_contract_hash_b64u"`
}

func BuildRequest(artifact Artifact, chosenCandidateID string) (Request, error) {
	return TransportV5.BuildRequest(artifact, chosenCandidateID)
}

func (profile WireProfile) BuildRequest(artifact Artifact, chosenCandidateID string) (Request, error) {
	if _, err := profile.validateArtifactWithCandidates(artifact); err != nil {
		return Request{}, err
	}
	candidates, _, candidateHash, err := profile.CanonicalizeCandidates(artifact.Path.Kind, artifact.Path.Candidates)
	if err != nil {
		return Request{}, err
	}
	request := requestFromValidatedArtifact(artifact, candidates, candidateHash, chosenCandidateID)
	if err := profile.validateRequest(request); err != nil {
		return Request{}, err
	}
	return request, nil
}

func requestFromValidatedArtifact(artifact Artifact, candidates []CanonicalCandidate, candidateHash [32]byte, chosenCandidateID string) Request {
	request := Request{
		PathKind:            artifact.Path.Kind,
		Profile:             artifact.Profile,
		ChannelID:           artifact.Session.ChannelID,
		SessionContractHash: artifact.Session.ContractHash,
		RendezvousGroupID:   artifact.Path.RendezvousGroupID,
		Candidates:          candidates,
		CandidateSetHash:    candidateHash,
		ChosenCandidateID:   chosenCandidateID,
		ListenerAudience:    artifact.Path.ListenerAudience,
	}
	if artifact.Path.Kind == PathDirect {
		request.RoutingToken = artifact.Path.RoutingToken
	} else {
		request.Role = artifact.Path.Role
		request.EndpointInstanceID = artifact.Path.LocalEndpointInstanceID
		request.AttachToken = artifact.Path.Token
	}
	return request
}

func MarshalArtifactRequest(artifact Artifact, chosenCandidateID string) ([]byte, error) {
	return TransportV5.MarshalArtifactRequest(artifact, chosenCandidateID)
}

func (profile WireProfile) MarshalArtifactRequest(artifact Artifact, chosenCandidateID string) ([]byte, error) {
	request, err := profile.BuildRequest(artifact, chosenCandidateID)
	if err != nil {
		return nil, err
	}
	return profile.marshalValidatedRequest(request)
}

func MarshalRequest(request Request) ([]byte, error) {
	if err := TransportV5.validateRequest(request); err != nil {
		return nil, err
	}
	return TransportV5.marshalValidatedRequest(request)
}

func (profile WireProfile) marshalValidatedRequest(request Request) ([]byte, error) {
	payload, err := marshalRequestPayload(request)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxCanonicalFSB3Payload {
		return nil, ErrFSB3PayloadTooLarge
	}
	out := make([]byte, FSB3HeaderSize+len(payload))
	copy(out[0:4], profile.admissionMagic(false))
	out[4] = byte(profile)
	out[5] = pathKindCode(request.PathKind)
	binary.BigEndian.PutUint32(out[8:12], uint32(len(payload)))
	copy(out[12:], payload)
	return out, nil
}

func ReadRequest(reader io.Reader) (*DecodedRequest, error) {
	return TransportV5.ReadRequest(reader)
}

func (profile WireProfile) ReadRequest(reader io.Reader) (*DecodedRequest, error) {
	var header [FSB3HeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrInvalidFSB3, err)
	}
	if string(header[0:4]) != profile.admissionMagic(false) || header[4] != byte(profile) || header[6] != 0 || header[7] != 0 {
		return nil, ErrInvalidFSB3
	}
	kind, err := pathKindFromCode(header[5])
	if err != nil || !profile.accepts(kind) {
		return nil, ErrInvalidFSB3
	}
	payloadLength := binary.BigEndian.Uint32(header[8:12])
	if payloadLength > MaxCanonicalFSB3Payload {
		return nil, ErrFSB3PayloadTooLarge
	}
	if payloadLength == 0 {
		return nil, ErrInvalidFSB3
	}
	payload := make([]byte, int(payloadLength))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrInvalidFSB3, err)
	}
	request, err := decodeRequestPayload(kind, payload)
	if err != nil {
		return nil, err
	}
	if err := profile.validateRequest(request); err != nil {
		return nil, err
	}
	canonical, err := marshalRequestPayload(request)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(payload, canonical) {
		return nil, ErrNonCanonicalFSB3
	}
	raw := make([]byte, FSB3HeaderSize+len(payload))
	copy(raw, header[:])
	copy(raw[FSB3HeaderSize:], payload)
	return &DecodedRequest{Request: request, Raw: raw, LocalAdmissionBinding: profile.AdmissionBinding(raw)}, nil
}

func ParseRequest(raw []byte) (*DecodedRequest, error) {
	return TransportV5.ParseRequest(raw)
}

func (profile WireProfile) ParseRequest(raw []byte) (*DecodedRequest, error) {
	reader := bytes.NewReader(raw)
	request, err := profile.ReadRequest(reader)
	if err != nil {
		return nil, err
	}
	if reader.Len() != 0 {
		return nil, fmt.Errorf("%w: bytes after declared payload", ErrInvalidFSB3)
	}
	return request, nil
}

func AdmissionBinding(rawFSB3 []byte) [32]byte {
	return TransportV5.AdmissionBinding(rawFSB3)
}

func (profile WireProfile) AdmissionBinding(rawFSB3 []byte) [32]byte {
	label := profile.domain("admission")
	preimage := make([]byte, 0, len(label)+len(rawFSB3))
	preimage = append(preimage, label...)
	preimage = append(preimage, rawFSB3...)
	return sha256.Sum256(preimage)
}

func AcceptorAdmissionsHash(rawFrames [][]byte) ([32]byte, error) {
	if len(rawFrames) < 1 || len(rawFrames) > MaxCandidates {
		return [32]byte{}, ErrInvalidFSB3
	}
	type admission struct {
		candidateID string
		raw         []byte
	}
	admissions := make([]admission, 0, len(rawFrames))
	seen := make(map[string]struct{}, len(rawFrames))
	for _, raw := range rawFrames {
		decoded, err := ParseRequest(raw)
		if err != nil {
			return [32]byte{}, err
		}
		id := decoded.Request.ChosenCandidateID
		if _, duplicate := seen[id]; duplicate {
			return [32]byte{}, ErrInvalidFSB3
		}
		seen[id] = struct{}{}
		admissions = append(admissions, admission{candidateID: id, raw: slices.Clone(raw)})
	}
	slices.SortFunc(admissions, func(left, right admission) int {
		return bytes.Compare([]byte(left.candidateID), []byte(right.candidateID))
	})
	digest := sha256.New()
	_, _ = digest.Write([]byte(AcceptorAdmissionsLabelV3))
	var length [4]byte
	for _, item := range admissions {
		binary.BigEndian.PutUint32(length[:], uint32(len(item.raw)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write(item.raw)
	}
	var result [32]byte
	digest.Sum(result[:0])
	return result, nil
}

func (profile WireProfile) validateRequest(request Request) error {
	if !profile.accepts(request.PathKind) || request.Profile != profile.Name() {
		return fmt.Errorf("%w: path/profile", ErrInvalidFSB3)
	}
	if !validRegistryID(request.ChannelID, 128) || !validRegistryID(request.RendezvousGroupID, 128) || !validRegistryID(request.ListenerAudience, 128) {
		return fmt.Errorf("%w: common registry id", ErrInvalidFSB3)
	}
	source := make([]Candidate, 0, len(request.Candidates))
	for _, candidate := range request.Candidates {
		source = append(source, Candidate{
			ID: candidate.ID, Carrier: candidate.Carrier, URL: candidate.NormalizedURL,
			NormalizedURL: candidate.NormalizedURL, TLS: CloneTLSPolicy(candidate.TLS), WireProfile: candidate.WireProfile,
		})
	}
	canonicalCandidates, _, candidateHash, err := profile.CanonicalizeCandidates(request.PathKind, source)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidFSB3, err)
	}
	if !slices.EqualFunc(canonicalCandidates, request.Candidates, equalCanonicalCandidate) || candidateHash != request.CandidateSetHash {
		return fmt.Errorf("%w: candidate set hash or ordering", ErrInvalidFSB3)
	}
	chosen := false
	for _, candidate := range request.Candidates {
		if candidate.ID == request.ChosenCandidateID {
			chosen = true
			break
		}
	}
	if !chosen {
		return fmt.Errorf("%w: chosen candidate", ErrInvalidFSB3)
	}
	switch request.PathKind {
	case PathDirect:
		if !validASCII(request.RoutingToken, MaxAdmissionCredentialBytes) || request.Role != 0 || request.EndpointInstanceID != "" || request.AttachToken != "" {
			return fmt.Errorf("%w: direct variant", ErrInvalidFSB3)
		}
	case PathTunnel:
		if (request.Role != 1 && request.Role != 2) || !validRegistryID(request.EndpointInstanceID, 128) || !validASCII(request.AttachToken, MaxAdmissionCredentialBytes) || request.RoutingToken != "" {
			return fmt.Errorf("%w: tunnel variant", ErrInvalidFSB3)
		}
	}
	return nil
}

func equalCanonicalCandidate(left, right CanonicalCandidate) bool {
	return left.Carrier == right.Carrier && left.ID == right.ID && left.NormalizedURL == right.NormalizedURL &&
		left.WireProfile == right.WireProfile && left.TLS.Mode == right.TLS.Mode && slices.Equal(left.TLS.Pins, right.TLS.Pins)
}

func marshalRequestPayload(request Request) ([]byte, error) {
	if request.PathKind == PathDirect {
		return canonicalJSON(directRequestWire{
			CandidateSetHashBase64URL: encode32(request.CandidateSetHash),
			Candidates:                request.Candidates, ChannelID: request.ChannelID,
			ChosenCandidateID: request.ChosenCandidateID, ListenerAudience: request.ListenerAudience,
			Profile: request.Profile, RendezvousGroupID: request.RendezvousGroupID,
			RoutingToken: request.RoutingToken, SessionContractHashBase64URL: encode32(request.SessionContractHash),
		})
	}
	return canonicalJSON(tunnelRequestWire{
		AttachToken: request.AttachToken, CandidateSetHashBase64URL: encode32(request.CandidateSetHash),
		Candidates: request.Candidates, ChannelID: request.ChannelID,
		ChosenCandidateID: request.ChosenCandidateID, EndpointInstanceID: request.EndpointInstanceID,
		ListenerAudience: request.ListenerAudience, Profile: request.Profile,
		RendezvousGroupID: request.RendezvousGroupID, Role: request.Role,
		SessionContractHashBase64URL: encode32(request.SessionContractHash),
	})
}

func decodeRequestPayload(kind PathKind, payload []byte) (Request, error) {
	if kind == PathDirect {
		var wire directRequestWire
		if err := decodeStrictJSON(payload, &wire); err != nil {
			return Request{}, fmt.Errorf("%w: direct payload: %v", ErrInvalidFSB3, err)
		}
		sessionHash, candidateHash, err := decodeRequestHashes(wire.SessionContractHashBase64URL, wire.CandidateSetHashBase64URL)
		if err != nil {
			return Request{}, err
		}
		return Request{
			PathKind: kind, Profile: wire.Profile, ChannelID: wire.ChannelID,
			SessionContractHash: sessionHash, RendezvousGroupID: wire.RendezvousGroupID,
			Candidates: wire.Candidates, CandidateSetHash: candidateHash,
			ChosenCandidateID: wire.ChosenCandidateID, ListenerAudience: wire.ListenerAudience,
			RoutingToken: wire.RoutingToken,
		}, nil
	}
	var wire tunnelRequestWire
	if err := decodeStrictJSON(payload, &wire); err != nil {
		return Request{}, fmt.Errorf("%w: tunnel payload: %v", ErrInvalidFSB3, err)
	}
	sessionHash, candidateHash, err := decodeRequestHashes(wire.SessionContractHashBase64URL, wire.CandidateSetHashBase64URL)
	if err != nil {
		return Request{}, err
	}
	return Request{
		PathKind: kind, Profile: wire.Profile, ChannelID: wire.ChannelID,
		SessionContractHash: sessionHash, RendezvousGroupID: wire.RendezvousGroupID,
		Candidates: wire.Candidates, CandidateSetHash: candidateHash,
		ChosenCandidateID: wire.ChosenCandidateID, ListenerAudience: wire.ListenerAudience,
		Role: wire.Role, EndpointInstanceID: wire.EndpointInstanceID, AttachToken: wire.AttachToken,
	}, nil
}

func decodeRequestHashes(sessionValue, candidateValue string) ([32]byte, [32]byte, error) {
	sessionHash, err := decode32(sessionValue)
	if err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("%w: session contract hash", ErrInvalidFSB3)
	}
	candidateHash, err := decode32(candidateValue)
	if err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("%w: candidate set hash", ErrInvalidFSB3)
	}
	return sessionHash, candidateHash, nil
}

func MarshalResponse(response AdmissionResponse, reasons ReasonRegistry) ([]byte, error) {
	return TransportV5.MarshalResponse(response, reasons)
}

func (profile WireProfile) MarshalResponse(response AdmissionResponse, reasons ReasonRegistry) ([]byte, error) {
	if err := validateResponse(response, reasons); err != nil {
		return nil, err
	}
	out := make([]byte, FSA3HeaderSize+len(response.Reason))
	copy(out[0:4], profile.admissionMagic(true))
	out[4] = byte(profile)
	out[5] = byte(response.Status)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(response.Reason)))
	copy(out[8:], response.Reason)
	return out, nil
}

func ReadResponse(reader io.Reader, reasons ReasonRegistry) (AdmissionResponse, error) {
	return TransportV5.readResponse(reader, reasons, true)
}

// ReadClientResponse validates a bounded FSA3 response without making
// deployment-owned rejection reasons part of client runtime configuration.
func ReadClientResponse(reader io.Reader) (AdmissionResponse, error) {
	return TransportV5.ReadClientResponse(reader)
}

func (profile WireProfile) ReadClientResponse(reader io.Reader) (AdmissionResponse, error) {
	return profile.readResponse(reader, nil, false)
}

func (profile WireProfile) readResponse(reader io.Reader, reasons ReasonRegistry, requireRegisteredReason bool) (AdmissionResponse, error) {
	var header [FSA3HeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return AdmissionResponse{}, fmt.Errorf("%w: header: %v", ErrInvalidFSA3, err)
	}
	if string(header[0:4]) != profile.admissionMagic(true) || header[4] != byte(profile) {
		return AdmissionResponse{}, ErrInvalidFSA3
	}
	reasonLength := binary.BigEndian.Uint16(header[6:8])
	if reasonLength > MaxAdmissionReasonBytes {
		return AdmissionResponse{}, ErrInvalidFSA3
	}
	reason := make([]byte, int(reasonLength))
	if _, err := io.ReadFull(reader, reason); err != nil {
		return AdmissionResponse{}, fmt.Errorf("%w: reason: %v", ErrInvalidFSA3, err)
	}
	response := AdmissionResponse{Status: AdmissionStatus(header[5]), Reason: string(reason)}
	if err := validateResponseForPeer(response, reasons, requireRegisteredReason); err != nil {
		return AdmissionResponse{}, err
	}
	return response, nil
}

func ParseResponse(raw []byte, reasons ReasonRegistry) (AdmissionResponse, error) {
	reader := bytes.NewReader(raw)
	response, err := ReadResponse(reader, reasons)
	if err != nil {
		return AdmissionResponse{}, err
	}
	if reader.Len() != 0 {
		return AdmissionResponse{}, fmt.Errorf("%w: bytes after declared reason", ErrInvalidFSA3)
	}
	return response, nil
}

// ParseClientResponse validates one exact client-facing FSA3 message.
func ParseClientResponse(raw []byte) (AdmissionResponse, error) {
	return TransportV5.ParseClientResponse(raw)
}

func (profile WireProfile) ParseClientResponse(raw []byte) (AdmissionResponse, error) {
	reader := bytes.NewReader(raw)
	response, err := profile.ReadClientResponse(reader)
	if err != nil {
		return AdmissionResponse{}, err
	}
	if reader.Len() != 0 {
		return AdmissionResponse{}, fmt.Errorf("%w: bytes after declared reason", ErrInvalidFSA3)
	}
	return response, nil
}

func validateResponse(response AdmissionResponse, reasons ReasonRegistry) error {
	return validateResponseForPeer(response, reasons, true)
}

func validateResponseForPeer(response AdmissionResponse, reasons ReasonRegistry, requireRegisteredReason bool) error {
	switch response.Status {
	case AdmissionSuccess:
		if response.Reason != "" {
			return ErrInvalidFSA3
		}
		return nil
	case AdmissionReject, AdmissionRetryable:
		if !validReasonToken(response.Reason) || forbiddenTransportSecurityReason(response.Reason) {
			return ErrInvalidFSA3
		}
		if response.Reason == ReasonExpiredArtifact && response.Status != AdmissionRetryable {
			return ErrInvalidFSA3
		}
		if _, ok := reasons[response.Reason]; requireRegisteredReason && !ok {
			return fmt.Errorf("%w: %s", ErrUnknownAdmissionCode, response.Reason)
		}
		return nil
	default:
		return ErrInvalidFSA3
	}
}

func validReasonToken(reason string) bool {
	if len(reason) < 1 || len(reason) > MaxAdmissionReasonBytes || reason[0] < 'a' || reason[0] > 'z' {
		return false
	}
	for i := 1; i < len(reason); i++ {
		c := reason[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func forbiddenTransportSecurityReason(reason string) bool {
	switch reason {
	case "browser_pin_opaque", "ca_untrusted", "pin_mismatch", "pin_tls_unknown",
		"tls_failed", "tls_pin_mismatch", "tls_policy_expired", "tls_untrusted", "tls_unsupported",
		"transport_security_failed", "transport_security_unsupported":
		return true
	default:
		return false
	}
}

func pathKindCode(kind PathKind) byte {
	if kind == PathDirect {
		return 1
	}
	if kind == PathTunnel {
		return 2
	}
	return 0
}

func pathKindFromCode(code byte) (PathKind, error) {
	switch code {
	case 1:
		return PathDirect, nil
	case 2:
		return PathTunnel, nil
	default:
		return "", ErrInvalidFSB3
	}
}
