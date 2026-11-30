package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/artifactv3"
	"github.com/floegence/flowersec/flowersec-go/v8/internal/protocolv3"
	"github.com/floegence/flowersec/flowersec-go/v8/internal/tunnelauth"
)

type hpkeVector struct {
	Mode      tunnelauth.Mode `json:"mode"`
	Recipient string          `json:"recipient_private"`
	Sender    string          `json:"sender_private"`
	Enc       string          `json:"enc"`
}

type ephemeralVector struct {
	Suite  protocolv3.Suite `json:"suite"`
	Client string           `json:"client_public_b64u"`
	Server string           `json:"server_public_b64u"`
	Shared string           `json:"shared_secret_hex"`
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func load[T any](path string) T {
	var value T
	if err := json.Unmarshal(must(os.ReadFile(path)), &value); err != nil {
		panic(err)
	}
	return value
}

func main() {
	root := filepath.Join("..", "testdata")
	auth := load[[]hpkeVector](filepath.Join(root, "tunnel_auth_v1", "hpke.json"))
	shares := load[struct {
		Vectors []ephemeralVector `json:"vectors"`
	}](filepath.Join(root, "transport_v5", "handshake_vectors.json"))
	var vectors []map[string]any
	for _, identity := range auth {
		for _, ephemeral := range shares.Vectors {
			vectors = append(vectors, build(identity, ephemeral))
		}
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(vectors); err != nil {
		panic(err)
	}
}

func build(identity hpkeVector, ephemeral ephemeralVector) map[string]any {
	codec, wire := artifactv3.TunnelAuthV1, protocolv3.TunnelAuthV1
	suite := uint16(ephemeral.Suite)
	contract := artifactv3.SessionContract{AuthMode: string(identity.Mode), ChannelID: "work", InitExpireAtUnixSeconds: 4000000000, MaxInboundStreams: 4, EstablishTimeoutSeconds: 30, RekeyPrepareTimeoutSeconds: 10, RekeyCompletionTimeoutSeconds: 30, AllowedSuites: []uint16{suite}, DefaultSuite: suite}
	digest, _, err := codec.ComputeSessionContractHash(contract)
	if err != nil {
		panic(err)
	}
	contract.ContractHash = digest
	var admissions [2][32]byte
	var legs [2]map[string]string
	ids := [2]string{"left", "right"}
	for index, local := range ids {
		credential := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32))
		candidate := artifactv3.Candidate{ID: "edge", Carrier: artifactv3.CarrierWebSocket, URL: "wss://" + local + ".example/flowersec/tunnel-auth/v1", WireProfile: codec.Name(), TLS: artifactv3.TLSPolicy{Mode: artifactv3.TLSModeCA}}
		path := artifactv3.ArtifactPath{Kind: artifactv3.PathTunnel, Role: uint8(index + 1), LocalEndpointInstanceID: local, ExpectedPeerEndpointInstanceID: ids[1-index], Token: credential, RendezvousGroupID: "group", ListenerAudience: "relay", Candidates: []artifactv3.Candidate{candidate}}
		ticket := artifactv3.Artifact{Version: 1, Profile: codec.Name(), Path: path, Session: contract, Scoped: []artifactv3.ScopeMetadata{}, Correlation: artifactv3.CorrelationContext{Version: 1, Tags: []artifactv3.CorrelationTag{}}}
		encoded := must(codec.MarshalArtifactJSON(ticket))
		frame := must(codec.MarshalArtifactRequest(ticket, "edge"))
		admissions[index] = codec.AdmissionBinding(frame)
		legs[index] = map[string]string{"ticket": string(encoded), "lookup_key": codec.LookupKey(credential), "admission_hex": hex.EncodeToString(frame), "binding_hex": hex.EncodeToString(admissions[index][:])}
	}
	binding := tunnelauth.Binding{Mode: identity.Mode, Suite: suite, ChannelID: "work", RendezvousGroupID: "group", ListenerAudience: "relay", ClientEndpointID: ids[0], ServerEndpointID: ids[1], ContractHash: digest}
	context := must(json.Marshal(map[string]any{"profile": codec.Name(), "auth_mode": identity.Mode, "suite": suite, "channel_id": binding.ChannelID, "rendezvous_group_id": binding.RendezvousGroupID, "listener_audience": binding.ListenerAudience, "client_endpoint_instance_id": ids[0], "server_endpoint_instance_id": ids[1], "contract_hash_b64u": base64.RawURLEncoding.EncodeToString(digest[:])}))
	info := append(binary.BigEndian.AppendUint32([]byte("flowersec-tunnel-auth-v1-hpke\x00"), uint32(len(context))), context...)
	enc := must(hex.DecodeString(identity.Enc))
	recipient := must(tunnelauth.ImportIdentity(must(hex.DecodeString(identity.Recipient))))
	var peer *tunnelauth.PublicKey
	if identity.Sender != "" {
		peer = must(must(tunnelauth.ImportIdentity(must(hex.DecodeString(identity.Sender)))).PublicKey())
	}
	secret := must(tunnelauth.Respond(binding, enc, recipient, peer))
	prk := must(protocolv3.DeriveHandshakePRK(secret, must(hex.DecodeString(ephemeral.Shared))))
	preface := wire.MarshalControlPreface()
	init, h0, err := wire.MarshalClientInitWithH0(preface, protocolv3.ClientInit{Profile: codec.Name(), ChannelID: binding.ChannelID, SessionContractHash: digest, ClientRole: 1, Suite: ephemeral.Suite, HPKEEnc: enc, ClientEphemeralPublic: must(base64.RawURLEncoding.DecodeString(ephemeral.Client)), NonceC: [32]byte{3}, MaxInboundStreams: 4, ClientAdmissionBinding: admissions[0], ClientEndpointInstanceID: ids[0]})
	if err != nil {
		panic(err)
	}
	core := protocolv3.ServerFinishedCore{Suite: ephemeral.Suite, HandshakeID: bytes.Repeat([]byte{4}, 16), ServerEphemeralPublic: must(base64.RawURLEncoding.DecodeString(ephemeral.Server)), NonceS: [32]byte{5}, SessionContractHash: digest, MaxInboundStreams: 4, ServerAdmissionBinding: admissions[1], ServerEndpointInstanceID: ids[1]}
	serverCore := must(wire.MarshalServerFinishedCore(core, ephemeral.Suite))
	h1 := must(wire.ComputeHandshakeH1(h0, serverCore))
	_, serverMAC, err := wire.ComputeServerConfirm(prk, h1)
	if err != nil {
		panic(err)
	}
	server := must(wire.MarshalServerFinished(protocolv3.ServerFinished{Core: core, ServerConfirm: serverMAC}, ephemeral.Suite))
	clientCore := must(wire.MarshalClientFinishedCore(core.HandshakeID))
	h2 := must(wire.ComputeHandshakeH2(h1, server, clientCore))
	_, clientMAC, err := wire.ComputeClientConfirm(prk, h2)
	if err != nil {
		panic(err)
	}
	client := must(wire.MarshalClientFinished(protocolv3.ClientFinished{HandshakeID: core.HandshakeID, ClientConfirm: clientMAC}))
	h3 := must(wire.ComputeHandshakeH3(h2, client))
	session := protocolv3.DeriveSessionPRK(h3, prk)
	direction := protocolv3.DirectionClientToServer
	roots := must(wire.DeriveEpochZero(session, direction))
	material := must(wire.DeriveControlMaterial(roots.ControlRoot, h3, direction, 0))
	inner := must(protocolv3.MarshalInnerRecord(protocolv3.InnerSessionReady, nil))
	header := protocolv3.RecordHeader{CiphertextLength: uint32(len(inner) + 16)}
	sealed := must(wire.SealRecord(ephemeral.Suite, material.RecordKey, material.NoncePrefix, h3, 0, direction, header, inner))
	record := append(must(wire.MarshalRecordHeader(header)), sealed...)
	return map[string]any{"mode": identity.Mode, "suite": suite, "legs": legs, "info_hex": hex.EncodeToString(info), "secret_hex": hex.EncodeToString(secret), "shared_hex": ephemeral.Shared, "init_hex": hex.EncodeToString(init), "server_hex": hex.EncodeToString(server), "client_hex": hex.EncodeToString(client), "h0_hex": hex.EncodeToString(h0[:]), "h1_hex": hex.EncodeToString(h1[:]), "h2_hex": hex.EncodeToString(h2[:]), "h3_hex": hex.EncodeToString(h3[:]), "session_prk_hex": hex.EncodeToString(session[:]), "first_record_hex": hex.EncodeToString(record)}
}
