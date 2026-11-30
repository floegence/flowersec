package protocolv3_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"

	protocolv3 "github.com/floegence/flowersec/flowersec-go/v8/internal/protocolv3"
)

type handshakeVectorFile struct {
	Version        int    `json:"version"`
	Profile        string `json:"profile"`
	RegistrySHA256 string `json:"registry_sha256"`
	DesignSHA256   string `json:"design_sha256"`
	Source         struct {
		Implementation string `json:"implementation"`
		Generator      string `json:"generator"`
	} `json:"source"`
	Vectors []handshakeVector `json:"vectors"`
}

type handshakeVector struct {
	ServerUnavailableHex            string `json:"server_unavailable_hex"`
	ID                              string `json:"id"`
	Suite                           uint16 `json:"suite"`
	Path                            string `json:"path"`
	MaxInboundStreams               uint16 `json:"max_inbound_streams"`
	ChannelID                       string `json:"channel_id"`
	ClientEndpointInstanceID        string `json:"client_endpoint_instance_id"`
	ServerEndpointInstanceID        string `json:"server_endpoint_instance_id"`
	PSKHex                          string `json:"psk_hex"`
	ClientPrivateHex                string `json:"client_private_hex"`
	ServerPrivateHex                string `json:"server_private_hex"`
	ClientPublicBase64URL           string `json:"client_public_b64u"`
	ServerPublicBase64URL           string `json:"server_public_b64u"`
	SharedSecretHex                 string `json:"shared_secret_hex"`
	SessionContractHashBase64URL    string `json:"session_contract_hash_b64u"`
	ClientAdmissionBindingBase64URL string `json:"client_admission_binding_b64u"`
	ServerAdmissionBindingBase64URL string `json:"server_admission_binding_b64u"`
	FSC5Hex                         string `json:"fsc5_hex"`
	ClientInitHex                   string `json:"client_init_hex"`
	ServerCoreHex                   string `json:"server_core_hex"`
	ServerFinishedHex               string `json:"server_finished_hex"`
	ClientCoreHex                   string `json:"client_core_hex"`
	ClientFinishedHex               string `json:"client_finished_hex"`
	HandshakePRKHex                 string `json:"handshake_prk_hex"`
	H0Hex                           string `json:"h0_hex"`
	H1Hex                           string `json:"h1_hex"`
	ServerConfirmKeyHex             string `json:"server_confirm_key_hex"`
	ServerConfirmHex                string `json:"server_confirm_hex"`
	H2Hex                           string `json:"h2_hex"`
	ClientConfirmKeyHex             string `json:"client_confirm_key_hex"`
	ClientConfirmHex                string `json:"client_confirm_hex"`
	H3Hex                           string `json:"h3_hex"`
	SessionPRKHex                   string `json:"session_prk_hex"`
}

func TestNodeHandshakeVectors(t *testing.T) {
	vectorFile := loadHandshakeVectors(t)
	if vectorFile.Version != 1 || vectorFile.Profile != "flowersec/5" || vectorFile.Source.Implementation != "Node.js built-in crypto only" {
		t.Fatalf("unexpected vector provenance: %+v", vectorFile)
	}
	if vectorFile.Source.Generator != "testdata/transport_v5/generate_handshake_vectors.mjs" || len(vectorFile.Vectors) != 3 {
		t.Fatalf("unexpected vectors: %+v", vectorFile.Source)
	}

	for _, vector := range vectorFile.Vectors {
		t.Run(vector.ID, func(t *testing.T) {
			suite := protocolv3.Suite(vector.Suite)
			psk := mustHandshakeHex(t, vector.PSKHex)
			clientPrivate := mustHandshakeHex(t, vector.ClientPrivateHex)
			serverPrivate := mustHandshakeHex(t, vector.ServerPrivateHex)
			clientPublic := mustB64(t, vector.ClientPublicBase64URL)
			serverPublic := mustB64(t, vector.ServerPublicBase64URL)
			if suite == protocolv3.SuiteXWing {
				private, public := xwing.DeriveKeyPairPacked(clientPrivate)
				_, ciphertext, err := xwing.Encapsulate(public, serverPrivate)
				if err != nil || !bytes.Equal(clientPublic, public) || !bytes.Equal(serverPublic, ciphertext) {
					t.Fatal("X-Wing vector key shares", err)
				}
				clientPrivate = private
				refusal, err := protocolv3.MarshalServerUnavailable([32]byte(psk), handshakeArray32(t, vector.H0Hex), [32]byte(mustB64(t, vector.ServerAdmissionBindingBase64URL)), vector.ServerEndpointInstanceID)
				if err != nil || !bytes.Equal(refusal, mustHandshakeHex(t, vector.ServerUnavailableHex)) {
					t.Fatal("X-Wing refusal vector", err)
				}
			} else {
				if got, err := protocolv3.EphemeralPublicKey(suite, clientPrivate); err != nil || !bytes.Equal(got, clientPublic) {
					t.Fatalf("client public = %x, error=%v", got, err)
				}
				if got, err := protocolv3.EphemeralPublicKey(suite, serverPrivate); err != nil || !bytes.Equal(got, serverPublic) {
					t.Fatalf("server public = %x, error=%v", got, err)
				}
			}
			shared, err := protocolv3.ClientSharedSecret(suite, clientPrivate, serverPublic)
			if err != nil || !bytes.Equal(shared, mustHandshakeHex(t, vector.SharedSecretHex)) {
				t.Fatalf("shared = %x, error=%v", shared, err)
			}

			controlPreface := mustHandshakeHex(t, vector.FSC5Hex)
			initRaw := mustHandshakeHex(t, vector.ClientInitHex)
			serverCoreRaw := mustHandshakeHex(t, vector.ServerCoreHex)
			serverRaw := mustHandshakeHex(t, vector.ServerFinishedHex)
			clientCoreRaw := mustHandshakeHex(t, vector.ClientCoreHex)
			clientRaw := mustHandshakeHex(t, vector.ClientFinishedHex)
			if err := protocolv3.ParseControlPreface(controlPreface); err != nil {
				t.Fatal(err)
			}
			init, err := protocolv3.ParseClientInit(initRaw)
			if err != nil {
				t.Fatal(err)
			}
			server, err := protocolv3.ParseServerFinished(serverRaw, suite)
			if err != nil {
				t.Fatal(err)
			}
			client, err := protocolv3.ParseClientFinished(clientRaw)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := protocolv3.MarshalClientInit(init); err != nil || !bytes.Equal(got, initRaw) {
				t.Fatalf("INIT remarshal error=%v", err)
			}
			if got, err := protocolv3.MarshalServerFinishedCore(server.Core, suite); err != nil || !bytes.Equal(got, serverCoreRaw) {
				t.Fatalf("server core remarshal error=%v", err)
			}
			if got, err := protocolv3.MarshalServerFinished(server, suite); err != nil || !bytes.Equal(got, serverRaw) {
				t.Fatalf("server remarshal error=%v", err)
			}
			if got, err := protocolv3.MarshalClientFinishedCore(client.HandshakeID); err != nil || !bytes.Equal(got, clientCoreRaw) {
				t.Fatalf("client core remarshal error=%v", err)
			}
			if got, err := protocolv3.MarshalClientFinished(client); err != nil || !bytes.Equal(got, clientRaw) {
				t.Fatalf("client remarshal error=%v", err)
			}

			handshakePRK, err := protocolv3.DeriveHandshakePRK(psk, shared)
			if err != nil || !bytes.Equal(handshakePRK[:], mustHandshakeHex(t, vector.HandshakePRKHex)) {
				t.Fatalf("handshake PRK = %x, error=%v", handshakePRK, err)
			}
			h0, err := protocolv3.ComputeHandshakeH0(controlPreface, initRaw)
			if err != nil || !bytes.Equal(h0[:], mustHandshakeHex(t, vector.H0Hex)) {
				t.Fatalf("H0 = %x, error=%v", h0, err)
			}
			sent, clientH0, err := protocolv3.MarshalClientInitWithH0(controlPreface, init)
			if err != nil || !bytes.Equal(sent, initRaw) || clientH0 != h0 {
				t.Fatalf("marshaled INIT or H0 differs from vector: %v", err)
			}
			received, serverH0, err := protocolv3.ParseClientInitWithH0(controlPreface, initRaw)
			if err != nil || !reflect.DeepEqual(received, init) || serverH0 != h0 {
				t.Fatalf("parsed INIT or H0 differs from vector: %v", err)
			}
			h1, err := protocolv3.ComputeHandshakeH1(h0, serverCoreRaw)
			if err != nil || !bytes.Equal(h1[:], mustHandshakeHex(t, vector.H1Hex)) {
				t.Fatalf("H1 = %x, error=%v", h1, err)
			}
			serverKey, serverConfirm, err := protocolv3.ComputeServerConfirm(handshakePRK, h1)
			if err != nil || !bytes.Equal(serverKey[:], mustHandshakeHex(t, vector.ServerConfirmKeyHex)) || !bytes.Equal(serverConfirm[:], mustHandshakeHex(t, vector.ServerConfirmHex)) || !protocolv3.VerifyServerConfirm(handshakePRK, h1, server.ServerConfirm) {
				t.Fatalf("server confirm mismatch error=%v", err)
			}
			h2, err := protocolv3.ComputeHandshakeH2(h1, serverRaw, clientCoreRaw)
			if err != nil || !bytes.Equal(h2[:], mustHandshakeHex(t, vector.H2Hex)) {
				t.Fatalf("H2 = %x, error=%v", h2, err)
			}
			clientKey, clientConfirm, err := protocolv3.ComputeClientConfirm(handshakePRK, h2)
			if err != nil || !bytes.Equal(clientKey[:], mustHandshakeHex(t, vector.ClientConfirmKeyHex)) || !bytes.Equal(clientConfirm[:], mustHandshakeHex(t, vector.ClientConfirmHex)) || !protocolv3.VerifyClientConfirm(handshakePRK, h2, client.ClientConfirm) {
				t.Fatalf("client confirm mismatch error=%v", err)
			}
			h3, err := protocolv3.ComputeHandshakeH3(h2, clientRaw)
			if err != nil || !bytes.Equal(h3[:], mustHandshakeHex(t, vector.H3Hex)) {
				t.Fatalf("H3 = %x, error=%v", h3, err)
			}
			sessionPRK := protocolv3.DeriveSessionPRK(h3, handshakePRK)
			if !bytes.Equal(sessionPRK[:], mustHandshakeHex(t, vector.SessionPRKHex)) {
				t.Fatalf("session PRK = %x", sessionPRK)
			}

			path := protocolv3.HandshakeDirect
			if vector.Path == "tunnel" {
				path = protocolv3.HandshakeTunnel
			}
			clientExpectation := protocolv3.HandshakeExpectations{
				Path: path, ChannelID: vector.ChannelID,
				SessionContractHash: mustB6432(t, vector.SessionContractHashBase64URL), Suite: suite,
				MaxInboundStreams:          vector.MaxInboundStreams,
				AdmissionBinding:           mustB6432(t, vector.ClientAdmissionBindingBase64URL),
				ExpectedEndpointInstanceID: vector.ClientEndpointInstanceID,
			}
			if err := protocolv3.ValidateClientInit(init, clientExpectation); err != nil {
				t.Fatal(err)
			}
			serverExpectation := protocolv3.HandshakeExpectations{
				Path: path, SessionContractHash: mustB6432(t, vector.SessionContractHashBase64URL), Suite: suite,
				MaxInboundStreams:          vector.MaxInboundStreams,
				AdmissionBinding:           mustB6432(t, vector.ServerAdmissionBindingBase64URL),
				ExpectedEndpointInstanceID: vector.ServerEndpointInstanceID,
			}
			if err := protocolv3.ValidateServerFinished(server, serverExpectation); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHandshakeConfirmAndTranscriptTampering(t *testing.T) {
	vector := loadHandshakeVectors(t).Vectors[0]
	suite := protocolv3.Suite(vector.Suite)
	handshakePRK := handshakeArray32(t, vector.HandshakePRKHex)
	controlPreface := mustHandshakeHex(t, vector.FSC5Hex)
	initRaw := mustHandshakeHex(t, vector.ClientInitHex)
	serverRaw := mustHandshakeHex(t, vector.ServerFinishedHex)
	clientCore := mustHandshakeHex(t, vector.ClientCoreHex)
	clientRaw := mustHandshakeHex(t, vector.ClientFinishedHex)
	server, err := protocolv3.ParseServerFinished(serverRaw, suite)
	if err != nil {
		t.Fatal(err)
	}
	client, err := protocolv3.ParseClientFinished(clientRaw)
	if err != nil {
		t.Fatal(err)
	}

	init, err := protocolv3.ParseClientInit(initRaw)
	if err != nil {
		t.Fatal(err)
	}
	initTampering := []struct {
		name   string
		mutate func(*protocolv3.ClientInit)
	}{
		{name: "admission binding", mutate: func(v *protocolv3.ClientInit) { v.ClientAdmissionBinding[0] ^= 1 }},
		{name: "session contract hash", mutate: func(v *protocolv3.ClientInit) { v.SessionContractHash[0] ^= 1 }},
		{name: "max inbound streams", mutate: func(v *protocolv3.ClientInit) { v.MaxInboundStreams++ }},
	}
	for _, tt := range initTampering {
		t.Run("INIT "+tt.name, func(t *testing.T) {
			mutated := init
			tt.mutate(&mutated)
			mutatedRaw, marshalErr := protocolv3.MarshalClientInit(mutated)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			h0, hashErr := protocolv3.ComputeHandshakeH0(controlPreface, mutatedRaw)
			if hashErr != nil {
				t.Fatal(hashErr)
			}
			h1, hashErr := protocolv3.ComputeHandshakeH1(h0, mustHandshakeHex(t, vector.ServerCoreHex))
			if hashErr != nil {
				t.Fatal(hashErr)
			}
			if protocolv3.VerifyServerConfirm(handshakePRK, h1, server.ServerConfirm) {
				t.Fatalf("server confirm accepted %s tamper", tt.name)
			}
		})
	}

	serverTampering := []struct {
		name   string
		mutate func(*protocolv3.ServerFinished)
	}{
		{name: "admission binding", mutate: func(v *protocolv3.ServerFinished) { v.Core.ServerAdmissionBinding[0] ^= 1 }},
		{name: "session contract hash", mutate: func(v *protocolv3.ServerFinished) { v.Core.SessionContractHash[0] ^= 1 }},
		{name: "max inbound streams", mutate: func(v *protocolv3.ServerFinished) { v.Core.MaxInboundStreams++ }},
		{name: "endpoint instance ID", mutate: func(v *protocolv3.ServerFinished) { v.Core.ServerEndpointInstanceID = "tampered-endpoint" }},
	}
	for _, tt := range serverTampering {
		t.Run("FINISHED "+tt.name, func(t *testing.T) {
			mutated := server
			mutated.Core.HandshakeID = append([]byte(nil), server.Core.HandshakeID...)
			mutated.Core.ServerEphemeralPublic = append([]byte(nil), server.Core.ServerEphemeralPublic...)
			tt.mutate(&mutated)
			mutatedRaw, marshalErr := protocolv3.MarshalServerFinished(mutated, suite)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			h2, hashErr := protocolv3.ComputeHandshakeH2(handshakeArray32(t, vector.H1Hex), mutatedRaw, clientCore)
			if hashErr != nil {
				t.Fatal(hashErr)
			}
			if protocolv3.VerifyClientConfirm(handshakePRK, h2, client.ClientConfirm) {
				t.Fatalf("client confirm accepted %s tamper", tt.name)
			}
		})
	}

	badServerConfirm := server.ServerConfirm
	badServerConfirm[0] ^= 1
	if protocolv3.VerifyServerConfirm(handshakePRK, handshakeArray32(t, vector.H1Hex), badServerConfirm) {
		t.Fatal("accepted tampered server confirm")
	}
	badClientConfirm := client.ClientConfirm
	badClientConfirm[0] ^= 1
	if protocolv3.VerifyClientConfirm(handshakePRK, handshakeArray32(t, vector.H2Hex), badClientConfirm) {
		t.Fatal("accepted tampered client confirm")
	}
}

func TestHandshakeH0RejectsInvalidInput(t *testing.T) {
	vector := loadHandshakeVectors(t).Vectors[0]
	preface := mustHandshakeHex(t, vector.FSC5Hex)
	raw := mustHandshakeHex(t, vector.ClientInitHex)
	init, err := protocolv3.ParseClientInit(raw)
	if err != nil {
		t.Fatal(err)
	}
	withPrefix := func(prefix string) []byte {
		frame := append(bytes.Clone(raw[:protocolv3.HandshakeHeaderSize+1]), prefix...)
		frame = append(frame, raw[protocolv3.HandshakeHeaderSize+1:]...)
		binary.BigEndian.PutUint32(frame[8:12], uint32(len(frame)-protocolv3.HandshakeHeaderSize))
		return frame
	}
	badPreface := bytes.Clone(preface)
	badPreface[len(badPreface)-1] = 1
	for _, tc := range []struct {
		name           string
		control, frame []byte
		want           error
	}{
		{"bad preface first", badPreface, nil, protocolv3.ErrInvalidControlPreface},
		{"bad preface only", badPreface, raw, protocolv3.ErrInvalidControlPreface},
		{"truncated", preface, raw[:len(raw)-1], protocolv3.ErrInvalidHandshakeMessage},
		{"trailing byte", preface, append(bytes.Clone(raw), 0), protocolv3.ErrInvalidHandshakeMessage},
		{"unknown field", preface, withPrefix(`"other":0,`), protocolv3.ErrInvalidHandshakeMessage},
		{"duplicate field", preface, withPrefix(`"client_role":1,`), protocolv3.ErrInvalidHandshakeMessage},
		{"noncanonical whitespace", preface, withPrefix(" "), protocolv3.ErrInvalidHandshakeMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if hash, err := protocolv3.ComputeHandshakeH0(tc.control, tc.frame); !errors.Is(err, tc.want) || hash != [32]byte{} {
				t.Fatalf("standalone H0 = %x, error = %v, want %v", hash, err, tc.want)
			}
			if message, hash, err := protocolv3.ParseClientInitWithH0(tc.control, tc.frame); !errors.Is(err, tc.want) || hash != [32]byte{} || !reflect.DeepEqual(message, protocolv3.ClientInit{}) {
				t.Fatalf("parsed H0 = %x, error = %v, want %v", hash, err, tc.want)
			}
		})
	}
	init.ClientEphemeralPublic = nil
	for _, tc := range []struct {
		control []byte
		want    error
	}{{preface, protocolv3.ErrInvalidEphemeralKey}, {badPreface, protocolv3.ErrInvalidControlPreface}} {
		if wire, hash, err := protocolv3.MarshalClientInitWithH0(tc.control, init); !errors.Is(err, tc.want) || wire != nil || hash != [32]byte{} {
			t.Fatalf("marshaled H0 = %x, error = %v, want %v", hash, err, tc.want)
		}
	}
}

func TestECDHRejectsInvalidPublicKeysAndAllZeroSecret(t *testing.T) {
	private := make([]byte, 32)
	private[31] = 1
	if _, err := protocolv3.ComputeECDHSharedSecret(protocolv3.SuiteChaCha20Poly1305, private, make([]byte, 32)); err == nil {
		t.Fatal("accepted all-zero X25519 shared secret")
	}
	if _, err := protocolv3.ComputeECDHSharedSecret(protocolv3.SuiteAES256GCM, private, make([]byte, 65)); err == nil {
		t.Fatal("accepted invalid P-256 point")
	}
	if _, err := protocolv3.ParseEphemeralPublicKey(protocolv3.SuiteAES256GCM, append([]byte{2}, make([]byte, 32)...)); err == nil {
		t.Fatal("accepted compressed P-256 point")
	}
}

func loadHandshakeVectors(t *testing.T) handshakeVectorFile {
	t.Helper()
	path := filepath.Join("..", "..", "..", "testdata", "transport_v5", "handshake_vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vectors handshakeVectorFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func mustHandshakeHex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustB64(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		t.Fatalf("invalid base64url %q: %v", value, err)
	}
	return raw
}

func mustB6432(t *testing.T, value string) [32]byte {
	t.Helper()
	raw := mustB64(t, value)
	if len(raw) != 32 {
		t.Fatalf("length = %d", len(raw))
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

func handshakeArray32(t *testing.T, value string) [32]byte {
	t.Helper()
	raw := mustHandshakeHex(t, value)
	if len(raw) != 32 {
		t.Fatalf("length = %d", len(raw))
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}
