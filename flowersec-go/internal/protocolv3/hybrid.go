package protocolv3

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/cloudflare/circl/kem/xwing"
)

var ErrHybridUnavailable = errors.New("hybrid key exchange unavailable")

func validateHandshakeShare(suite Suite, share []byte, server bool) error {
	if suite != SuiteXWing {
		_, err := ParseEphemeralPublicKey(suite, share)
		return err
	}
	size := xwing.PublicKeySize
	if server {
		size = xwing.CiphertextSize
	}
	if len(share) != size {
		return ErrInvalidEphemeralKey
	}
	return nil
}

func ClientKeyShare(suite Suite) (privateKey, publicKey []byte, err error) {
	if suite == SuiteXWing {
		return xwing.GenerateKeyPairPacked(rand.Reader)
	}
	return GenerateEphemeralKey(suite, rand.Reader)
}

func ServerKeyShare(suite Suite, clientShare []byte) (serverShare, secret []byte, err error) {
	if err := validateHandshakeShare(suite, clientShare, false); err != nil {
		return nil, nil, err
	}
	if suite == SuiteXWing {
		secret, ciphertext, err := xwing.Encapsulate(clientShare, nil)
		return ciphertext, secret, err
	}
	privateKey, publicKey, err := GenerateEphemeralKey(suite, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	defer clear(privateKey)
	secret, err = ComputeECDHSharedSecret(suite, privateKey, clientShare)
	return publicKey, secret, err
}

func ClientSharedSecret(suite Suite, privateKey, serverShare []byte) ([]byte, error) {
	if suite != SuiteXWing {
		return ComputeECDHSharedSecret(suite, privateKey, serverShare)
	}
	if len(privateKey) != xwing.PrivateKeySize || len(serverShare) != xwing.CiphertextSize {
		return nil, ErrInvalidEphemeralKey
	}
	return xwing.Decapsulate(serverShare, privateKey), nil
}

type unavailableCore struct {
	Reason   string `json:"reason"`
	Binding  string `json:"server_admission_binding_b64u"`
	Endpoint string `json:"server_endpoint_instance_id"`
	Suite    Suite  `json:"suite"`
}

type unavailableWire struct {
	unavailableCore
	Tag string `json:"tag_b64u"`
}

func MarshalServerUnavailable(psk, h0, binding [32]byte, endpoint string) ([]byte, error) {
	if !validHandshakeRegistryID(endpoint, true) {
		return nil, ErrInvalidHandshakeMessage
	}
	core := unavailableCore{"hybrid_unavailable", encodeHandshake32(binding), endpoint, SuiteXWing}
	body, err := json.Marshal(core)
	if err != nil {
		return nil, err
	}
	key := expand32(psk, []byte("flowersec v5 server hybrid unavailable"))
	defer clear(key[:])
	mac := hmac.New(sha256.New, key[:])
	mac.Write(h0[:])
	mac.Write(lengthPrefixed(body))
	return marshalHandshakeMessage(HandshakeServerUnavailable, unavailableWire{core, encodeHandshake32([32]byte(mac.Sum(nil)))})
}

func VerifyServerUnavailable(frame *HandshakeFrame, psk, h0 [32]byte, expected HandshakeExpectations) error {
	if frame == nil || frame.Type != HandshakeServerUnavailable || expected.Suite != SuiteXWing {
		return ErrInvalidHandshakeMessage
	}
	fields, err := decodeHandshakeObject(frame.Payload, []string{"reason", "server_admission_binding_b64u", "server_endpoint_instance_id", "suite", "tag_b64u"})
	if err != nil {
		return err
	}
	binding, err := decodeHandshake32(fields["server_admission_binding_b64u"])
	if err != nil || !validAdmissionBinding(expected.Path, binding, expected.AdmissionBinding) {
		return ErrHandshakeBinding
	}
	endpoint, err := decodeJSONString(fields["server_endpoint_instance_id"])
	if err != nil || !validExpectedEndpoint(expected.Path, endpoint, expected.ExpectedEndpointInstanceID) {
		return ErrHandshakeBinding
	}
	canonical, err := MarshalServerUnavailable(psk, h0, binding, endpoint)
	if err != nil || !hmac.Equal(canonical, frame.Raw) {
		return ErrAuthentication
	}
	return nil
}
