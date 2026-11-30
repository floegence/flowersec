package protocolv3

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

func TestXWingDraft11AppendixC(t *testing.T) {
	seed, err := hex.DecodeString("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
	if err != nil {
		t.Fatal(err)
	}
	coins, err := hex.DecodeString("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2")
	if err != nil {
		t.Fatal(err)
	}
	private, public := xwing.DeriveKeyPairPacked(seed)
	secret, ciphertext, err := xwing.Encapsulate(public, coins)
	if err != nil {
		t.Fatal(err)
	}
	clientSecret, err := ClientSharedSecret(SuiteXWing, private, ciphertext)
	if err != nil || !bytes.Equal(clientSecret, secret) || hex.EncodeToString(secret) != "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384" {
		t.Fatal("draft-11 vector mismatch", err)
	}
}

func BenchmarkEphemeralKeyExchange(b *testing.B) {
	for name, suite := range map[string]Suite{"X25519": SuiteChaCha20Poly1305, "XWing": SuiteXWing} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				private, public, err := ClientKeyShare(suite)
				if err != nil {
					b.Fatal(err)
				}
				share, server, err := ServerKeyShare(suite, public)
				if err != nil {
					b.Fatal(err)
				}
				client, err := ClientSharedSecret(suite, private, share)
				if err != nil || !bytes.Equal(client, server) {
					b.Fatal("key exchange failed", err)
				}
			}
		})
	}
}

func TestXWingRejectIsBoundToAttemptAndPeer(t *testing.T) {
	psk, transcript, binding := [32]byte{1}, [32]byte{2}, [32]byte{3}
	raw, err := MarshalServerUnavailable(psk, transcript, binding, "endpoint-B")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := ParseHandshakeFrame(raw)
	if err != nil {
		t.Fatal(err)
	}
	expected := HandshakeExpectations{Path: HandshakeTunnel, ExpectedEndpointInstanceID: "endpoint-B", AdmissionBinding: binding, Suite: SuiteXWing}
	if err := VerifyServerUnavailable(frame, psk, transcript, expected); err != nil {
		t.Fatal(err)
	}
	if err := VerifyServerUnavailable(frame, psk, [32]byte{4}, expected); !errors.Is(err, ErrAuthentication) {
		t.Fatal("accepted replay", err)
	}
	if err := VerifyServerUnavailable(frame, [32]byte{4}, transcript, expected); !errors.Is(err, ErrAuthentication) {
		t.Fatal("accepted unverified peer", err)
	}
	expected.ExpectedEndpointInstanceID = "endpoint-C"
	if err := VerifyServerUnavailable(frame, psk, transcript, expected); !errors.Is(err, ErrHandshakeBinding) {
		t.Fatal("accepted wrong endpoint", err)
	}
}
