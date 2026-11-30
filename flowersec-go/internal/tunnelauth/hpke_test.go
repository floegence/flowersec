package tunnelauth

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestRFC9180AppendixA1(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/tunnel_auth_v1/hpke.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Mode            Mode   `json:"mode"`
		Seed            string `json:"sender_seed"`
		Recipient       string `json:"recipient_private"`
		Sender          string `json:"sender_private"`
		Enc             string `json:"enc"`
		Exported        string `json:"exported"`
		ProfileExported string `json:"profile_exported"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) != 2 {
		t.Fatalf("invalid HPKE vectors: %v", err)
	}
	for _, vector := range vectors {
		t.Run(string(vector.Mode), func(t *testing.T) {
			decode := func(value string) []byte {
				raw, err := hex.DecodeString(value)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			identity := func(value string) (*Identity, *PublicKey) {
				private, err := ImportIdentity(decode(value))
				if err != nil {
					t.Fatal(err)
				}
				public, err := private.PublicKey()
				if err != nil {
					t.Fatal(err)
				}
				return private, public
			}
			recipient, recipientPublic := identity(vector.Recipient)
			var sender *Identity
			var senderPublic *PublicKey
			if vector.Sender != "" {
				sender, senderPublic = identity(vector.Sender)
			}
			info := []byte("Ode on a Grecian Urn")
			enc, exported, err := encapsulate(info, nil, bytes.NewReader(decode(vector.Seed)), recipientPublic, sender)
			if err != nil || !bytes.Equal(enc, decode(vector.Enc)) || !bytes.Equal(exported, decode(vector.Exported)) {
				t.Fatalf("sender vector mismatch: %v", err)
			}
			opened, err := decapsulate(info, nil, enc, recipient, senderPublic)
			if err != nil || !bytes.Equal(opened, exported) {
				t.Fatalf("recipient vector mismatch: %v", err)
			}
			binding := Binding{Mode: vector.Mode, Suite: 3, ChannelID: "work", RendezvousGroupID: "group", ListenerAudience: "ingress", ClientEndpointID: "left", ServerEndpointID: "right"}
			fixed, err := Respond(binding, enc, recipient, senderPublic)
			if err != nil || !bytes.Equal(fixed, decode(vector.ProfileExported)) {
				t.Fatalf("profile exporter mismatch: %v", err)
			}
		})
	}
}

func TestBindingAndIdentitySeparation(t *testing.T) {
	makeIdentity := func() (*Identity, *PublicKey) {
		private, err := GenerateIdentity()
		if err != nil {
			t.Fatal(err)
		}
		public, err := private.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return private, public
	}
	client, clientPublic := makeIdentity()
	server, serverPublic := makeIdentity()
	other, _ := makeIdentity()
	binding := Binding{Mode: Mutual, Suite: 3, ChannelID: "work", RendezvousGroupID: "group", ListenerAudience: "ingress", ClientEndpointID: "left", ServerEndpointID: "right"}
	info, err := binding.info()
	prefix := []byte("flowersec-tunnel-auth-v1-hpke\x00")
	want := `{"auth_mode":"mutual","channel_id":"work","client_endpoint_instance_id":"left","contract_hash_b64u":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","listener_audience":"ingress","profile":"flowersec-tunnel-auth/1","rendezvous_group_id":"group","server_endpoint_instance_id":"right","suite":3}`
	if err != nil || !bytes.Equal(info, append(binary.BigEndian.AppendUint32(prefix, uint32(len(want))), want...)) {
		t.Fatal("incorrect HPKE info projection")
	}
	enc, secret, err := Initiate(binding, serverPublic, client)
	if err != nil {
		t.Fatal(err)
	}
	check := func(bound Binding, local *Identity, peer *PublicKey, matches bool) {
		t.Helper()
		got, err := Respond(bound, enc, local, peer)
		if err != nil || (bytes.Equal(got, secret) != matches) {
			t.Fatalf("secret equality=%t, expected %t: %v", bytes.Equal(got, secret), matches, err)
		}
	}
	check(binding, server, clientPublic, true)
	check(binding, other, clientPublic, false)
	otherPublic, _ := other.PublicKey()
	check(binding, server, otherPublic, false)
	if _, _, err := Initiate(binding, serverPublic, nil); !errors.Is(err, ErrHandshake) {
		t.Fatal("mutual mode admitted a missing sender key")
	}
	if _, _, err := Initiate(binding, clientPublic, client); !errors.Is(err, ErrHandshake) {
		t.Fatal("shared identity used on both legs")
	}
	binding.RendezvousGroupID = "another"
	check(binding, server, clientPublic, false)
	binding.Mode = Responder
	check(binding, server, nil, false)
	if _, err := Respond(binding, enc, server, clientPublic); !errors.Is(err, ErrHandshake) {
		t.Fatal("single-direction mode ignored a configured peer identity")
	}
}

func TestIdentityEncoding(t *testing.T) {
	for _, encoded := range []string{"", "0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"} {
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ImportPublicKey(raw); !errors.Is(err, ErrIdentity) {
			t.Fatal("accepted invalid public key")
		}
	}
	private, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{private, *private, public, *public} {
		wire, err := json.Marshal(value)
		if err != nil || string(wire) != "{}" || fmt.Sprintf("%#v", value) != fmt.Sprint(value) {
			t.Fatal("identity serialization is not opaque")
		}
	}
	encoded, err := private.ExportPrivate()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportIdentity(encoded)
	clear(encoded)
	if err != nil {
		t.Fatal(err)
	}
	copyPublic, err := imported.PublicKey()
	if err != nil || !copyPublic.key.Equal(public.key) {
		t.Fatal("private key round trip changed identity")
	}
}
