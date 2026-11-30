package tunnelauth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"

	"github.com/cloudflare/circl/hpke"
)

const (
	Profile          = "flowersec-tunnel-auth/1"
	Responder   Mode = "responder"
	Mutual      Mode = "mutual"
	exportLabel      = "flowersec-tunnel-auth-v1-auth-secret"
)

type Mode string

var (
	ErrHandshake = errors.New("tunnel endpoint authentication failed")
	suite        = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)
	registryID   = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
)

type Binding struct {
	Mode              Mode
	Suite             uint16
	ChannelID         string
	RendezvousGroupID string
	ListenerAudience  string
	ClientEndpointID  string
	ServerEndpointID  string
	ContractHash      [32]byte
}

func (binding Binding) info() ([]byte, error) {
	if (binding.Mode != Responder && binding.Mode != Mutual) || binding.Suite < 1 || binding.Suite > 3 || binding.ClientEndpointID == binding.ServerEndpointID {
		return nil, ErrHandshake
	}
	for _, value := range []string{binding.ChannelID, binding.RendezvousGroupID, binding.ListenerAudience, binding.ClientEndpointID, binding.ServerEndpointID} {
		if !registryID.MatchString(value) {
			return nil, ErrHandshake
		}
	}
	encoded, err := json.Marshal(map[string]any{
		"auth_mode": binding.Mode, "channel_id": binding.ChannelID,
		"client_endpoint_instance_id": binding.ClientEndpointID,
		"contract_hash_b64u":          base64.RawURLEncoding.EncodeToString(binding.ContractHash[:]),
		"listener_audience":           binding.ListenerAudience, "profile": Profile,
		"rendezvous_group_id": binding.RendezvousGroupID, "server_endpoint_instance_id": binding.ServerEndpointID,
		"suite": binding.Suite,
	})
	if err != nil {
		return nil, ErrHandshake
	}
	info := binary.BigEndian.AppendUint32([]byte("flowersec-tunnel-auth-v1-hpke\x00"), uint32(len(encoded)))
	return append(info, encoded...), nil
}

func Initiate(binding Binding, peer *PublicKey, local *Identity) ([]byte, []byte, error) {
	info, err := binding.info()
	if err != nil || (binding.Mode == Mutual) != (local != nil) {
		return nil, nil, ErrHandshake
	}
	return encapsulate(info, []byte(exportLabel), rand.Reader, peer, local)
}

func Respond(binding Binding, enc []byte, local *Identity, peer *PublicKey) ([]byte, error) {
	info, err := binding.info()
	if err != nil || (binding.Mode == Mutual) != (peer != nil) {
		return nil, ErrHandshake
	}
	return decapsulate(info, []byte(exportLabel), enc, local, peer)
}

func encapsulate(info, exporter []byte, random io.Reader, peer *PublicKey, local *Identity) ([]byte, []byte, error) {
	if peer == nil || peer.key == nil || (local != nil && (local.key == nil || local.key.Public().Equal(peer.key))) {
		return nil, nil, ErrHandshake
	}
	sender, err := suite.NewSender(peer.key, info)
	if err != nil {
		return nil, nil, ErrHandshake
	}
	var enc []byte
	var channel hpke.Sealer
	if local == nil {
		enc, channel, err = sender.Setup(random)
	} else {
		enc, channel, err = sender.SetupAuth(random, local.key)
	}
	if err != nil {
		return nil, nil, ErrHandshake
	}
	return enc, channel.Export(exporter, 32), nil
}

func decapsulate(info, exporter, enc []byte, local *Identity, peer *PublicKey) ([]byte, error) {
	if local == nil || local.key == nil || (peer != nil && (peer.key == nil || local.key.Public().Equal(peer.key))) {
		return nil, ErrHandshake
	}
	if _, err := ImportPublicKey(enc); err != nil {
		return nil, ErrHandshake
	}
	receiver, err := suite.NewReceiver(local.key, info)
	if err != nil {
		return nil, ErrHandshake
	}
	var channel hpke.Opener
	if peer == nil {
		channel, err = receiver.Setup(enc)
	} else {
		channel, err = receiver.SetupAuth(enc, peer.key)
	}
	if err != nil {
		return nil, ErrHandshake
	}
	return channel.Export(exporter, 32), nil
}
