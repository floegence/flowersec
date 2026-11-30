package tunnelauth

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"slices"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

var (
	ErrIdentity = errors.New("invalid tunnel endpoint identity")
	keyScheme   = hpke.KEM_X25519_HKDF_SHA256.Scheme()
)

type Identity struct {
	key kem.PrivateKey
}

type PublicKey struct {
	key kem.PublicKey
}

func GenerateIdentity() (*Identity, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrIdentity
	}
	raw := key.Bytes()
	defer clear(raw)
	return ImportIdentity(raw)
}

func ImportIdentity(raw []byte) (*Identity, error) {
	if len(raw) != 32 {
		return nil, ErrIdentity
	}
	key, err := keyScheme.UnmarshalBinaryPrivateKey(raw)
	if err != nil {
		return nil, ErrIdentity
	}
	if key.Public() == nil {
		return nil, ErrIdentity
	}
	return &Identity{key: key}, nil
}

func (identity *Identity) PublicKey() (*PublicKey, error) {
	if identity == nil || identity.key == nil {
		return nil, ErrIdentity
	}
	return &PublicKey{key: identity.key.Public()}, nil
}

func (identity *Identity) ExportPrivate() ([]byte, error) {
	if identity == nil || identity.key == nil {
		return nil, ErrIdentity
	}
	return identity.key.MarshalBinary()
}

func ImportPublicKey(raw []byte) (*PublicKey, error) {
	if !canonicalPublicKey(raw) {
		return nil, ErrIdentity
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, ErrIdentity
	}
	var probe [32]byte
	probe[0] = 8
	private, err := ecdh.X25519().NewPrivateKey(probe[:])
	if err != nil {
		return nil, ErrIdentity
	}
	product, err := private.ECDH(peer)
	clear(product)
	if err != nil {
		return nil, ErrIdentity
	}
	key, err := keyScheme.UnmarshalBinaryPublicKey(raw)
	if err != nil {
		return nil, ErrIdentity
	}
	return &PublicKey{key: key}, nil
}

func canonicalPublicKey(raw []byte) bool {
	if len(raw) != 32 || raw[31] > 0x7f {
		return false
	}
	if raw[31] < 0x7f || slices.ContainsFunc(raw[1:31], func(value byte) bool { return value < 0xff }) {
		return true
	}
	return raw[0] < 0xed
}

func (public *PublicKey) ExportPublic() ([]byte, error) {
	if public == nil || public.key == nil {
		return nil, ErrIdentity
	}
	return public.key.MarshalBinary()
}

func (Identity) String() string                { return "Flowersec.EndpointIdentity" }
func (Identity) GoString() string              { return "Flowersec.EndpointIdentity" }
func (PublicKey) String() string               { return "Flowersec.EndpointPublicKey" }
func (PublicKey) GoString() string             { return "Flowersec.EndpointPublicKey" }
func (Identity) MarshalJSON() ([]byte, error)  { return []byte("{}"), nil }
func (PublicKey) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
