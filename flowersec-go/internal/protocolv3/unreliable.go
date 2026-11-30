package protocolv3

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	FeatureUnreliableMessages uint32 = 1 << 0
	SupportedFeatureMask             = FeatureUnreliableMessages

	UnreliableHeaderSize         = 32
	MaxUnreliableMessageBytes    = 976
	MaxUnreliableCiphertextBytes = MaxUnreliableMessageBytes + AEADTagBytes
	MaxUnreliableWireBytes       = UnreliableHeaderSize + MaxUnreliableCiphertextBytes
)

var (
	ErrInvalidUnreliableHeader = errors.New("invalid FSD3 unreliable message header")
	ErrUnreliableTooLarge      = errors.New("FSD3 unreliable message too large")
)

type UnreliableHeader struct {
	Epoch            uint32
	Sequence         uint64
	ExpiresAtUnixMS  uint64
	CiphertextLength uint32
}

func (header UnreliableHeader) MarshalBinary() ([]byte, error) {
	return TransportV5.MarshalUnreliableHeader(header)
}

func (profile Profile) MarshalUnreliableHeader(header UnreliableHeader) ([]byte, error) {
	if header.ExpiresAtUnixMS == 0 || header.CiphertextLength < AEADTagBytes+1 || header.CiphertextLength > MaxUnreliableCiphertextBytes {
		return nil, ErrInvalidUnreliableHeader
	}
	out := make([]byte, UnreliableHeaderSize)
	copy(out[0:4], profile.datagram)
	out[4] = profile.version
	binary.BigEndian.PutUint16(out[6:8], UnreliableHeaderSize)
	binary.BigEndian.PutUint32(out[8:12], header.Epoch)
	binary.BigEndian.PutUint64(out[12:20], header.Sequence)
	binary.BigEndian.PutUint64(out[20:28], header.ExpiresAtUnixMS)
	binary.BigEndian.PutUint32(out[28:32], header.CiphertextLength)
	return out, nil
}

func ParseUnreliableHeader(raw []byte) (UnreliableHeader, error) {
	return TransportV5.ParseUnreliableHeader(raw)
}

func (profile Profile) ParseUnreliableHeader(raw []byte) (UnreliableHeader, error) {
	if len(raw) != UnreliableHeaderSize || string(raw[0:4]) != profile.datagram || raw[4] != profile.version || raw[5] != 0 ||
		binary.BigEndian.Uint16(raw[6:8]) != UnreliableHeaderSize {
		return UnreliableHeader{}, ErrInvalidUnreliableHeader
	}
	header := UnreliableHeader{
		Epoch:            binary.BigEndian.Uint32(raw[8:12]),
		Sequence:         binary.BigEndian.Uint64(raw[12:20]),
		ExpiresAtUnixMS:  binary.BigEndian.Uint64(raw[20:28]),
		CiphertextLength: binary.BigEndian.Uint32(raw[28:32]),
	}
	if _, err := profile.MarshalUnreliableHeader(header); err != nil {
		return UnreliableHeader{}, err
	}
	return header, nil
}

type UnreliableMaterial struct {
	Root        [32]byte
	Secret      [32]byte
	RecordKey   [32]byte
	NoncePrefix [4]byte
}

func DeriveUnreliableMaterial(epochSecret, h3 [32]byte, direction Direction, epoch uint32) (UnreliableMaterial, error) {
	return TransportV5.DeriveUnreliableMaterial(epochSecret, h3, direction, epoch)
}

func (profile Profile) DeriveUnreliableMaterial(epochSecret, h3 [32]byte, direction Direction, epoch uint32) (UnreliableMaterial, error) {
	if err := direction.validate(); err != nil {
		return UnreliableMaterial{}, err
	}
	root := expand32(epochSecret, labelWith(profile.keyPrefix+"unreliable root"))
	var epochBytes [4]byte
	binary.BigEndian.PutUint32(epochBytes[:], epoch)
	secret := expand32(root, labelWith(profile.keyPrefix+"unreliable", h3[:], []byte{byte(direction)}, epochBytes[:]))
	key, nonceBytes := recordKeyAndNonce(secret, profile.keyPrefix+"unreliable key", profile.keyPrefix+"unreliable nonce")
	return UnreliableMaterial{Root: root, Secret: secret, RecordKey: key, NoncePrefix: nonceBytes}, nil
}

func SealUnreliable(suite Suite, material UnreliableMaterial, h3 [32]byte, direction Direction, header UnreliableHeader, plaintext []byte) ([]byte, error) {
	return TransportV5.SealUnreliable(suite, material, h3, direction, header, plaintext)
}

func (profile Profile) SealUnreliable(suite Suite, material UnreliableMaterial, h3 [32]byte, direction Direction, header UnreliableHeader, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 || len(plaintext) > MaxUnreliableMessageBytes || len(plaintext)+AEADTagBytes != int(header.CiphertextLength) {
		return nil, ErrUnreliableTooLarge
	}
	return profile.sealOpenUnreliable(true, suite, material, h3, direction, header, plaintext)
}

func OpenUnreliable(suite Suite, material UnreliableMaterial, h3 [32]byte, direction Direction, header UnreliableHeader, ciphertext []byte) ([]byte, error) {
	return TransportV5.OpenUnreliable(suite, material, h3, direction, header, ciphertext)
}

func (profile Profile) OpenUnreliable(suite Suite, material UnreliableMaterial, h3 [32]byte, direction Direction, header UnreliableHeader, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != int(header.CiphertextLength) {
		return nil, ErrInvalidUnreliableHeader
	}
	return profile.sealOpenUnreliable(false, suite, material, h3, direction, header, ciphertext)
}

func (profile Profile) sealOpenUnreliable(seal bool, suite Suite, material UnreliableMaterial, h3 [32]byte, direction Direction, header UnreliableHeader, payload []byte) ([]byte, error) {
	if err := direction.validate(); err != nil {
		return nil, err
	}
	rawHeader, err := profile.MarshalUnreliableHeader(header)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(suite, material.RecordKey)
	if err != nil {
		return nil, err
	}
	nonce := recordNonce(material.NoncePrefix, header.Sequence)
	aad := labelWith(profile.hashPrefix+"unreliable", h3[:], []byte{byte(direction)}, rawHeader)
	if seal {
		return aead.Seal(nil, nonce[:], payload, aad), nil
	}
	plaintext, err := aead.Open(nil, nonce[:], payload, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	return plaintext, nil
}
