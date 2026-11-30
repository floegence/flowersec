package tunnelauth

type Credentials struct {
	role  uint8
	mode  Mode
	local *Identity
	peer  *PublicKey
}

func NewCredentials(role uint8, mode Mode, local *Identity, peer *PublicKey) (*Credentials, error) {
	if (role != 1 && role != 2) || (mode != Responder && mode != Mutual) {
		return nil, ErrIdentity
	}
	if (local != nil) != (role == 2 || mode == Mutual) || (peer != nil) != (role == 1 || mode == Mutual) {
		return nil, ErrIdentity
	}
	if (local != nil && local.key == nil) || (peer != nil && peer.key == nil) || (local != nil && peer != nil && local.key.Public().Equal(peer.key)) {
		return nil, ErrIdentity
	}
	return &Credentials{role: role, mode: mode, local: local, peer: peer}, nil
}

func (auth *Credentials) Matches(role uint8, mode Mode) bool {
	return auth != nil && auth.role == role && auth.mode == mode && (role == 1 || role == 2)
}

func (auth *Credentials) Initiate(binding Binding) ([]byte, []byte, error) {
	if !auth.Matches(1, binding.Mode) {
		return nil, nil, ErrHandshake
	}
	return Initiate(binding, auth.peer, auth.local)
}

func (auth *Credentials) Respond(binding Binding, enc []byte) ([]byte, error) {
	if !auth.Matches(2, binding.Mode) {
		return nil, ErrHandshake
	}
	return Respond(binding, enc, auth.local, auth.peer)
}
