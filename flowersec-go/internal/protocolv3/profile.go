package protocolv3

type Profile struct {
	name                                        string
	version                                     byte
	control, handshake, setup, record, datagram string
	hashPrefix, keyPrefix                       string
	lastHandshake                               HandshakeMessageType
}

var (
	TransportV5  = Profile{"flowersec/5", 5, "FSC5", "FSH5", "FSS5", "FSR5", "FSD5", "flowersec-v5-", "flowersec v5 ", HandshakeServerUnavailable}
	TunnelAuthV1 = Profile{"flowersec-tunnel-auth/1", 1, "FTC1", "FTH1", "FTS1", "FTR1", "FTD1", "flowersec-tunnel-auth-v1-", "flowersec tunnel-auth v1 ", HandshakeClientFinished}
)

func (profile Profile) Name() string { return profile.name }
