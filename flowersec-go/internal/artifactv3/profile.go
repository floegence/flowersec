package artifactv3

const TunnelAuthProfile = "flowersec-tunnel-auth/1"

type WireProfile uint8

const (
	TransportV5  WireProfile = 5
	TunnelAuthV1 WireProfile = 1
)

func (profile WireProfile) Name() string {
	if profile == TunnelAuthV1 {
		return TunnelAuthProfile
	}
	return Profile
}

func (profile WireProfile) accepts(kind PathKind) bool {
	return (profile == TransportV5 && (kind == PathDirect || kind == PathTunnel)) || (profile == TunnelAuthV1 && kind == PathTunnel)
}

func (profile WireProfile) domain(purpose string) string {
	if profile == TunnelAuthV1 {
		return "flowersec-tunnel-auth-v1-" + purpose + "\x00"
	}
	return "flowersec-v5-" + purpose + "\x00"
}

func (profile WireProfile) CandidateProfile(kind PathKind) string {
	if profile == TunnelAuthV1 {
		return TunnelAuthProfile
	}
	return "flowersec-" + string(kind) + "/5"
}

func (profile WireProfile) pathSuffix(kind PathKind) string {
	if profile == TunnelAuthV1 {
		return "/tunnel-auth/v1"
	}
	return "/v5/" + string(kind)
}

func (profile WireProfile) admissionMagic(response bool) string {
	if profile == TunnelAuthV1 {
		if response {
			return "FTA1"
		}
		return "FTB1"
	}
	if response {
		return "FSA5"
	}
	return "FSB5"
}

func (profile WireProfile) LookupKey(credential string) string {
	digest := CredentialLookupKey(credential)
	if profile == TunnelAuthV1 && digest != "" {
		return TunnelAuthProfile + ":" + digest
	}
	return digest
}
