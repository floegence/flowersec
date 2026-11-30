package sessionv3

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/protocolv3"
	"github.com/floegence/flowersec/flowersec-go/v8/internal/tunnelauth"
)

type tunnelHandshakeStream struct {
	net.Conn
	messages []byte
}

func (stream *tunnelHandshakeStream) Write(raw []byte) (int, error) {
	if len(raw) >= 12 && string(raw[:4]) == "FTH1" {
		stream.messages = append(stream.messages, raw[5])
	}
	return stream.Conn.Write(raw)
}

func (stream *tunnelHandshakeStream) Reset() error             { return stream.Close() }
func (stream *tunnelHandshakeStream) StopSending() error       { return stream.Close() }
func (stream *tunnelHandshakeStream) CloseWrite() error        { return stream.Close() }
func (stream *tunnelHandshakeStream) Context() context.Context { return context.Background() }

func TestTunnelEndpointHandshake(t *testing.T) {
	identity := func() (*tunnelauth.Identity, *tunnelauth.PublicKey) {
		local, err := tunnelauth.GenerateIdentity()
		if err != nil {
			t.Fatal(err)
		}
		public, err := local.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return local, public
	}
	client, clientPublic := identity()
	server, serverPublic := identity()
	_, untrusted := identity()
	for _, mode := range []tunnelauth.Mode{tunnelauth.Responder, tunnelauth.Mutual} {
		for _, suite := range []protocolv3.Suite{1, 2, 3} {
			for _, scenario := range []string{"trusted", "wrong_responder", "wrong_initiator", "different_audience"} {
				if mode == tunnelauth.Responder && scenario == "wrong_initiator" {
					continue
				}
				clientIdentity, expectedClient := client, clientPublic
				if mode == tunnelauth.Responder {
					clientIdentity, expectedClient = nil, nil
				}
				expectedServer := serverPublic
				if scenario == "wrong_responder" {
					expectedServer = untrusted
				}
				if scenario == "wrong_initiator" {
					expectedClient = untrusted
				}
				authA, err := tunnelauth.NewCredentials(1, mode, clientIdentity, expectedServer)
				if err != nil {
					t.Fatal(err)
				}
				authB, err := tunnelauth.NewCredentials(2, mode, server, expectedClient)
				if err != nil {
					t.Fatal(err)
				}
				first := Config{EndpointAuth: authA, AuthMode: mode, RendezvousGroupID: "group", ListenerAudience: "relay", EnableHybridKeyExchange: true, Role: RoleClient, Path: PathTunnel, ChannelID: "job", Suite: suite, MaxInboundStreams: 4, LocalAdmissionBinding: [32]byte{1}, LocalEndpointInstanceID: "first", ExpectedPeerEndpointInstanceID: "second"}
				second := first
				second.EndpointAuth, second.Role, second.LocalEndpointInstanceID, second.ExpectedPeerEndpointInstanceID, second.LocalAdmissionBinding = authB, RoleServer, "second", "first", [32]byte{2}
				if scenario == "different_audience" {
					second.ListenerAudience = "another"
				}
				left, right := net.Pipe()
				deadline := time.Now().Add(3 * time.Second)
				left.SetDeadline(deadline)
				right.SetDeadline(deadline)
				initiator, responder := &tunnelHandshakeStream{Conn: left}, &tunnelHandshakeStream{Conn: right}
				type result struct {
					material handshakeMaterial
					err      error
				}
				answered := make(chan result, 1)
				go func() {
					material, err := performServerHandshake(responder, second, 0)
					responder.Close()
					answered <- result{material, err}
				}()
				material, err := performClientHandshake(initiator, first, 0)
				initiator.Close()
				peer := <-answered
				if scenario == "trusted" {
					if err != nil || peer.err != nil || material != peer.material || material.sessionPRK == ([32]byte{}) || string(initiator.messages) != "\x01\x03" || string(responder.messages) != "\x02" {
						t.Fatalf("%s/%d: %v %v", mode, suite, err, peer.err)
					}
				} else if !errors.Is(err, protocolv3.ErrAuthentication) || peer.err == nil || material != (handshakeMaterial{}) || peer.material != (handshakeMaterial{}) || len(initiator.messages) != 1 {
					t.Fatalf("%s/%d/%s: %v %v", mode, suite, scenario, err, peer.err)
				}
			}
		}
	}
}
