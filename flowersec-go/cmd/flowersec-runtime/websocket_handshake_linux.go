package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"sync"

	"golang.org/x/sys/unix"
)

type webSocketHandshakeListener struct {
	net.Listener
	previous sync.Map
}

func newWebSocketHandshakeListener(listener net.Listener) *webSocketHandshakeListener {
	return &webSocketHandshakeListener{Listener: listener}
}

func (listener *webSocketHandshakeListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	secure, ok := connection.(*tls.Conn)
	if !ok {
		return connection, nil
	}
	tcp, ok := secure.NetConn().(*net.TCPConn)
	if !ok {
		return connection, nil
	}
	raw, err := tcp.SyscallConn()
	if err == nil {
		_ = raw.Control(func(descriptor uintptr) {
			value, err := unix.GetsockoptInt(int(descriptor), unix.IPPROTO_TCP, unix.TCP_THIN_LINEAR_TIMEOUTS)
			if err == nil && value == 0 && unix.SetsockoptInt(int(descriptor), unix.IPPROTO_TCP, unix.TCP_THIN_LINEAR_TIMEOUTS, 1) == nil {
				listener.previous.Store(connection, func() {
					_ = raw.Control(func(descriptor uintptr) {
						_ = unix.SetsockoptInt(int(descriptor), unix.IPPROTO_TCP, unix.TCP_THIN_LINEAR_TIMEOUTS, value)
					})
				})
			}
		})
	}
	return connection, nil
}

func (listener *webSocketHandshakeListener) connState(connection net.Conn, state http.ConnState) {
	if state == http.StateActive || state == http.StateHijacked || state == http.StateClosed {
		if restore, ok := listener.previous.LoadAndDelete(connection); ok {
			restore.(func())()
		}
	}
}

func runtimeTLSListener(server *http.Server, listener net.Listener) net.Listener {
	handshakes := newWebSocketHandshakeListener(tls.NewListener(listener, server.TLSConfig))
	server.ConnState = handshakes.connState
	return handshakes
}
