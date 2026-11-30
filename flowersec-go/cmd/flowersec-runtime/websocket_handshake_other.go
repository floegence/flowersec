//go:build !linux

package main

import (
	"crypto/tls"
	"net"
	"net/http"
)

func runtimeTLSListener(server *http.Server, listener net.Listener) net.Listener {
	return tls.NewListener(listener, server.TLSConfig)
}
