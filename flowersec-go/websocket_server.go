package flowersec

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v8/internal/carrier"
	gorillaws "github.com/gorilla/websocket"
)

// ErrInvalidWebSocketServer reports a missing or unsafe WebSocket server
// configuration. WebSocketHTTPServer fixes the explicitly selected TLS or HTTP
// policy before the first handshake.
var ErrInvalidWebSocketServer = errors.New("invalid Flowersec WebSocket server")

const defaultWebSocketReadHeaderTimeout = 10 * time.Second

// WebSocketHTTPServerOptions configures the TLS-owned HTTP server used by
// Flowersec direct and tunnel WebSocket handlers. Handler must be returned by
// Acceptor.Handler, TunnelRuntime.Handler, or TunnelRuntime.HandlerFor. The server owns a private clone
// of TLSConfig and never exposes it for post-construction mutation.
type WebSocketHTTPServerOptions struct {
	Handler http.Handler
	// DirectIngressAliases returns additional public WSS endpoints forwarded to
	// this TLS listener. Supply a concurrency-safe snapshot of trusted listener
	// configuration, never request-derived values. It cannot override a fixed
	// Acceptor ingress or be used on a tunnel server.
	DirectIngressAliases func() []string
	// BindDirectRequest verifies listener-specific identity on a TLS direct upgrade.
	// Use the first context for admission work and derive the returned session
	// lifetime from the read-only request's Context. Its values reach CheckOrigin,
	// Authorize and OnSession. Revoking it ends the session. A non-nil release
	// runs once after the request finishes, including on rejection.
	BindDirectRequest func(context.Context, *http.Request) (context.Context, func(), error)
	// AuthorizeWebSocketRequest optionally restricts requests to the direct and
	// tunnel protocol paths before upgrade or session authorization. Returning
	// false rejects the request with 403. It does not replace TLS, Origin, or
	// session authorization checks and does not apply to ApplicationHandler.
	// A nil callback preserves the handler's existing admission policy.
	AuthorizeWebSocketRequest func(*http.Request) bool
	// ApplicationHandler serves non-Flowersec paths on the same listener.
	ApplicationHandler http.Handler
	TLSConfig          *tls.Config
	ReadHeaderTimeout  time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
}

// WebSocketHTTPServer owns a v3 WebSocket endpoint and optional application
// routes. Its constructor fixes HTTP or TLS policy for its entire lifetime.
type WebSocketHTTPServer struct {
	httpServer      *http.Server
	tlsConfig       *tls.Config
	plaintext       bool
	mu              sync.Mutex
	listener        net.Listener
	closing         bool
	connections     map[net.Conn]struct{}
	upgrades        map[*webSocketServerUpgrade]struct{}
	upgradesChanged chan struct{}
}

// NewWebSocketHTTPServer constructs a server for a Flowersec direct or tunnel
// WebSocket handler. The resulting server enforces TLS 1.3 only and disables
// session tickets before any connection is accepted. Dynamic GetConfigForClient
// callbacks are rejected because they could replace that policy at handshake
// time.
func NewWebSocketHTTPServer(options WebSocketHTTPServerOptions) (*WebSocketHTTPServer, error) {
	if options.Handler == nil || options.TLSConfig == nil || options.ReadHeaderTimeout < 0 ||
		options.ReadTimeout < 0 || options.WriteTimeout < 0 || options.IdleTimeout < 0 {
		return nil, ErrInvalidWebSocketServer
	}
	boundary, ok := options.Handler.(webSocketHandlerBoundary)
	if !ok || boundary == nil || boundary.secureHandler() == nil {
		return nil, ErrInvalidWebSocketServer
	}
	if options.BindDirectRequest != nil {
		direct, ok := boundary.(*webSocketBoundary)
		if !ok || !direct.enabled || direct.direct == nil {
			return nil, ErrInvalidWebSocketServer
		}
	}
	if options.DirectIngressAliases != nil {
		direct, ok := boundary.(*webSocketBoundary)
		if !ok || direct.direct == nil || direct.direct.ingresses[carrier.KindWebSocket] != "" {
			return nil, ErrInvalidWebSocketServer
		}
	}
	tlsConfig, err := prepareWebSocketServerTLS(options.TLSConfig)
	if err != nil {
		return nil, ErrInvalidWebSocketServer
	}
	return newWebSocketHTTPServer(options, boundary.secureHandler(), tlsConfig, false), nil
}

// HTTPDirectServerOptions explicitly selects unencrypted HTTP direct access.
// Handler must come from Acceptor.HTTPDirectHandler; TLS and private-loopback
// handlers cannot be substituted. Application paths share the same listener.
type HTTPDirectServerOptions struct {
	Handler            http.Handler
	ApplicationHandler http.Handler
	ReadHeaderTimeout  time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
}

func NewHTTPDirectServer(options HTTPDirectServerOptions) (*WebSocketHTTPServer, error) {
	boundary, ok := options.Handler.(*httpDirectBoundary)
	if !ok || boundary == nil || boundary.handler == nil || options.ReadHeaderTimeout < 0 ||
		options.ReadTimeout < 0 || options.WriteTimeout < 0 || options.IdleTimeout < 0 {
		return nil, ErrInvalidWebSocketServer
	}
	return newWebSocketHTTPServer(WebSocketHTTPServerOptions{
		ApplicationHandler: options.ApplicationHandler,
		ReadHeaderTimeout:  options.ReadHeaderTimeout, ReadTimeout: options.ReadTimeout,
		WriteTimeout: options.WriteTimeout, IdleTimeout: options.IdleTimeout,
	}, boundary.handler, nil, true), nil
}

func newWebSocketHTTPServer(options WebSocketHTTPServerOptions, transport http.Handler, tlsConfig *tls.Config, plaintext bool) *WebSocketHTTPServer {
	handler := transport
	if options.ApplicationHandler != nil || options.AuthorizeWebSocketRequest != nil || options.DirectIngressAliases != nil || options.BindDirectRequest != nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == WebSocketDirectPath || r.URL.Path == WebSocketTunnelPath || r.URL.Path == WebSocketTunnelAuthPath {
				if policy := options.AuthorizeWebSocketRequest; policy != nil || options.DirectIngressAliases != nil || options.BindDirectRequest != nil {
					boundary, _ := options.Handler.(*webSocketBoundary)
					switch {
					case boundary != nil && boundary.direct != nil && r.URL.Path == WebSocketDirectPath:
						boundary.direct.handleDirectWithPolicy(w, r, policy, options.DirectIngressAliases, options.BindDirectRequest)
					case boundary != nil && boundary.tunnel != nil && r.URL.Path == boundary.tunnelPath:
						boundary.tunnel(w, r, policy)
					default:
						http.Error(w, "request rejected", http.StatusForbidden)
					}
					return
				}
				transport.ServeHTTP(w, r)
				return
			}
			if options.ApplicationHandler != nil {
				options.ApplicationHandler.ServeHTTP(w, r)
				return
			}
			transport.ServeHTTP(w, r)
		})
	}
	readHeaderTimeout := options.ReadHeaderTimeout
	if readHeaderTimeout == 0 {
		readHeaderTimeout = defaultWebSocketReadHeaderTimeout
	}
	server := &WebSocketHTTPServer{
		tlsConfig:       tlsConfig,
		plaintext:       plaintext,
		connections:     make(map[net.Conn]struct{}),
		upgrades:        make(map[*webSocketServerUpgrade]struct{}),
		upgradesChanged: make(chan struct{}),
	}
	server.httpServer = &http.Server{
		Handler:           http.HandlerFunc(server.serveHTTP(handler)),
		ConnState:         server.trackConnection,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       options.ReadTimeout,
		WriteTimeout:      options.WriteTimeout,
		IdleTimeout:       options.IdleTimeout,
	}
	return server
}

// Serve serves one plain TCP listener with the constructor-selected policy.
// TLS servers wrap it with the immutable server-owned TLS configuration.
func (server *WebSocketHTTPServer) Serve(listener net.Listener) error {
	if server == nil || server.httpServer == nil || (server.tlsConfig == nil && !server.plaintext) || listener == nil {
		return ErrInvalidWebSocketServer
	}
	server.mu.Lock()
	if server.listener != nil || server.closing {
		server.mu.Unlock()
		return ErrInvalidWebSocketServer
	}
	server.listener = listener
	server.mu.Unlock()
	if !server.plaintext {
		listener = tls.NewListener(listener, server.tlsConfig.Clone())
	}
	return server.httpServer.Serve(listener)
}

// ListenAndServe binds address and serves it with the constructor-selected policy.
func (server *WebSocketHTTPServer) ListenAndServe(address string) error {
	if server == nil || server.httpServer == nil || (server.tlsConfig == nil && !server.plaintext) || address == "" {
		return ErrInvalidWebSocketServer
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	return server.Serve(listener)
}

// Shutdown gracefully closes ordinary HTTP connections, terminates upgraded
// WebSocket connections, and waits for their handlers to release resources.
func (server *WebSocketHTTPServer) Shutdown(ctx context.Context) error {
	if server == nil || server.httpServer == nil {
		return ErrInvalidWebSocketServer
	}
	if ctx == nil {
		ctx = context.Background()
	}
	server.stopWebSocketUpgrades(false)
	shutdownErr := server.httpServer.Shutdown(ctx)
	waitErr := server.waitForWebSocketUpgrades(ctx)
	if shutdownErr != nil || waitErr != nil {
		server.forceCloseOwnedConnections()
	}
	return errors.Join(shutdownErr, waitErr)
}

// Close immediately closes the HTTP server and upgraded WebSocket connections,
// without waiting for application callbacks. Shutdown can still wait for them.
func (server *WebSocketHTTPServer) Close() error {
	if server == nil || server.httpServer == nil {
		return ErrInvalidWebSocketServer
	}
	server.forceCloseOwnedConnections()
	closeErr := server.httpServer.Close()
	return closeErr
}

func (server *WebSocketHTTPServer) serveHTTP(next http.Handler) func(http.ResponseWriter, *http.Request) {
	return func(writer http.ResponseWriter, request *http.Request) {
		if !gorillaws.IsWebSocketUpgrade(request) {
			next.ServeHTTP(writer, request)
			return
		}
		ctx, cancel := context.WithCancel(request.Context())
		upgrade := &webSocketServerUpgrade{server: server, cancel: cancel}
		server.mu.Lock()
		if server.closing {
			server.mu.Unlock()
			cancel()
			http.Error(writer, "Flowersec WebSocket server is closed", http.StatusServiceUnavailable)
			return
		}
		server.upgrades[upgrade] = struct{}{}
		server.mu.Unlock()

		trackedWriter := &webSocketServerResponseWriter{ResponseWriter: writer, upgrade: upgrade}
		defer upgrade.finish()
		next.ServeHTTP(trackedWriter, request.WithContext(ctx))
	}
}

func (server *WebSocketHTTPServer) stopWebSocketUpgrades(force bool) {
	server.mu.Lock()
	server.closing = true
	upgrades := make([]*webSocketServerUpgrade, 0, len(server.upgrades))
	for upgrade := range server.upgrades {
		upgrades = append(upgrades, upgrade)
	}
	server.mu.Unlock()
	for _, upgrade := range upgrades {
		upgrade.cancel()
	}
	if force {
		for _, upgrade := range upgrades {
			upgrade.closeConnection()
		}
	}
}

func (server *WebSocketHTTPServer) forceCloseOwnedConnections() {
	server.mu.Lock()
	server.closing = true
	connections := make([]net.Conn, 0, len(server.connections))
	for connection := range server.connections {
		connections = append(connections, connection)
	}
	clear(server.connections)
	server.mu.Unlock()
	server.stopWebSocketUpgrades(true)
	for _, connection := range connections {
		_ = connection.Close()
	}
}

func (server *WebSocketHTTPServer) trackConnection(connection net.Conn, state http.ConnState) {
	if connection == nil {
		return
	}
	server.mu.Lock()
	switch state {
	case http.StateNew:
		if !server.closing {
			server.connections[connection] = struct{}{}
			server.mu.Unlock()
			return
		}
	case http.StateHijacked, http.StateClosed:
		delete(server.connections, connection)
	}
	closing := server.closing
	server.mu.Unlock()
	if closing && state == http.StateNew {
		_ = connection.Close()
	}
}

func (server *WebSocketHTTPServer) waitForWebSocketUpgrades(ctx context.Context) error {
	for {
		server.mu.Lock()
		if len(server.upgrades) == 0 {
			server.mu.Unlock()
			return nil
		}
		changed := server.upgradesChanged
		server.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

type webSocketServerUpgrade struct {
	server     *WebSocketHTTPServer
	cancel     context.CancelFunc
	connection net.Conn
}

func (upgrade *webSocketServerUpgrade) attach(connection net.Conn) bool {
	server := upgrade.server
	server.mu.Lock()
	if server.closing {
		server.mu.Unlock()
		_ = connection.Close()
		return false
	}
	upgrade.connection = connection
	server.mu.Unlock()
	return true
}

func (upgrade *webSocketServerUpgrade) closeConnection() {
	server := upgrade.server
	server.mu.Lock()
	connection := upgrade.connection
	server.mu.Unlock()
	if connection != nil {
		_ = connection.Close()
	}
}

func (upgrade *webSocketServerUpgrade) finish() {
	upgrade.cancel()
	upgrade.closeConnection()
	server := upgrade.server
	server.mu.Lock()
	if _, exists := server.upgrades[upgrade]; exists {
		delete(server.upgrades, upgrade)
		close(server.upgradesChanged)
		server.upgradesChanged = make(chan struct{})
	}
	server.mu.Unlock()
}

type webSocketServerResponseWriter struct {
	http.ResponseWriter
	upgrade *webSocketServerUpgrade
}

func (writer *webSocketServerResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := writer.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("Flowersec WebSocket response does not support hijacking")
	}
	connection, buffered, err := hijacker.Hijack()
	if err != nil {
		return nil, nil, err
	}
	if !writer.upgrade.attach(connection) {
		return nil, nil, net.ErrClosed
	}
	return connection, buffered, nil
}

func (writer *webSocketServerResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func prepareWebSocketServerTLS(input *tls.Config) (*tls.Config, error) {
	if input == nil || input.GetConfigForClient != nil || input.WrapSession != nil || input.UnwrapSession != nil {
		return nil, ErrInvalidWebSocketServer
	}
	if len(input.Certificates) == 0 && input.GetCertificate == nil {
		return nil, ErrInvalidWebSocketServer
	}
	config := input.Clone()
	config.MinVersion = tls.VersionTLS13
	config.MaxVersion = tls.VersionTLS13
	config.NextProtos = []string{"http/1.1"}
	config.SessionTicketsDisabled = true
	return config, nil
}

type webSocketHandlerBoundary interface {
	http.Handler
	secureHandler() http.Handler
}

// webSocketBoundary rejects direct use as an http.Server.Handler. The
// WebSocketHTTPServer constructor unwraps it only after it has fixed TLS.
type webSocketBoundary struct {
	tunnelPath string
	handler    http.Handler
	enabled    bool
	direct     *Acceptor
	tunnel     func(http.ResponseWriter, *http.Request, func(*http.Request) bool)
}

func (boundary *webSocketBoundary) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if boundary == nil || boundary.handler == nil {
		http.Error(writer, "Flowersec WebSocket server is not configured", http.StatusForbidden)
		return
	}
	http.Error(writer, "Flowersec WebSocket server requires WebSocketHTTPServer", http.StatusForbidden)
}

func (boundary *webSocketBoundary) secureHandler() http.Handler {
	if boundary == nil || !boundary.enabled {
		return nil
	}
	return boundary.handler
}
