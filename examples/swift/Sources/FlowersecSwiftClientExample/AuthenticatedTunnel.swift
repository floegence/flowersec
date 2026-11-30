import Flowersec
import Foundation

private struct EndpointRequest: Decodable {
  let ticket, lookupKey, origin, root: String
  let role: Int
  let mutual: Bool
  let suite: UInt16
  let identity, peer: Data
}

func runAuthenticatedTunnel() async throws {
  let input = FileHandle.standardInput.readDataToEndOfFile()
  let request = try JSONDecoder().decode(EndpointRequest.self, from: input)
  let identity = try EndpointIdentity.importPrivate(request.identity)
  let peer = try EndpointPublicKey.importPublic(request.peer)
  let auth: TunnelAuth
  switch (request.role, request.mutual) {
  case (1, false): auth = .initiator(peer)
  case (1, true): auth = try .mutualInitiator(identity, peer)
  case (2, false): auth = .responder(identity)
  case (2, true): auth = try .mutualResponder(identity, peer)
  default: throw ExampleConfigurationError.invalidConfiguration
  }
  let ticket = try parseTunnelAuthArtifact(Data(request.ticket.utf8))
  guard ticket.lookupKey == request.lookupKey else { throw ExampleConfigurationError.invalidConfiguration }
  var handlers = RPCHandlers()
  try handlers.register(7001, acceptsNotifications: false) { (payload: String) in payload }
  let connector = ConnectorOptions(origin: request.origin, trustRootsPEM: [Data(request.root.utf8)], rpcHandlers: handlers)
  let options = TunnelAuthOptions(connector: connector, suite: request.suite, expectedChannel: "work", expectedAudience: "relay")
  let session = try await connectAuthenticatedTunnel(lease: TunnelAuthLease(artifact: ticket, commitSpend: {}), auth: auth, options: options)
  do {
    _ = try await session.probeLiveness()
    try await session.rekey()
    let reply = try await session.rpc.call(7002, "swift-to-go", as: String.self, timeout: .seconds(4))
    guard reply == "swift-to-go" else { throw ExampleConfigurationError.invalidRPCResponse }
    FileHandle.standardOutput.write(Data("ready\n".utf8))
    let incoming = try await session.acceptStream()
    guard incoming.kind == "endpoint.echo" else { throw ExampleConfigurationError.invalidConfiguration }
    var bytes = Data()
    while let chunk = try await incoming.stream.read(maxBytes: 4) {
      bytes.append(chunk)
      guard bytes.count <= 3 else { throw ExampleConfigurationError.invalidConfiguration }
    }
    guard bytes == Data([0, 255, 42]),
      try await incoming.stream.write(Data([42, 255, 0])) == 3
    else { throw ExampleConfigurationError.invalidConfiguration }
    try await incoming.stream.closeWrite()
    _ = await session.waitTermination()
  } catch {
    try? await session.close()
    throw error
  }
  try await session.close()
}
