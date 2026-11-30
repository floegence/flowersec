import Crypto
import Foundation

struct TunnelAuthPolicy: Sendable {
  let auth: TunnelAuth
  let suite: UInt16
  let channel, audience: String?

  func validate(_ artifact: Artifact) throws {
    let ticket = artifact.value
    guard ticket.profile == ArtifactProfile.endpointAuth.rawValue,
      ticket.path.role == (auth.role == .client ? 1 : 2), ticket.session.authMode == auth.mode.rawValue,
      ticket.session.defaultSuite == suite, channel == nil || channel == ticket.session.channelID,
      audience == nil || audience == ticket.path.listenerAudience else { throw ConnectError.artifactInvalid }
    if suite == 3 {
      guard #available(macOS 26, iOS 26, *) else { throw ConnectError.endpointAuthUnsupported }
    }
  }
}

public struct TunnelAuthOptions: Sendable {
  public var connector: ConnectorOptions
  public var suite: UInt16
  public var expectedChannel, expectedAudience: String?

  public init(connector: ConnectorOptions, suite: UInt16 = 1, expectedChannel: String? = nil, expectedAudience: String? = nil) {
    self.connector = connector
    self.suite = suite
    self.expectedChannel = expectedChannel
    self.expectedAudience = expectedAudience
  }

  func bind(_ auth: TunnelAuth) throws -> ConnectorOptions {
    guard (1...3).contains(suite), connector.keyExchange == .classic else { throw ConnectError.artifactInvalid }
    var options = connector
    options.endpointPolicy = TunnelAuthPolicy(auth: auth, suite: suite, channel: expectedChannel, audience: expectedAudience)
    options.enableHybridKeyExchange = suite == 3
    return options
  }
}

public struct TunnelAuthLease: Sendable, CustomStringConvertible, CustomReflectable {
  let lease: ArtifactLease

  public init(artifact: TunnelAuthArtifact, commitSpend: @escaping @Sendable () async throws -> Void, retire: @escaping @Sendable () async throws -> Void = {}) {
    lease = ArtifactLease(artifact: artifact.artifact, commitSpend: commitSpend, retire: retire)
  }

  public var description: String { "Flowersec.TunnelAuthLease" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }
}

public protocol TunnelAuthArtifactSource: Sendable {
  func acquireArtifact() async throws -> TunnelAuthLease
}

private struct TunnelTicketSource: ArtifactSource {
  let source: any TunnelAuthArtifactSource
  func acquireArtifact() async throws -> ArtifactLease { try await source.acquireArtifact().lease }
}

public func connectAuthenticatedTunnel(lease: TunnelAuthLease, auth: TunnelAuth, options: TunnelAuthOptions) async throws -> any Session {
  try await connect(lease: lease.lease, options: options.bind(auth))
}

public func newAuthenticatedTunnelController(source: any TunnelAuthArtifactSource, auth: TunnelAuth, options: TunnelAuthOptions, maximumAttempts: UInt64? = nil) throws -> ConnectionController {
  try ConnectionController(source: TunnelTicketSource(source: source), options: options.bind(auth), maximumAttempts: maximumAttempts)
}

public enum EndpointAuthError: Error, Sendable {
  case invalidIdentity
  case authenticationFailed
}

public struct EndpointIdentity: Sendable, CustomStringConvertible, CustomReflectable {
  fileprivate let key: Curve25519.KeyAgreement.PrivateKey

  public static func generate() -> Self { Self(key: .init()) }

  public static func importPrivate(_ raw: Data) throws -> Self {
    guard raw.count == 32, let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else {
      throw EndpointAuthError.invalidIdentity
    }
    return Self(key: key)
  }

  public func exportPrivate() -> Data { key.rawRepresentation }
  public func publicKey() -> EndpointPublicKey { EndpointPublicKey(key: key.publicKey) }
  public var description: String { "Flowersec.EndpointIdentity" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }
}

public struct EndpointPublicKey: Sendable, CustomStringConvertible, CustomReflectable {
  fileprivate let key: Curve25519.KeyAgreement.PublicKey

  public static func importPublic(_ raw: Data) throws -> Self {
    guard raw.count == 32 else { throw EndpointAuthError.invalidIdentity }
    let bytes = Array(raw)
    guard bytes[31] < 128,
      !(bytes[31] == 127 && bytes[0] >= 237 && bytes[1..<31].allSatisfy { $0 == 255 }),
      let key = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw),
      let product = try? probe.sharedSecretFromKeyAgreement(with: key),
      product.withUnsafeBytes({ $0.contains { $0 != 0 } })
    else { throw EndpointAuthError.invalidIdentity }
    return Self(key: key)
  }

  private static let probe = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 8, count: 32))
  public func exportPublic() -> Data { key.rawRepresentation }
  public var description: String { "Flowersec.EndpointPublicKey" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }
}

enum EndpointAuthMode: String, Sendable { case responder, mutual }

public struct TunnelAuth: Sendable, CustomStringConvertible, CustomReflectable {
  private enum Credentials: Sendable {
    case initiator(EndpointPublicKey)
    case responder(EndpointIdentity)
    case mutualInitiator(EndpointIdentity, EndpointPublicKey)
    case mutualResponder(EndpointIdentity, EndpointPublicKey)
  }

  private let credentials: Credentials

  public static func initiator(_ trustedResponder: EndpointPublicKey) -> Self {
    Self(credentials: .initiator(trustedResponder))
  }

  public static func responder(_ localIdentity: EndpointIdentity) -> Self {
    Self(credentials: .responder(localIdentity))
  }

  public static func mutualInitiator(_ localIdentity: EndpointIdentity, _ trustedResponder: EndpointPublicKey) throws -> Self {
    guard localIdentity.publicKey().exportPublic() != trustedResponder.exportPublic() else { throw EndpointAuthError.invalidIdentity }
    return Self(credentials: .mutualInitiator(localIdentity, trustedResponder))
  }

  public static func mutualResponder(_ localIdentity: EndpointIdentity, _ trustedInitiator: EndpointPublicKey) throws -> Self {
    guard localIdentity.publicKey().exportPublic() != trustedInitiator.exportPublic() else { throw EndpointAuthError.invalidIdentity }
    return Self(credentials: .mutualResponder(localIdentity, trustedInitiator))
  }

  public var description: String { "Flowersec.TunnelAuth" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }

  var role: SessionRoleV3 {
    switch credentials {
    case .initiator, .mutualInitiator: return .client
    case .responder, .mutualResponder: return .server
    }
  }

  var mode: EndpointAuthMode {
    switch credentials {
    case .initiator, .responder: return .responder
    case .mutualInitiator, .mutualResponder: return .mutual
    }
  }

  func initiate(_ binding: EndpointAuthBinding) throws -> (Data, SymmetricKey) {
    switch credentials {
    case .initiator(let peer): return try TunnelEndpointHPKE.initiate(binding, peer: peer, local: nil)
    case .mutualInitiator(let local, let peer): return try TunnelEndpointHPKE.initiate(binding, peer: peer, local: local)
    default: throw EndpointAuthError.invalidIdentity
    }
  }

  func respond(_ binding: EndpointAuthBinding, enc: Data) throws -> SymmetricKey {
    switch credentials {
    case .responder(let local): return try TunnelEndpointHPKE.respond(binding, enc: enc, local: local, peer: nil)
    case .mutualResponder(let local, let peer): return try TunnelEndpointHPKE.respond(binding, enc: enc, local: local, peer: peer)
    default: throw EndpointAuthError.invalidIdentity
    }
  }
}

struct EndpointAuthBinding: Sendable {
  let mode: EndpointAuthMode
  let suite: UInt16
  let channel, group, audience, client, server: String
  let contract: Data

  func info() throws -> Data {
    let ids = [channel, group, audience, client, server]
    let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-".utf8)
    guard client != server, (1...3).contains(suite), contract.count == 32,
      ids.allSatisfy({ (1...128).contains($0.utf8.count) && $0.utf8.allSatisfy(allowed.contains) })
    else { throw EndpointAuthError.authenticationFailed }
    let context: [String: Any] = [
      "auth_mode": mode.rawValue, "channel_id": channel, "client_endpoint_instance_id": client,
      "contract_hash_b64u": contract.base64URLEncodedString(), "listener_audience": audience,
      "profile": "flowersec-tunnel-auth/1", "rendezvous_group_id": group,
      "server_endpoint_instance_id": server, "suite": Int(suite),
    ]
    let encoded = try JSONSerialization.data(withJSONObject: context, options: [.sortedKeys, .withoutEscapingSlashes])
    var info = Data("flowersec-tunnel-auth-v1-hpke\0".utf8)
    info.appendUInt32BE(UInt32(encoded.count))
    info.append(encoded)
    return info
  }
}

enum TunnelEndpointHPKE {
  private static let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
  private static let label = Data("flowersec-tunnel-auth-v1-auth-secret".utf8)

  static func initiate(_ binding: EndpointAuthBinding, peer: EndpointPublicKey, local: EndpointIdentity?) throws -> (Data, SymmetricKey) {
    guard (binding.mode == .mutual) == (local != nil), local?.publicKey().exportPublic() != peer.exportPublic() else {
      throw EndpointAuthError.authenticationFailed
    }
    do {
      let info = try binding.info()
      let sender: HPKE.Sender
      if let local {
        sender = try HPKE.Sender(recipientKey: peer.key, ciphersuite: suite, info: info, authenticatedBy: local.key)
      } else {
        sender = try HPKE.Sender(recipientKey: peer.key, ciphersuite: suite, info: info)
      }
      return (sender.encapsulatedKey, try sender.exportSecret(context: label, outputByteCount: 32))
    } catch { throw EndpointAuthError.authenticationFailed }
  }

  static func respond(_ binding: EndpointAuthBinding, enc: Data, local: EndpointIdentity, peer: EndpointPublicKey?) throws -> SymmetricKey {
    guard (binding.mode == .mutual) == (peer != nil) else { throw EndpointAuthError.authenticationFailed }
    return try decapsulate(info: binding.info(), label: label, enc: enc, local: local, peer: peer)
  }

  static func decapsulate(info: Data, label: Data, enc: Data, local: EndpointIdentity, peer: EndpointPublicKey?) throws -> SymmetricKey {
    guard local.publicKey().exportPublic() != peer?.exportPublic() else { throw EndpointAuthError.authenticationFailed }
    do {
      _ = try EndpointPublicKey.importPublic(enc)
      let recipient: HPKE.Recipient
      if let peer {
        recipient = try HPKE.Recipient(privateKey: local.key, ciphersuite: suite, info: info, encapsulatedKey: enc, authenticatedBy: peer.key)
      } else {
        recipient = try HPKE.Recipient(privateKey: local.key, ciphersuite: suite, info: info, encapsulatedKey: enc)
      }
      return try recipient.exportSecret(context: label, outputByteCount: 32)
    } catch { throw EndpointAuthError.authenticationFailed }
  }
}
