import Foundation
import XCTest

@testable import Flowersec

final class TunnelEndpointAuthTests: XCTestCase {
  func testEndpointTranscriptThroughFirstEncryptedRecord() throws {
    struct Vector: Decodable {
      let mode: String
      let suite: UInt16
      let init_hex, server_hex, client_hex, info_hex, shared_hex, secret_hex: String
      let h0_hex, h1_hex, h2_hex, h3_hex, session_prk_hex, first_record_hex: String
    }
    let dir = packageRoot().appendingPathComponent("testdata/tunnel_auth_v1")
    let vectors = try JSONDecoder().decode([Vector].self, from: Data(contentsOf: dir.appendingPathComponent("transcript.json")))
    let keys = try JSONDecoder().decode([[String: String]].self, from: Data(contentsOf: dir.appendingPathComponent("hpke.json")))
    typealias H = TransportV3Handshake
    let profile = ArtifactProfile.endpointAuth
    for vector in vectors {
      let initRaw = try handshakeHex(vector.init_hex), serverRaw = try handshakeHex(vector.server_hex), clientRaw = try handshakeHex(vector.client_hex)
      let hello = try H.decodeCanonical(ClientInitWire.self, frame: initRaw, type: 1, profile: profile)
      let server = try H.decodeCanonical(ServerFinishedWire.self, frame: serverRaw, type: 2, profile: profile)
      let client = try H.decodeCanonical(ClientFinishedWire.self, frame: clientRaw, type: 3, profile: profile)
      let mode = try XCTUnwrap(EndpointAuthMode(rawValue: vector.mode))
      let keys = try XCTUnwrap(keys.first { $0["mode"] == vector.mode })
      let local = try EndpointIdentity.importPrivate(handshakeHex(XCTUnwrap(keys["recipient_private"])))
      let peer = try mode == .mutual ? EndpointIdentity.importPrivate(handshakeHex(XCTUnwrap(keys["sender_private"]))).publicKey() : nil
      let binding = EndpointAuthBinding(mode: mode, suite: vector.suite, channel: hello.channelID, group: "group", audience: "relay", client: hello.clientEndpointInstanceID, server: server.serverEndpointInstanceID, contract: try XCTUnwrap(Data(base64URLEncoded: hello.sessionContractHashB64u)))
      XCTAssertEqual(try binding.info(), try handshakeHex(vector.info_hex))
      let enc = try XCTUnwrap(Data(base64URLEncoded: XCTUnwrap(hello.hpkeEnc)))
      let secret = try TunnelEndpointHPKE.respond(binding, enc: enc, local: local, peer: peer).withUnsafeBytes { Data($0) }
      XCTAssertEqual(secret, try handshakeHex(vector.secret_hex))
      let prk = try FlowersecHKDF.extractSHA256(salt: secret, inputKeyMaterial: handshakeHex(vector.shared_hex))
      let h0 = H.hash(Data(profile.handshakeDomain.utf8), H.controlPreface(profile), H.lengthPrefixed(initRaw))
      let h1 = try H.hash(h0, H.lengthPrefixed(H.frame(type: 2, value: server.core, profile: profile)))
      let core = ClientFinishedCoreWire(handshakeID: client.handshakeID)
      let h2 = try H.hash(h1, H.lengthPrefixed(serverRaw), H.lengthPrefixed(H.frame(type: 3, value: core, profile: profile)))
      let h3 = H.hash(h2, H.lengthPrefixed(clientRaw))
      XCTAssertEqual([h0, h1, h2, h3], try [vector.h0_hex, vector.h1_hex, vector.h2_hex, vector.h3_hex].map(handshakeHex))
      XCTAssertEqual(H.confirm(label: profile.serverFinishedLabel, prk: prk, transcript: h1).base64URLEncodedString(), server.serverConfirmB64u)
      XCTAssertEqual(H.confirm(label: profile.clientFinishedLabel, prk: prk, transcript: h2).base64URLEncodedString(), client.clientConfirmB64u)
      let session = FlowersecHKDF.extractSHA256(salt: h3, inputKeyMaterial: prk)
      XCTAssertEqual(session, try handshakeHex(vector.session_prk_hex))
      let direction = TransportDirectionV3.clientToServer
      let roots = try TransportV3Crypto.deriveEpochZero(sessionPRK: session, direction: direction, profile: profile)
      let material = try TransportV3Crypto.deriveControlMaterial(controlRoot: roots.controlRoot, h3: h3, direction: direction, epoch: 0, profile: profile)
      let inner = try TransportV3Crypto.encodeInnerRecord(type: .sessionReady, payload: Data())
      let header = RecordHeaderV3(epoch: 0, sequence: 0, ciphertextLength: UInt32(inner.count + 16), profile: profile)
      let cipher = try TransportV3Crypto.sealRecord(suite: XCTUnwrap(TransportCipherSuiteV3(rawValue: vector.suite)), key: material.recordKey, noncePrefix: material.noncePrefix, h3: h3, logicalStreamID: 0, direction: direction, header: header, plaintext: inner)
      XCTAssertEqual(try header.encoded() + cipher, try handshakeHex(vector.first_record_hex))
    }
  }

  func testAdmissionMatchesSharedVectors() throws {
    struct Leg: Decodable {
      let ticket, lookup_key, admission_hex, binding_hex: String
    }
    struct Vector: Decodable { let legs: [Leg] }
    let raw = try Data(contentsOf: packageRoot().appendingPathComponent("testdata/tunnel_auth_v1/transcript.json"))
    let vectors = try JSONDecoder().decode([Vector].self, from: raw)
    XCTAssertEqual(vectors.count, 6)
    for vector in vectors {
      for leg in vector.legs {
        let ticket = Data(leg.ticket.utf8)
        XCTAssertThrowsError(try parseArtifact(ticket))
        let handle = try parseTunnelAuthArtifact(ticket)
        XCTAssertEqual(handle.lookupKey, leg.lookup_key)
        let encoded = try AdmissionCodecV3.encodeFSB5(artifact: handle.artifact, chosenCandidateID: "edge")
        XCTAssertEqual(encoded.frame.map { String(format: "%02x", $0) }.joined(), leg.admission_hex)
        XCTAssertEqual(encoded.admissionBinding.map { String(format: "%02x", $0) }.joined(), leg.binding_hex)
        let extraPSK = leg.ticket.replacingOccurrences(of: "\"establish_timeout_seconds\":", with: "\"e2ee_psk_b64u\":null,\"establish_timeout_seconds\":")
        XCTAssertThrowsError(try parseTunnelAuthArtifact(Data(extraPSK.utf8)))
      }
    }
  }

  func testRFC9180AndProfileExporters() throws {
    let raw = try Data(contentsOf: packageRoot().appendingPathComponent("testdata/tunnel_auth_v1/hpke.json"))
    let vectors = try JSONDecoder().decode([[String: String]].self, from: raw)
    for vector in vectors {
      func hex(_ name: String) throws -> Data {
        let text = try XCTUnwrap(vector[name])
        var data = Data()
        var iterator = text.makeIterator()
        while let high = iterator.next() {
          let low = try XCTUnwrap(iterator.next())
          data.append(try XCTUnwrap(UInt8(String([high, low]), radix: 16)))
        }
        return data
      }
      let mode = try XCTUnwrap(EndpointAuthMode(rawValue: try XCTUnwrap(vector["mode"])))
      let server = try EndpointIdentity.importPrivate(hex("recipient_private"))
      let client = try mode == .mutual ? EndpointIdentity.importPrivate(hex("sender_private")) : nil
      let secret = try TunnelEndpointHPKE.decapsulate(info: Data("Ode on a Grecian Urn".utf8), label: Data(), enc: hex("enc"), local: server, peer: client?.publicKey())
      XCTAssertEqual(secret.withUnsafeBytes { Data($0) }, try hex("exported"))
      let binding = EndpointAuthBinding(mode: mode, suite: 3, channel: "work", group: "group", audience: "ingress", client: "left", server: "right", contract: Data(repeating: 0, count: 32))
      let initiator = try client.map { try TunnelAuth.mutualInitiator($0, server.publicKey()) } ?? .initiator(server.publicKey())
      let responder = try client.map { try TunnelAuth.mutualResponder(server, $0.publicKey()) } ?? .responder(server)
      let (enc, sent) = try initiator.initiate(binding)
      let fixed = try responder.respond(binding, enc: hex("enc"))
      XCTAssertEqual(fixed.withUnsafeBytes { Data($0) }, try hex("profile_exported"))
      XCTAssertEqual(try responder.respond(binding, enc: enc), sent)
      XCTAssertThrowsError(try responder.respond(binding, enc: Data(repeating: 0, count: 32)))
      XCTAssertThrowsError(try initiator.respond(binding, enc: enc))
      XCTAssertThrowsError(try responder.initiate(binding))
    }
  }
}
