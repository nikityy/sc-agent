import CryptoKit
import Security
import XCTest
@testable import SCAgentCore

final class AgentTests: XCTestCase {
    private func makeKey(bits: Int) throws -> TokenKey {
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                                      kSecAttrKeySizeInBits: bits]
        var err: Unmanaged<CFError>?
        let priv = try XCTUnwrap(SecKeyCreateRandomKey(attrs as CFDictionary, &err))
        let point = try XCTUnwrap(SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(priv)!, nil) as Data?)
        let curve = try XCTUnwrap(Curve(pointLength: point.count))
        return TokenKey(privateKey: priv, curve: curve,
                        blob: TokenKey.publicBlob(curve: curve, point: point),
                        label: "test-\(bits)", tokenID: "test")
    }

    private func pad(_ d: Data, to n: Int) -> Data {
        let trimmed = d.drop(while: { $0 == 0 })
        return Data(repeating: 0, count: n - trimmed.count) + trimmed
    }

    /// Checks the signature returned by the agent is a valid RFC 5656 signature for `data`.
    private func verify(curve: Curve, point: Data, sshSig: Data, data: Data) throws -> Bool {
        var r = SSHReader(sshSig)
        XCTAssertEqual(String(decoding: try r.string(), as: UTF8.self), curve.keyType)
        var inner = SSHReader(try r.string())
        let rr = try inner.string(), ss = try inner.string()
        XCTAssertEqual(inner.remaining, 0)
        for m in [rr, ss] where !m.isEmpty { XCTAssertEqual(m.first! & 0x80, 0, "mpint must be positive") }
        switch curve {
        case .p256:
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: pad(rr, to: 32) + pad(ss, to: 32))
            return try P256.Signing.PublicKey(x963Representation: point).isValidSignature(sig, for: data)
        case .p384:
            let sig = try P384.Signing.ECDSASignature(rawRepresentation: pad(rr, to: 48) + pad(ss, to: 48))
            return try P384.Signing.PublicKey(x963Representation: point).isValidSignature(sig, for: data)
        case .p521:
            let sig = try P521.Signing.ECDSASignature(rawRepresentation: pad(rr, to: 66) + pad(ss, to: 66))
            return try P521.Signing.PublicKey(x963Representation: point).isValidSignature(sig, for: data)
        }
    }

    func testIdentitiesAndSignAllCurves() throws {
        let keys = try [256, 384, 521].map { try makeKey(bits: $0) }
        XCTAssertEqual(keys.map(\.curve), [.p256, .p384, .p521])
        let agent = Agent(loadKeys: { _ in keys })

        // REQUEST_IDENTITIES
        var r = SSHReader(agent.handle(Data([11])))
        XCTAssertEqual(try r.u8(), 12)
        XCTAssertEqual(try r.u32(), 3)
        for k in keys {
            XCTAssertEqual(try r.string(), k.blob)
            XCTAssertEqual(String(decoding: try r.string(), as: UTF8.self), k.label)
        }

        // SIGN_REQUEST for each key
        let payload = Data("session-id-and-userauth-request".utf8)
        for k in keys {
            var w = SSHWriter()
            w.u8(13); w.string(k.blob); w.string(payload); w.u32(0)
            var resp = SSHReader(agent.handle(w.data))
            XCTAssertEqual(try resp.u8(), 14)
            let sig = try resp.string()
            var pb = SSHReader(k.blob)
            _ = try pb.string(); _ = try pb.string()
            let point = try pb.string()
            XCTAssertTrue(try verify(curve: k.curve, point: point, sshSig: sig, data: payload), "\(k.curve)")
        }
    }

    func testP384PublicBlobFormat() throws {
        let k = try makeKey(bits: 384)
        var r = SSHReader(k.blob)
        XCTAssertEqual(String(decoding: try r.string(), as: UTF8.self), "ecdsa-sha2-nistp384")
        XCTAssertEqual(String(decoding: try r.string(), as: UTF8.self), "nistp384")
        XCTAssertEqual(try r.string().count, 97)
        XCTAssertTrue(k.authorizedKeysLine.hasPrefix("ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ"))
    }

    func testUnknownKeyAndUnsupportedMessages() {
        let agent = Agent(loadKeys: { _ in [] })
        var w = SSHWriter()
        w.u8(13); w.string(Data([1, 2, 3])); w.string(Data()); w.u32(0)
        XCTAssertEqual(agent.handle(w.data), Data([5]))
        XCTAssertEqual(agent.handle(Data([17])), Data([5]))  // ADD_IDENTITY
        XCTAssertEqual(agent.handle(Data([27])), Data([5]))  // EXTENSION
        XCTAssertEqual(agent.handle(Data([13, 0, 0])), Data([5]))  // truncated
    }

    func testMpintEncoding() {
        var w = SSHWriter()
        w.mpint(unsigned: Data([0x00, 0x00, 0x80, 0x01]))
        w.mpint(unsigned: Data([0x00, 0x7f]))
        w.mpint(unsigned: Data([0x00]))
        XCTAssertEqual(w.data, Data([0, 0, 0, 3, 0x00, 0x80, 0x01,
                                     0, 0, 0, 1, 0x7f,
                                     0, 0, 0, 0]))
    }

    func testDERLongFormLength() throws {
        // P-521 signatures can exceed 127 bytes and use a 0x81 length prefix.
        let rBytes = [UInt8](repeating: 0x11, count: 66), sBytes = [UInt8](repeating: 0x22, count: 66)
        let body: [UInt8] = [0x02, 66] + rBytes + [0x02, 66] + sBytes
        let der = Data([0x30, 0x81, UInt8(body.count)] + body)
        let (r, s) = try ecdsaDERToRS(der)
        XCTAssertEqual(r, Data(rBytes))
        XCTAssertEqual(s, Data(sBytes))
        XCTAssertThrowsError(try ecdsaDERToRS(der.dropLast()))
    }
}
