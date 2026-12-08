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

    private func userAuthData(for k: TokenKey, method: String = "publickey",
                              alg: String? = nil, blob: Data? = nil) -> Data {
        var w = SSHWriter()
        w.string(Data(repeating: 0xab, count: 32)) // session id
        w.u8(50)
        w.string("git")
        w.string("ssh-connection")
        w.string(method)
        w.u8(1)
        w.string(alg ?? k.curve.keyType)
        w.string(blob ?? k.blob)
        if method == "publickey-hostbound-v00@openssh.com" { w.string(Data([1, 2, 3])) }
        return w.data
    }

    private func sshsigData(namespace: String = "git", hashAlg: String = "sha512", hashLen: Int = 64) -> Data {
        var w = SSHWriter()
        w.string(namespace)
        w.string(Data())
        w.string(hashAlg)
        w.string(Data(repeating: 7, count: hashLen))
        return Data("SSHSIG".utf8) + w.data
    }

    private func signRequest(_ k: TokenKey, _ data: Data) -> Data {
        var w = SSHWriter()
        w.u8(13); w.string(k.blob); w.string(data); w.u32(0)
        return w.data
    }

    private func sessionBind(forwarding: Bool) -> Data {
        var w = SSHWriter()
        w.u8(27)
        w.string("session-bind@openssh.com")
        w.string(Data([1])); w.string(Data([2])); w.string(Data([3]))
        w.u8(forwarding ? 1 : 0)
        return w.data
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

        // SIGN_REQUEST for each key and each accepted data format
        for k in keys {
            for payload in [userAuthData(for: k),
                            userAuthData(for: k, method: "publickey-hostbound-v00@openssh.com"),
                            sshsigData(), sshsigData(namespace: "file", hashAlg: "sha256", hashLen: 32)] {
                var resp = SSHReader(agent.handle(signRequest(k, payload)))
                XCTAssertEqual(try resp.u8(), 14)
                let sig = try resp.string()
                var pb = SSHReader(k.blob)
                _ = try pb.string(); _ = try pb.string()
                let point = try pb.string()
                XCTAssertTrue(try verify(curve: k.curve, point: point, sshSig: sig, data: payload), "\(k.curve)")
            }
        }
    }

    func testRefusesNonSSHData() throws {
        let k = try makeKey(bits: 256), other = try makeKey(bits: 384)
        let agent = Agent(loadKeys: { _ in [k] })
        let rejected: [(String, Data)] = [
            ("arbitrary bytes", Data("session-id-and-userauth-request".utf8)),
            ("tls-like digest", Data(repeating: 0x42, count: 32)),
            ("empty", Data()),
            ("other key's blob", userAuthData(for: k, blob: other.blob)),
            ("wrong algorithm", userAuthData(for: k, alg: "ecdsa-sha2-nistp384")),
            ("unknown method", userAuthData(for: k, method: "password")),
            ("trailing data", userAuthData(for: k) + Data([0])),
            ("SSHSIG bad hash length", sshsigData(hashLen: 20)),
            ("SSHSIG unknown hash", sshsigData(hashAlg: "md5", hashLen: 16)),
            ("SSHSIG empty namespace", sshsigData(namespace: "")),
            ("SSHSIG trailing data", sshsigData() + Data([0])),
        ]
        for (name, data) in rejected {
            XCTAssertEqual(agent.handle(signRequest(k, data)), Data([5]), name)
        }
        XCTAssertEqual(try SignedData(userAuthData(for: k), keyBlob: k.blob), .userAuth(user: "git"))
        XCTAssertEqual(try SignedData(sshsigData(), keyBlob: k.blob), .sshsig(namespace: "git"))
    }

    func testForwardedConnectionIsRefused() throws {
        let k = try makeKey(bits: 256)
        let agent = Agent(loadKeys: { _ in [k] })

        let local = AgentClient()
        XCTAssertEqual(agent.handle(sessionBind(forwarding: false), client: local), Data([6]))
        XCTAssertFalse(local.forwarded)
        XCTAssertEqual(agent.handle(signRequest(k, userAuthData(for: k)), client: local).first, 14)

        let fwd = AgentClient()
        XCTAssertEqual(agent.handle(sessionBind(forwarding: true), client: fwd), Data([6]))
        // A later non-forwarding bind (e.g. sent by the remote side) must not clear the flag.
        XCTAssertEqual(agent.handle(sessionBind(forwarding: false), client: fwd), Data([6]))
        XCTAssertTrue(fwd.forwarded)
        XCTAssertEqual(agent.handle(Data([11]), client: fwd), Data([12, 0, 0, 0, 0]))
        XCTAssertEqual(agent.handle(signRequest(k, userAuthData(for: k)), client: fwd), Data([5]))

        var other = SSHWriter()
        other.u8(27); other.string("query")
        XCTAssertEqual(agent.handle(other.data), Data([5]))
        XCTAssertEqual(agent.handle(sessionBind(forwarding: true).dropLast()), Data([5]))
    }

    func testKeySelection() throws {
        let a = try makeKey(bits: 256), b = try makeKey(bits: 384)
        func copy(_ k: TokenKey, label: String, token: String) -> TokenKey {
            TokenKey(privateKey: k.privateKey, curve: k.curve, blob: k.blob, label: label, tokenID: token)
        }
        var warnings: [String] = []
        let keys = KeyStore.select([
            copy(a, label: "evil\nssh-ed25519 AAAA x\u{202E}", token: "card1"),
            copy(a, label: "dup", token: "card1"),  // same token twice: kept once
            copy(b, label: "mine", token: "com.apple.ctkcard:1"),
            copy(b, label: "fake", token: "rogue-card"),  // same key, other token: refused
        ], warn: { warnings.append($0) })
        XCTAssertEqual(keys.map(\.label), ["evil_ssh-ed25519_AAAA_x_"])
        XCTAssertEqual(warnings.count, 1)
        XCTAssertTrue(warnings[0].contains(b.fingerprint))
        XCTAssertFalse(keys[0].authorizedKeysLine.contains("\n"))
    }

    func testTextHelpers() {
        XCTAssertEqual(displaySafe("a b\tc\u{00A0}d\u{202E}é"), "a b_c_d_é")
        XCTAssertEqual(displaySafe("a b", space: "_"), "a_b")
        XCTAssertEqual(displaySafe(String(repeating: "x", count: 100), maxLength: 10).count, 10)
        XCTAssertEqual(shellQuote("/a b/it's;$(x)"), "'/a b/it'\\''s;$(x)'")
    }

    func testRequesterOfCurrentProcess() {
        let me = Requester.process(getpid())
        XCTAssertFalse(me.short.isEmpty)
        XCTAssertTrue(me.full.contains("[\(getpid())]"))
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
        XCTAssertEqual(agent.handle(Data([27])), Data([5]))  // EXTENSION without a name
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
