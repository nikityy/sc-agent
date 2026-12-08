import Foundation
import LocalAuthentication

/// SSH agent protocol message numbers (draft-miller-ssh-agent).
enum Msg {
    static let failure: UInt8 = 5
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
}

public final class Agent {
    /// Loads the token keys. When given a context, the keys must be bound to it (see `KeyStore.load`).
    public typealias KeyLoader = (LAContext?) throws -> [TokenKey]

    private let loadKeys: KeyLoader
    private let log: (String) -> Void

    public init(loadKeys: @escaping KeyLoader, log: @escaping (String) -> Void = { _ in }) {
        self.loadKeys = loadKeys
        self.log = log
    }

    /// Handles one agent request payload (without length prefix) and returns the reply payload.
    public func handle(_ request: Data) -> Data {
        var r = SSHReader(request)
        do {
            switch try r.u8() {
            case Msg.requestIdentities:
                return try identities()
            case Msg.signRequest:
                let blob = try r.string()
                let data = try r.string()
                _ = try r.u32() // flags: only meaningful for RSA
                return try sign(blob: blob, data: data)
            case let t:
                log("unsupported request type \(t)")
                return Self.failure
            }
        } catch {
            log("error: \(error)")
            return Self.failure
        }
    }

    static var failure: Data { Data([Msg.failure]) }

    private func identities() throws -> Data {
        let keys = try loadKeys(nil)
        log("listing \(keys.count) key(s)")
        var w = SSHWriter()
        w.u8(Msg.identitiesAnswer)
        w.u32(UInt32(keys.count))
        for k in keys {
            w.string(k.blob)
            w.string(k.label)
        }
        return w.data
    }

    private func sign(blob: Data, data: Data) throws -> Data {
        // A fresh, single-use context per signature: a long-running process would otherwise keep
        // the token authenticated after the first Touch ID approval and never prompt again.
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        guard let key = try loadKeys(context).first(where: { $0.blob == blob }) else {
            log("sign request for unknown key")
            return Self.failure
        }
        context.localizedReason = "sign in with SSH key \"\(key.label)\""
        log("signing with \(key.label) (\(key.curve.keyType))")
        let sig = try key.sign(data)
        var w = SSHWriter()
        w.u8(Msg.signResponse)
        w.string(sig)
        return w.data
    }
}
