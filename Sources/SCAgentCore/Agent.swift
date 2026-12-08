import Foundation
import LocalAuthentication

/// SSH agent protocol message numbers (draft-miller-ssh-agent).
enum Msg {
    static let failure: UInt8 = 5
    static let success: UInt8 = 6
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
    static let `extension`: UInt8 = 27
}

/// State of one client connection.
public final class AgentClient {
    public let requester: Requester
    /// Set once the connection is bound to a forwarded session (`session-bind@openssh.com`
    /// with `is_forwarding`). Never cleared: the remote side could send its own binds.
    public internal(set) var forwarded = false

    public init(requester: Requester = .unknown) {
        self.requester = requester
    }
}

public final class Agent {
    /// Loads the token keys. When given a context, the keys must be bound to it (see `KeyStore.load`).
    public typealias KeyLoader = (LAContext?) throws -> [TokenKey]

    private let loadKeys: KeyLoader
    private let log: (String) -> Void
    private let debug: (String) -> Void
    /// Serializes signatures so that prompts never stack up and each one matches its request.
    private let signLock = NSLock()

    /// - Parameters:
    ///   - log: signatures, refusals and errors.
    ///   - debug: routine events such as key listings.
    public init(loadKeys: @escaping KeyLoader,
                log: @escaping (String) -> Void = { _ in },
                debug: @escaping (String) -> Void = { _ in }) {
        self.loadKeys = loadKeys
        self.log = log
        self.debug = debug
    }

    /// Handles one agent request payload (without length prefix) and returns the reply payload.
    public func handle(_ request: Data, client: AgentClient = AgentClient()) -> Data {
        var r = SSHReader(request)
        do {
            switch try r.u8() {
            case Msg.requestIdentities:
                if client.forwarded {
                    log("hiding keys from forwarded connection via \(client.requester.full)")
                    return identities([])
                }
                let keys = try loadKeys(nil)
                debug("listing \(keys.count) key(s) for \(client.requester.full)")
                return identities(keys)
            case Msg.signRequest:
                let blob = try r.string()
                let data = try r.string()
                _ = try r.u32() // flags: only meaningful for RSA
                if client.forwarded {
                    log("refusing sign request from forwarded connection via \(client.requester.full)")
                    return Self.failure
                }
                return try sign(blob: blob, data: data, client: client)
            case Msg.extension:
                return try handleExtension(&r, client: client)
            case let t:
                debug("unsupported request type \(t)")
                return Self.failure
            }
        } catch {
            log("error: \(error) (\(client.requester.full))")
            return Self.failure
        }
    }

    static var failure: Data { Data([Msg.failure]) }
    static var success: Data { Data([Msg.success]) }

    private func identities(_ keys: [TokenKey]) -> Data {
        var w = SSHWriter()
        w.u8(Msg.identitiesAnswer)
        w.u32(UInt32(keys.count))
        for k in keys {
            w.string(k.blob)
            w.string(k.label)
        }
        return w.data
    }

    /// Only `session-bind@openssh.com` (OpenSSH PROTOCOL.agent), sent by ssh 8.9+ on each agent
    /// connection. When ssh forwards the agent it binds the forwarded connection with
    /// `is_forwarding` set; such connections are refused keys and signatures.
    private func handleExtension(_ r: inout SSHReader, client: AgentClient) throws -> Data {
        guard try r.text() == "session-bind@openssh.com" else { return Self.failure }
        _ = try r.string() // server host key
        _ = try r.string() // session identifier
        _ = try r.string() // host key signature over the session identifier
        let forwarding = try r.u8() != 0
        guard r.remaining == 0 else { throw WireError.truncated }
        if forwarding && !client.forwarded {
            client.forwarded = true
            log("connection is a forwarded agent session; keys will be hidden (\(client.requester.full))")
        }
        return Self.success
    }

    private func sign(blob: Data, data: Data, client: AgentClient) throws -> Data {
        let what: SignedData
        do {
            what = try SignedData(data, keyBlob: blob)
        } catch {
            log("refusing to sign: \(error) (\(client.requester.full))")
            return Self.failure
        }

        signLock.lock()
        defer { signLock.unlock() }

        // A fresh, single-use context per signature: a long-running process would otherwise keep
        // the token authenticated after the first Touch ID approval and never prompt again.
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        defer { context.invalidate() }
        guard let key = try loadKeys(context).first(where: { $0.blob == blob }) else {
            log("sign request for unknown key (\(client.requester.full))")
            return Self.failure
        }
        context.localizedReason = "\(what.summary) with SSH key \"\(key.label)\" for \(client.requester.short)"
        log("\(what.summary) with \(key.label) (\(key.curve.keyType)) for \(client.requester.full)")
        let sig = try key.sign(data)
        var w = SSHWriter()
        w.u8(Msg.signResponse)
        w.string(sig)
        return w.data
    }
}
