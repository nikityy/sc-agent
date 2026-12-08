import Foundation

public struct RejectedData: Error, CustomStringConvertible {
    public let description: String
    init(_ d: String) { description = d }
}

/// The data of a sign request, checked to be something an SSH agent should sign.
///
/// Token keys (PIV cards, `sc_auth` identities) may also be used for TLS client auth, S/MIME or
/// document signing. Signing arbitrary data would let any client of the agent, or a server it is
/// forwarded to, obtain signatures for those protocols. Only the two OpenSSH formats are accepted.
public enum SignedData: Equatable {
    /// SSH public key user authentication (RFC 4252 §7), including OpenSSH's
    /// `publickey-hostbound-v00@openssh.com` variant.
    case userAuth(user: String)
    /// An OpenSSH SSHSIG signature (PROTOCOL.sshsig): `ssh-keygen -Y sign`, git commit signing.
    case sshsig(namespace: String)

    static let userAuthRequest: UInt8 = 50
    static let sshsigMagic = Data("SSHSIG".utf8)

    /// - Parameter keyBlob: the SSH public key blob of the key asked to sign. User authentication
    ///   data must name this exact key.
    public init(_ data: Data, keyBlob: Data) throws {
        if data.starts(with: Self.sshsigMagic) {
            self = try Self.parseSSHSIG(data.dropFirst(Self.sshsigMagic.count))
        } else {
            self = try Self.parseUserAuth(data, keyBlob: keyBlob)
        }
    }

    /// Phrase used in prompts and logs, e.g. `sign in as git`.
    public var summary: String {
        switch self {
        case .userAuth(let user): return "sign in as \(displaySafe(user, maxLength: 32))"
        case .sshsig(let ns): return "sign \"\(displaySafe(ns, maxLength: 32))\" data"
        }
    }

    private static func parseUserAuth(_ data: Data, keyBlob: Data) throws -> SignedData {
        var r = SSHReader(data)
        do {
            let sessionID = try r.string()
            guard (1...64).contains(sessionID.count) else { throw RejectedData("bad session id length") }
            guard try r.u8() == userAuthRequest else { throw RejectedData("not an SSH user auth request") }
            let user = try r.text()
            guard try r.text() == "ssh-connection" else { throw RejectedData("unexpected service") }
            let method = try r.text()
            let hostbound = method == "publickey-hostbound-v00@openssh.com"
            guard method == "publickey" || hostbound else { throw RejectedData("unexpected auth method") }
            guard try r.u8() != 0 else { throw RejectedData("user auth request without signature") }
            var kb = SSHReader(keyBlob)
            guard try r.string() == kb.string() else { throw RejectedData("algorithm does not match key") }
            guard try r.string() == keyBlob else { throw RejectedData("public key does not match key") }
            if hostbound { guard try !r.string().isEmpty else { throw RejectedData("empty host key") } }
            guard r.remaining == 0 else { throw RejectedData("trailing data after user auth request") }
            return .userAuth(user: user)
        } catch is WireError {
            throw RejectedData("neither an SSH user auth request nor SSHSIG data")
        }
    }

    private static func parseSSHSIG(_ data: Data) throws -> SignedData {
        var r = SSHReader(data)
        do {
            let namespace = try r.text()
            guard !namespace.isEmpty else { throw RejectedData("SSHSIG without namespace") }
            _ = try r.string() // reserved
            let hashAlg = try r.text()
            let hash = try r.string()
            guard (hashAlg == "sha256" && hash.count == 32) || (hashAlg == "sha512" && hash.count == 64) else {
                throw RejectedData("SSHSIG with unsupported hash")
            }
            guard r.remaining == 0 else { throw RejectedData("trailing data after SSHSIG") }
            return .sshsig(namespace: namespace)
        } catch is WireError {
            throw RejectedData("malformed SSHSIG data")
        }
    }
}
