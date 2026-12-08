import Foundation
import LocalAuthentication
import Security

public enum Curve: CaseIterable {
    case p256, p384, p521

    /// Infers the curve from the length of an uncompressed X9.63 point (0x04 || X || Y).
    public init?(pointLength: Int) {
        switch pointLength {
        case 65: self = .p256
        case 97: self = .p384
        case 133: self = .p521
        default: return nil
        }
    }

    public var curveName: String {
        switch self {
        case .p256: return "nistp256"
        case .p384: return "nistp384"
        case .p521: return "nistp521"
        }
    }

    public var keyType: String { "ecdsa-sha2-" + curveName }

    /// RFC 5656 §6.2.1: hash is chosen by curve size.
    public var algorithm: SecKeyAlgorithm {
        switch self {
        case .p256: return .ecdsaSignatureMessageX962SHA256
        case .p384: return .ecdsaSignatureMessageX962SHA384
        case .p521: return .ecdsaSignatureMessageX962SHA512
        }
    }
}

public struct KeyError: Error, CustomStringConvertible {
    public let description: String
    init(_ d: String) { description = d }
    init(_ err: Unmanaged<CFError>?, _ what: String) {
        if let e = err?.takeRetainedValue() {
            description = "\(what): \(CFErrorCopyDescription(e) as String? ?? "unknown error")"
        } else {
            description = what
        }
    }
}

/// An EC private key living in a CryptoTokenKit token (e.g. one made by `sc_auth create-ctk-identity`).
public struct TokenKey {
    public let privateKey: SecKey
    public let curve: Curve
    /// SSH public key blob (RFC 5656 §3.1).
    public let blob: Data
    public let label: String
    public let tokenID: String

    public var authorizedKeysLine: String {
        "\(curve.keyType) \(blob.base64EncodedString()) \(label)"
    }

    /// Returns an SSH signature blob (RFC 5656 §3.1.2). May show a Touch ID / PIN prompt.
    public func sign(_ data: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(privateKey, curve.algorithm, data as CFData, &err) as Data? else {
            throw KeyError(err, "signing failed")
        }
        return try Self.sshSignature(curve: curve, der: der)
    }

    public static func sshSignature(curve: Curve, der: Data) throws -> Data {
        let (r, s) = try ecdsaDERToRS(der)
        var inner = SSHWriter()
        inner.mpint(unsigned: r)
        inner.mpint(unsigned: s)
        var w = SSHWriter()
        w.string(curve.keyType)
        w.string(inner.data)
        return w.data
    }

    public static func publicBlob(curve: Curve, point: Data) -> Data {
        var w = SSHWriter()
        w.string(curve.keyType)
        w.string(curve.curveName)
        w.string(point)
        return w.data
    }
}

public enum KeyStore {
    /// Lists EC private keys exposed by CryptoTokenKit tokens.
    /// - Parameter tokenPrefix: if set, only tokens whose ID starts with it (e.g. `com.apple.ctkcard`).
    /// - Parameter authContext: authentication context the returned keys are bound to. Pass a fresh
    ///   one per signature so CryptoTokenKit cannot reuse an earlier Touch ID approval.
    public static func load(tokenPrefix: String? = nil, authContext: LAContext? = nil) throws -> [TokenKey] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassKey,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrAccessGroup: kSecAttrAccessGroupToken,
            kSecReturnRef: true,
            kSecReturnAttributes: true,
            kSecMatchLimit: kSecMatchLimitAll,
        ]
        if let ctx = authContext { query[kSecUseAuthenticationContext] = ctx }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[CFString: Any]] else {
            let msg = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
            throw KeyError("keychain query failed: \(msg)")
        }

        var keys: [TokenKey] = []
        var seen = Set<Data>()
        for item in items {
            guard let ref = item[kSecValueRef] else { continue }
            let priv = ref as! SecKey
            let tokenID = item[kSecAttrTokenID] as? String ?? ""
            if let prefix = tokenPrefix, !tokenID.hasPrefix(prefix) { continue }
            guard let pub = SecKeyCopyPublicKey(priv),
                  let point = SecKeyCopyExternalRepresentation(pub, nil) as Data?,
                  let curve = Curve(pointLength: point.count) else { continue }
            let blob = TokenKey.publicBlob(curve: curve, point: point)
            guard seen.insert(blob).inserted else { continue }
            let label = (item[kSecAttrLabel] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? tokenID
            keys.append(TokenKey(privateKey: priv, curve: curve, blob: blob,
                                 label: label.replacingOccurrences(of: " ", with: "_"),
                                 tokenID: tokenID))
        }
        return keys
    }
}
