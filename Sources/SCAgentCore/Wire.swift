import Foundation

public enum WireError: Error, CustomStringConvertible {
    case truncated
    case badDER

    public var description: String {
        switch self {
        case .truncated: return "truncated message"
        case .badDER: return "malformed DER signature"
        }
    }
}

/// Reader for the SSH wire encoding (RFC 4251 §5).
public struct SSHReader {
    private let bytes: [UInt8]
    private var pos = 0

    public init(_ data: Data) { bytes = [UInt8](data) }

    public var remaining: Int { bytes.count - pos }

    public mutating func u8() throws -> UInt8 {
        guard remaining >= 1 else { throw WireError.truncated }
        defer { pos += 1 }
        return bytes[pos]
    }

    public mutating func u32() throws -> UInt32 {
        guard remaining >= 4 else { throw WireError.truncated }
        var v: UInt32 = 0
        for _ in 0..<4 {
            v = v << 8 | UInt32(bytes[pos])
            pos += 1
        }
        return v
    }

    public mutating func string() throws -> Data {
        let n = Int(try u32())
        guard remaining >= n else { throw WireError.truncated }
        defer { pos += n }
        return Data(bytes[pos..<pos + n])
    }

    /// A string decoded as UTF-8 (invalid sequences become U+FFFD).
    public mutating func text() throws -> String {
        String(decoding: try string(), as: UTF8.self)
    }
}

/// Writer for the SSH wire encoding (RFC 4251 §5).
public struct SSHWriter {
    public private(set) var data = Data()

    public init() {}

    public mutating func u8(_ v: UInt8) { data.append(v) }

    public mutating func u32(_ v: UInt32) {
        data.append(contentsOf: [UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff),
                                 UInt8(v >> 8 & 0xff), UInt8(v & 0xff)])
    }

    public mutating func string(_ d: Data) {
        u32(UInt32(d.count))
        data.append(d)
    }

    public mutating func string(_ s: String) { string(Data(s.utf8)) }

    /// Encodes an unsigned big-endian integer as an SSH mpint.
    public mutating func mpint(unsigned d: Data) {
        var b = Array(d.drop(while: { $0 == 0 }))
        if let first = b.first, first & 0x80 != 0 { b.insert(0, at: 0) }
        string(Data(b))
    }
}

/// Splits a DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` into r and s.
public func ecdsaDERToRS(_ der: Data) throws -> (r: Data, s: Data) {
    var outer = DERReader([UInt8](der))
    let seq = try outer.read(tag: 0x30)
    guard outer.atEnd else { throw WireError.badDER }
    var inner = DERReader(seq)
    let r = try inner.read(tag: 0x02)
    let s = try inner.read(tag: 0x02)
    guard inner.atEnd else { throw WireError.badDER }
    return (Data(r), Data(s))
}

private struct DERReader {
    let bytes: [UInt8]
    var pos = 0

    init(_ bytes: [UInt8]) { self.bytes = bytes }

    var atEnd: Bool { pos == bytes.count }

    mutating func read(tag: UInt8) throws -> [UInt8] {
        guard pos + 2 <= bytes.count, bytes[pos] == tag else { throw WireError.badDER }
        pos += 1
        var len = Int(bytes[pos])
        pos += 1
        if len & 0x80 != 0 {
            let n = len & 0x7f
            guard (1...2).contains(n), pos + n <= bytes.count else { throw WireError.badDER }
            len = 0
            for _ in 0..<n {
                len = len << 8 | Int(bytes[pos])
                pos += 1
            }
        }
        guard pos + len <= bytes.count else { throw WireError.badDER }
        defer { pos += len }
        return Array(bytes[pos..<pos + len])
    }
}
