import Darwin
import Foundation

public struct ServerError: Error, CustomStringConvertible {
    public let description: String
    init(_ what: String) { description = "\(what): \(String(cString: strerror(errno)))" }
}

/// Unix-domain socket server speaking the SSH agent framing (uint32 length + payload).
public final class Server {
    private static let maxMessage = 256 * 1024

    private let path: String
    private let agent: Agent
    private let log: (String) -> Void
    private let queue = DispatchQueue(label: "sc-agent.clients", attributes: .concurrent)
    private var listenFD: Int32 = -1

    public init(path: String, agent: Agent, log: @escaping (String) -> Void = { _ in }) {
        self.path = path
        self.agent = agent
        self.log = log
    }

    public func listen() throws {
        let dir = (path as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        unlink(path)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard path.utf8.count < maxLen else {
            throw ServerError("socket path too long (max \(maxLen - 1) bytes)")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.copyBytes(from: path.utf8)
            buf[path.utf8.count] = 0
        }

        listenFD = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFD >= 0 else { throw ServerError("socket") }

        let oldMask = umask(0o177)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        umask(oldMask)
        guard rc == 0 else { throw ServerError("bind \(path)") }
        guard Darwin.listen(listenFD, 16) == 0 else { throw ServerError("listen") }
    }

    /// Accepts connections forever.
    public func serve() -> Never {
        while true {
            let fd = accept(listenFD, nil, nil)
            if fd < 0 {
                if errno == EINTR { continue }
                log("accept: \(String(cString: strerror(errno)))")
                continue
            }
            var uid = uid_t(0), gid = gid_t(0)
            guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else {
                log("rejecting connection from uid \(uid)")
                close(fd)
                continue
            }
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            queue.async { [self] in
                handleClient(fd)
                close(fd)
            }
        }
    }

    public func cleanup() { unlink(path) }

    private func handleClient(_ fd: Int32) {
        while let header = readExactly(fd, 4) {
            let len = header.reduce(0) { $0 << 8 | Int($1) }
            guard len > 0, len <= Self.maxMessage, let body = readExactly(fd, len) else { return }
            let reply = agent.handle(body)
            var w = SSHWriter()
            w.string(reply)
            guard writeAll(fd, w.data) else { return }
        }
    }

    private func readExactly(_ fd: Int32, _ n: Int) -> Data? {
        var buf = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, n - got) }
            if r < 0 && errno == EINTR { continue }
            if r <= 0 { return nil }
            got += r
        }
        return Data(buf)
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let w = write(fd, raw.baseAddress! + off, raw.count - off)
                if w < 0 && errno == EINTR { continue }
                if w <= 0 { return false }
                off += w
            }
            return true
        }
    }
}
