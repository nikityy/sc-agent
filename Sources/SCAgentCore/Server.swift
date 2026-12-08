import Darwin
import Foundation

public struct ServerError: Error, CustomStringConvertible {
    public let description: String
    /// An error from a failed system call: appends `strerror(errno)`.
    init(_ what: String) { description = "\(what): \(String(cString: strerror(errno)))" }
    init(message: String) { description = message }
}

/// Unix-domain socket server speaking the SSH agent framing (uint32 length + payload).
public final class Server {
    private static let maxMessage = 256 * 1024
    /// Connections served at once. Others are closed right away so that idle connections can't
    /// tie up every worker thread.
    private static let maxClients = 32
    /// A client idle this long between requests is disconnected.
    private static let idleTimeout = timeval(tv_sec: 120, tv_usec: 0)
    private static let writeTimeout = timeval(tv_sec: 10, tv_usec: 0)

    private let path: String
    private let agent: Agent
    private let log: (String) -> Void
    private let queue = DispatchQueue(label: "sc-agent.clients", attributes: .concurrent)
    private var listenFD: Int32 = -1
    /// Device and inode of the socket this server created, so cleanup never removes another one.
    private var socketID: (dev: dev_t, ino: ino_t)?

    private let lock = NSLock()
    private var clients = 0
    private var lastBusyLog = Date.distantPast

    public init(path: String, agent: Agent, log: @escaping (String) -> Void = { _ in }) {
        self.path = path
        self.agent = agent
        self.log = log
    }

    public func listen() throws {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard path.utf8.count < maxLen else {
            throw ServerError(message: "socket path too long (max \(maxLen - 1) bytes)")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.copyBytes(from: path.utf8)
            buf[path.utf8.count] = 0
        }

        let dir = (path as NSString).deletingLastPathComponent
        if !FileManager.default.fileExists(atPath: dir) {
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        try Self.checkDirectory(dir)
        try removeStaleSocket(addr)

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
        var st = stat()
        if lstat(path, &st) == 0 { socketID = (st.st_dev, st.st_ino) }
        guard Darwin.listen(listenFD, 16) == 0 else { throw ServerError("listen") }
    }

    /// The socket's directory must belong to this user and not be writable by others, or someone
    /// else could replace the socket with their own.
    static func checkDirectory(_ dir: String) throws {
        var st = stat()
        guard stat(dir, &st) == 0 else { throw ServerError("stat \(dir)") }
        guard st.st_mode & S_IFMT == S_IFDIR else { throw ServerError(message: "\(dir) is not a directory") }
        guard st.st_uid == getuid() else {
            throw ServerError(message: "\(dir) is not owned by you; pick another socket path with -a")
        }
        guard st.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
            throw ServerError(message: "\(dir) is writable by other users; run chmod go-w on it")
        }
    }

    /// Removes a socket left by an agent that is gone. Refuses to touch anything that is not a
    /// socket, or a socket another agent still answers on.
    private func removeStaleSocket(_ addr: sockaddr_un) throws {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            if errno == ENOENT { return }
            throw ServerError("stat \(path)")
        }
        guard st.st_mode & S_IFMT == S_IFSOCK else {
            throw ServerError(message: "\(path) exists and is not a socket; refusing to replace it")
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ServerError("socket") }
        defer { close(fd) }
        var a = addr
        let live = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0
            }
        }
        if live { throw ServerError(message: "another agent is already listening on \(path)") }
        guard unlink(path) == 0 else { throw ServerError("remove stale socket \(path)") }
    }

    /// Accepts connections forever.
    public func serve() -> Never {
        var backoff: useconds_t = 0
        while true {
            let fd = accept(listenFD, nil, nil)
            if fd < 0 {
                if errno == EINTR || errno == ECONNABORTED { continue }
                // e.g. EMFILE: wait instead of spinning, and log once per streak of errors.
                if backoff == 0 { log("accept: \(String(cString: strerror(errno)))") }
                backoff = min(max(backoff * 2, 10_000), 1_000_000)
                usleep(backoff)
                continue
            }
            backoff = 0

            var uid = uid_t(0), gid = gid_t(0)
            guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else {
                log("rejecting connection from uid \(uid)")
                close(fd)
                continue
            }
            guard reserveClient() else {
                close(fd)
                continue
            }
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            var rcv = Self.idleTimeout, snd = Self.writeTimeout
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, socklen_t(MemoryLayout<timeval>.size))
            let client = AgentClient(requester: Requester.peer(of: fd))
            queue.async { [self] in
                handleClient(fd, client)
                close(fd)
                releaseClient()
            }
        }
    }

    private func reserveClient() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard clients < Self.maxClients else {
            if Date().timeIntervalSince(lastBusyLog) > 10 {
                lastBusyLog = Date()
                log("too many connections (\(Self.maxClients)); closing new ones")
            }
            return false
        }
        clients += 1
        return true
    }

    private func releaseClient() {
        lock.lock()
        clients -= 1
        lock.unlock()
    }

    /// Removes the socket, if it is still the one this server created.
    public func cleanup() {
        guard let id = socketID else { return }
        var st = stat()
        if lstat(path, &st) == 0, st.st_dev == id.dev, st.st_ino == id.ino { unlink(path) }
    }

    private func handleClient(_ fd: Int32, _ client: AgentClient) {
        while let header = readExactly(fd, 4) {
            let len = header.reduce(0) { $0 << 8 | Int($1) }
            guard len > 0, len <= Self.maxMessage, let body = readExactly(fd, len) else { return }
            let reply = agent.handle(body, client: client)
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
            if r <= 0 { return nil } // includes EAGAIN from the idle timeout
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
