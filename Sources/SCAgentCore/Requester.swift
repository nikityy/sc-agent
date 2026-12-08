import Darwin
import Foundation

/// The process on the other end of an agent connection, with a few of its ancestors.
/// The connecting process is nearly always `ssh` or `ssh-keygen`; its parents show who started it.
public struct Requester: Sendable {
    /// Executable names, e.g. `ssh ← git ← zsh ← Terminal`. Used in prompts.
    public let short: String
    /// Executable paths with PIDs. Used in the log.
    public let full: String

    public init(short: String, full: String) {
        self.short = short
        self.full = full
    }

    public static let unknown = Requester(short: "unknown process", full: "unknown process")

    static let parents = 3
    private static let pathMax = 4096

    /// Identifies the peer of a connected Unix socket by its audit token which, unlike a PID,
    /// cannot be recycled by another process between the connection and this lookup.
    public static func peer(of fd: Int32) -> Requester {
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else { return .unknown }
        let pid = pid_t(bitPattern: token.val.5) // audit_token_to_pid(), without linking libbsm
        var buf = [CChar](repeating: 0, count: pathMax)
        guard proc_pidpath_audittoken(&token, &buf, UInt32(buf.count)) > 0 else { return .unknown }
        return chain(from: (pid, String(cString: buf)))
    }

    /// Same, from a PID. Not race-free: use for the current process and tests only.
    public static func process(_ pid: pid_t) -> Requester {
        guard let p = path(of: pid) else { return .unknown }
        return chain(from: (pid, p))
    }

    private static func chain(from start: (pid: pid_t, path: String)) -> Requester {
        var procs = [start]
        var pid = start.pid
        for _ in 0..<parents {
            guard pid > 1, let ppid = parent(of: pid), ppid > 0, let p = path(of: ppid) else { break }
            procs.append((ppid, p))
            pid = ppid
        }
        let short = procs
            .map { displaySafe(($0.path as NSString).lastPathComponent, maxLength: 32) }
            .joined(separator: " ← ")
        let full = procs
            .map { "\(displaySafe($0.path, maxLength: 512))[\($0.pid)]" }
            .joined(separator: " ← ")
        return Requester(short: short, full: full)
    }

    private static func path(of pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: pathMax)
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return nil }
        return String(cString: buf)
    }

    private static func parent(of pid: pid_t) -> pid_t? {
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size else { return nil }
        return pid_t(bitPattern: info.pbsi_ppid)
    }
}
