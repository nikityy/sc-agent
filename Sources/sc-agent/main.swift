import Darwin
import Foundation
import SCAgentCore

let usage = """
usage: sc-agent [run] [-a socket] [-t token-prefix] [-v]
       sc-agent list [-t token-prefix]

Serves keys from CryptoTokenKit tokens (e.g. made with
`sc_auth create-ctk-identity -k p-384 -t bio -l ssh`) over the SSH agent protocol.
Supported: ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521.

  run     run the agent in the foreground (default)
  list    print public keys in authorized_keys format

  -a PATH   socket path (default: ~/.sc-agent/agent.sock)
  -t PREFIX only use tokens whose ID starts with PREFIX (e.g. com.apple.ctkcard)
  -v        also log routine requests (signatures and refusals are always logged)
"""

func fail(_ msg: String) -> Never {
    FileHandle.standardError.write(Data("sc-agent: \(msg)\n".utf8))
    exit(1)
}

var args = Array(CommandLine.arguments.dropFirst())
var command = "run"
if let first = args.first, !first.hasPrefix("-") {
    command = first
    args.removeFirst()
}

var socketPath = NSHomeDirectory() + "/.sc-agent/agent.sock"
var tokenPrefix: String?
var verbose = false

while !args.isEmpty {
    let a = args.removeFirst()
    switch a {
    case "-a":
        guard !args.isEmpty else { fail("-a needs a path") }
        socketPath = (args.removeFirst() as NSString).expandingTildeInPath
    case "-t":
        guard !args.isEmpty else { fail("-t needs a token prefix") }
        tokenPrefix = args.removeFirst()
    case "-v":
        verbose = true
    case "-h", "--help":
        print(usage)
        exit(0)
    default:
        fail("unknown option \(a)\n\n\(usage)")
    }
}

let stamp = ISO8601DateFormatter()
let log: (String) -> Void = { msg in
    FileHandle.standardError.write(Data("\(stamp.string(from: Date())) sc-agent: \(msg)\n".utf8))
}
let debug: (String) -> Void = { msg in if verbose { log(msg) } }
let loader: Agent.KeyLoader = { try KeyStore.load(tokenPrefix: tokenPrefix, authContext: $0, warn: log) }

switch command {
case "list":
    do {
        let keys = try loader(nil)
        if keys.isEmpty { fail("no EC keys found in any CryptoTokenKit token") }
        for k in keys { print(k.authorizedKeysLine) }
    } catch {
        fail("\(error)")
    }

case "run":
    let server = Server(path: socketPath, agent: Agent(loadKeys: loader, log: log, debug: debug), log: log)
    do { try server.listen() } catch { fail("\(error)") }

    var sources: [DispatchSourceSignal] = []
    for sig in [SIGINT, SIGTERM, SIGHUP] {
        signal(sig, SIG_IGN)
        let src = DispatchSource.makeSignalSource(signal: sig, queue: .global())
        src.setEventHandler {
            server.cleanup()
            exit(0)
        }
        src.resume()
        sources.append(src)
    }
    signal(SIGPIPE, SIG_IGN)

    log("listening on \(socketPath)")
    print("SSH_AUTH_SOCK=\(shellQuote(socketPath)); export SSH_AUTH_SOCK;")
    fflush(stdout)
    server.serve()

default:
    fail("unknown command \(command)\n\n\(usage)")
}
