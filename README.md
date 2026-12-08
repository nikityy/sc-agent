# sc-agent

An SSH agent for macOS that serves keys from CryptoTokenKit tokens, including identities
created with `sc_auth create-ctk-identity`. Private keys never leave the token; each signature
goes through `SecKeyCreateSignature`, so bio-protected keys prompt for Touch ID.

Supported key types: `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`
(`sc_auth` key types `p-256`, `p-384`, `p-521`, `p-256-ne`, `p-384-ne`). The hash follows
RFC 5656: SHA-256, SHA-384 or SHA-512 by curve.

## Quick start

```sh
# 1. Create a P-384 identity that requires Touch ID for each use
sc_auth create-ctk-identity -l ssh-p384 -k p-384 -t bio -N "$(whoami)"

# 2. Build and print the public key for authorized_keys / GitHub
swift build -c release
.build/release/sc-agent list

# 3. Run the agent (foreground) and use it
.build/release/sc-agent -v &
export SSH_AUTH_SOCK=~/.sc-agent/agent.sock
ssh-add -l
ssh user@host
```

## Install as a login agent

```sh
make install          # binary -> ~/.local/bin, LaunchAgent local.sc-agent
make uninstall
```

Then in `~/.ssh/config`:

```
Host *
    IdentityAgent ~/.sc-agent/agent.sock
```

Logs go to `~/Library/Logs/sc-agent.log`.

## Usage

```
sc-agent [run] [-a socket] [-t token-prefix] [-v]
sc-agent list [-t token-prefix]
```

- `-a` sets the socket path (default `~/.sc-agent/agent.sock`, directory mode 0700, socket 0600).
- `-t` keeps only tokens whose ID starts with the prefix. `sc_auth` identities live in
  `com.apple.ctkcard`; without `-t`, keys from any inserted PIV card (e.g. a YubiKey) are
  served too.
- Keys are re-read from the keychain on every request, so new or deleted identities show up
  without a restart.

## Notes

- Only listing identities and signing are supported. `ssh-add` add/remove/lock requests get
  `SSH_AGENT_FAILURE`, since keys are managed with `sc_auth`.
- The agent accepts connections only from processes running as the same uid.
- `sc_auth list-ctk-identities` prints the SHA-1 of the public point in its "Public Key Hash"
  column. This is not the OpenSSH fingerprint; use `ssh-add -l` or `sc-agent list | ssh-keygen -lf -`.
