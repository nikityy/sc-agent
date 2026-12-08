# sc-agent

An SSH agent for macOS that signs with keys stored in smartcard tokens: `sc_auth` identities
(Touch ID) and PIV cards such as a YubiKey. Private keys never leave the token.

**Supports:** ECDSA P-256, P-384 and P-521 keys; SSH login and SSH signing (e.g. git commits).
**Does not support:** RSA or Ed25519 keys, FIDO2 `-sk` keys, `ssh-add` adding or removing keys,
agent forwarding (refused).

## Build

Requires macOS 13+ and Xcode or the Swift toolchain.

```sh
make build   # → .build/release/sc-agent ("Build complete!")
make test    # optional: runs the unit tests
```

## Use

```sh
# Create a key that asks for Touch ID on every use (skip if you use a YubiKey)
sc_auth create-ctk-identity -l ssh -k p-384 -t bio -N "$(whoami)"

# Print public keys for authorized_keys or GitHub
.build/release/sc-agent list

# Install as a login agent: binary in ~/.local/bin, socket ~/.sc-agent/agent.sock
make install
```

Then add to `~/.ssh/config`:

```
Host *
    IdentityAgent ~/.sc-agent/agent.sock
```

`ssh-add -l` (with `SSH_AUTH_SOCK=~/.sc-agent/agent.sock`) should list your keys, and each
`ssh` login shows a Touch ID prompt naming the program that asked. Logs:
`~/Library/Logs/sc-agent.log`. Remove with `make uninstall`.

Run `sc-agent --help` for options, such as `-t` to use only some tokens.
