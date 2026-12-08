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

Logs go to `~/Library/Logs/sc-agent.log` (mode 0600). Every signature and refusal is logged
with the requesting process and its parents; `-v` adds routine events such as key listings.

## Usage

```
sc-agent [run] [-a socket] [-t token-prefix] [-v]
sc-agent list [-t token-prefix]
```

- `-a` sets the socket path (default `~/.sc-agent/agent.sock`, socket 0600). Its directory must
  be owned by you and not writable by others. The agent refuses to replace a file that is not a
  socket, or a socket another agent still answers on.
- `-t` keeps only tokens whose ID starts with the prefix. By default every EC key of every
  token is served: `sc_auth` identities (`com.apple.ctkcard`) and any inserted PIV card, such as
  a YubiKey (`security list-smartcards` shows token IDs).
- Keys are re-read from the keychain on every request, so new or deleted identities show up
  without a restart.

## Security

- **Only SSH data is signed:** SSH public key authentication requests for the exact key asked
  for, and SSHSIG data (`ssh-keygen -Y sign`, git commit signing). Anything else is refused, so
  the agent can't be used to sign TLS handshakes, S/MIME or documents with a PIV card's keys.
- **Agent forwarding is refused.** ssh 8.9+ tells the agent when a connection is a forwarded
  one (`session-bind@openssh.com`); such connections see no keys and get no signatures. Older
  ssh clients don't say so, so don't enable `ForwardAgent` for this socket with them.
- **Prompts name the requester,** e.g. `sign in as git with SSH key "github" for ssh ← zsh ←
  Terminal`. Only one signature runs at a time, so prompts don't stack up.
- **Silent keys:** keys that need no Touch ID, PIN or touch sign for any process running as you.
  For YubiKey PIV keys use `ykman piv keys generate --touch-policy ALWAYS ...`; macOS usually
  caches the PIN after first use.
- **Untrusted cards:** labels are stripped of control and formatting characters, and a public
  key offered by more than one token is ignored (a card could claim someone else's key).
- Connections are accepted only from processes running as the same uid, at most 32 at a time,
  and idle ones are closed after 2 minutes.

## Notes

- Only listing identities, signing and `session-bind@openssh.com` are supported. `ssh-add`
  add/remove/lock requests get `SSH_AGENT_FAILURE`, since keys are managed with `sc_auth`.
- `sc_auth list-ctk-identities` prints the SHA-1 of the public point in its "Public Key Hash"
  column. This is not the OpenSSH fingerprint; use `ssh-add -l` or `sc-agent list | ssh-keygen -lf -`.
