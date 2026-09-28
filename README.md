# secretum

**A terminal diary that keeps your secrets, even from someone reading its source code.**

Write what is on your mind, press `Ctrl+S`, close it. Nothing you write is ever stored in plain
text. Writing needs no password; reading does.

> *Secretum* is Latin for "secret", and the title of the book Petrarch wrote only for himself.

> [!WARNING]
> secretum is pre-alpha and has **not** had an independent security review. The file format may
> still change before 1.0 (with a migration path).

## How it works

- Every vault has an X25519 key pair. Entries are **sealed** to the public key with HPKE
  (RFC 9180), so writing needs no password.
- The secret key is stored only encrypted with a key derived from your password
  (Argon2id, calibrated to ~0.75 s on your machine). Reading needs the password.
- After you unlock, a short **read session** (default 5 minutes, 2 minutes idle) lets you browse
  days; then the diary locks itself and wipes the screen. `F12` locks immediately.
- The source code, the file format, and your vault files can all be public: without the
  password, the content is unreadable. Security comes from the key, not from secrecy of the code.

Also: 24-word recovery phrase, instant password change (entries are not re-encrypted), padding
against length leaks, entries bound to their day, public-key pinning against a swapped key,
optional **hidden mode** (dates are encrypted too), optional **strict mode** (password to write,
entries are signed), one file per entry so Syncthing / iCloud / git never conflict.

### What it protects against, and what it does not

| | |
|---|---|
| ✅ Stolen laptop, leaked backup, compromised cloud sync | Content is unreadable without the password |
| ✅ Someone using your unlocked computer for a few minutes | Content is unreadable (in hidden mode, dates too) |
| ✅ Someone reading the source code | Changes nothing |
| ❌ Malware or a keylogger on your machine | Out of scope for any local app |
| ❌ A weak password | Refused at setup |
| ❌ Losing both your password **and** your recovery words | Your diary is gone. Nobody can recover it |

## Install

Requires Rust 1.89+.

```sh
cargo install --git https://github.com/alitalhq/secretum secretum
```

## Use

```sh
secretum init              # create a vault: password + 24 recovery words
secretum                   # open today's page
secretum read yesterday    # read a day (asks for the password)
secretum list              # days you have written, and your streak
secretum passwd            # change the password
secretum recover           # new password from the recovery words
secretum verify            # check every file's structure without the password
```

In the editor: `Ctrl+S` seal · `Ctrl+T` calendar · `Ctrl+R` read today · `Ctrl+P` mood ·
`F1` help · `F12` lock · `Ctrl+Q` quit.

Preferences live in `config.toml` next to `pins.toml` (`secretum --help` shows the paths):

```toml
[journal]
day_starts_at = "04:00"      # writing at 02:00 still counts as yesterday

[security]
unlock_policy = "session"    # or "per_entry": ask for the password for every day
session_minutes = 5          # 1-15, activity does not extend it
idle_minutes = 2
```

## Development

```sh
cargo test                   # crypto, format, CLI end-to-end, and TUI state machine
cargo clippy --all-targets
```

| Crate | Role |
|---|---|
| `crates/secretum-core` | Crypto, file format, storage, vault lifecycle, sessions. `unsafe` is forbidden. |
| `crates/secretum-tui` | ratatui interface: today, calendar, reader, password prompt |
| `crates/secretum` | The `secretum` binary: CLI commands and TUI launch |

Work happens through issues and pull requests; `main` is never pushed to directly.
Security problems: see [SECURITY.md](SECURITY.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
