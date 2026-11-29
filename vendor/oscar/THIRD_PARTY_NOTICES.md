# Third-party notices

Oscar's own code is licensed under the MIT License (see `LICENSE`). This file
lists material from other projects that is included in this repository or in
the `oscar` binary, with the notices their licenses require.

## Bundled skills

Several skills in `skills/` are adapted from the bundled skills of
**Hermes Agent** (https://github.com/NousResearch/hermes-agent), rewritten for
Oscar's tools and in Oscar's words:

`architecture-diagram`, `ascii-video`, `humanizer`, `infographic`,
`manim-video`, `p5js`, `popular-web-designs`, `songwriting-and-ai-music`,
`visual-design`, `sdlc-review`, `email-inbox-triage`, `youtube-content`,
`obsidian`, `document-to-action-items`, `maps`, `meeting-action-items`,
`microsoft-office`, `pdf`, `product-price-monitor`, `weekly-review-planning`,
`arxiv`, `competitor-news-monitor`, `grounded-citations`,
`codebase-inspection`, `github`, `requesting-code-review`, `simplify-code`,
`spike`, `systematic-debugging`, `test-driven-development`,
`blocked-page-recovery`, `claude-code`, `codex`, `himalaya`,
`google-workspace`, `xurl`, `dogfood`.

> MIT License
>
> Copyright (c) 2025 Nous Research

Those skills in turn credit the following authors and projects, all under the
MIT License:

| Skill | Original author or source |
|---|---|
| `systematic-debugging`, `test-driven-development` | obra/superpowers |
| `requesting-code-review` | obra/superpowers; MorAlekss |
| `spike` | gsd-build/get-shit-done — Copyright (c) 2025 Lex Christopherson |
| `sdlc-review` | Jakub Wolniewicz (@frizikk) |
| `github`, `competitor-news-monitor`, `document-to-action-items`, `meeting-action-items`, `product-price-monitor`, `weekly-review-planning`, `email-inbox-triage` | Ben Barclay (benbarclay) |
| `grounded-citations`, `obsidian`, `youtube-content`, `songwriting-and-ai-music`, `claude-code`, `dogfood` | Teknium (teknium1) |
| `maps` | Mibayy |
| `humanizer` | Siqi Chen (github.com/blader/humanizer) — Copyright (c) 2025 Siqi Chen |
| `infographic` | 宝玉 / JimLiu (baoyu-skills) |
| `popular-web-designs` | Teknium (teknium1); design tokens condensed from VoltAgent/awesome-design-md |
| `architecture-diagram` | Cocoon AI (architecture-diagram-generator) |
| `ascii-video`, `manim-video`, `p5js` | SHL0MS |
| `visual-design` | BadTechBandit |
| `pdf`, `microsoft-office`, `codex`, `google-workspace` | Nous Research |
| `google-workspace` (`references/daily-brief.md`) | Ben Barclay (benbarclay) |
| `himalaya` | Hermes Agent community; the `himalaya` CLI is pimalaya/himalaya (MIT) |
| `xurl` | xdevplatform and openclaw (github.com/openclaw/openclaw, `skills/xurl`); the `xurl` CLI is xdevplatform/xurl |

Scripts and references restored from the same sources keep their credit:
the `microsoft-office` and `pdf` scripts and `arxiv/scripts/search_arxiv.py`
(Nous Research), `youtube-content/scripts/fetch_transcript.py` (Teknium and
Nous Research), the `grounded-citations` references (Nous Research and
Teknium) and the `maps` category data (Mibayy). Command-line tools that skills
call (`gh`, `gws`, `himalaya`, `xurl`, `claude`, `codex`) are not bundled;
they are installed by the user under their own licenses.

The MIT License text that applies to each of the works above:

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Compiled into the binary

- **Lua 5.4** (via the `mlua` / `lua-src` crates) — Copyright (c) 1994–2026
  Lua.org, PUC-Rio. MIT License (text above).
- **SQLite** (via `rusqlite`, bundled) — public domain.
- **musl libc** (the release binaries are linked statically against it) —
  Copyright (c) 2005–2020 Rich Felker, et al. MIT License (text above); a
  few parts are under other permissive terms, listed in musl's `COPYRIGHT`
  file.
- **The Rust standard library** — MIT OR Apache-2.0.
- **ring**'s C and assembly code (from BoringSSL) — ISC and Apache-2.0, as
  marked in each file of the `ring` crate.
- **Rust crates** — each under its own license, mostly MIT and/or
  Apache-2.0; notably `matrix-sdk-crypto` and `vodozemac` (Apache-2.0),
  `ratatui` and `crossterm` (MIT), and `pulldown-cmark` (MIT), which the
  chat gateways use to format replies and the full-screen chat uses to draw
  Markdown. The API server (`oscar-api`) uses the
  server side of `hyper` and `hyper-util` (MIT), `httpdate` (MIT or
  Apache-2.0) and `subtle` (BSD-3-Clause) for the constant-time key check;
  the webhook listener of `oscar gateway serve` uses the same `hyper`,
  `hyper-util`, `http-body-util` and `bytes` (MIT), and checks signatures
  with `sha2` (MIT or Apache-2.0). No new crate was added for either.
  Every crate in the binary is listed with its license in
  [Every crate in the binary](#every-crate-in-the-binary) below.

### File search, patching and document text

These pure-Rust crates were added for `search_files`, `patch` and reading
documents in `web_fetch` / `read_file`:

| Crate | License | Used for |
|---|---|---|
| `ignore`, `globset`, `walkdir`, `same-file` (Andrew Gallant) | Unlicense OR MIT | walking folders with `.gitignore` rules; globs |
| `crossbeam-deque`, `crossbeam-epoch`, `crossbeam-utils` | MIT OR Apache-2.0 | used by `ignore` |
| `lopdf` | MIT | PDF parsing and text |
| `nom` | MIT | used by `lopdf` |
| `encoding_rs` | (Apache-2.0 OR MIT) AND BSD-3-Clause | text encodings in PDFs |
| `brotli-decompressor`, `alloc-no-stdlib`, `alloc-stdlib` | BSD-3-Clause / MIT | PDF stream filters |
| `weezl` | MIT OR Apache-2.0 | LZW-compressed PDF streams |
| `ecb`, `md-5`, `stringprep`, `unicode-bidi`, `unicode-properties`, `rangemap`, `simdutf8`, `core_detect`, `multiversion_no_op` | MIT OR Apache-2.0 (`unicode-properties` also Unicode-3.0) | used by `lopdf` (encrypted PDFs, text) |
| `zip`, `typed-path`, `constant_time_eq` | MIT; MIT OR Apache-2.0; CC0-1.0 OR MIT-0 OR Apache-2.0 | reading DOCX, PPTX, XLSX and OpenDocument files |
| `quick-xml` | MIT | the XML inside those files |
| `winapi-util` | Unlicense OR MIT | Windows only; not in Linux builds |

### Scheduled jobs

These pure-Rust crates were added for scheduled jobs (`oscar-cron`):

| Crate | License | Used for |
|---|---|---|
| `chrono-tz` | MIT OR Apache-2.0 | time zones by IANA name, so schedules keep local time through daylight saving |
| `phf`, `phf_shared` | MIT | the zone-name lookup table in `chrono-tz` |
| `iana-time-zone` (already used by `chrono`) | MIT OR Apache-2.0 | the system's time zone name, the default |

`chrono-tz` compiles in data from the **IANA Time Zone Database** (tzdata),
which is in the public domain.

### Operations: updates, backups, completion

These pure-Rust crates were added for `oscar update`, `oscar backup` /
`restore` and `oscar completion` (others they use, such as `flate2`,
`sha2`, `rustix`, `reqwest` and `rusqlite`, were already in the binary):

| Crate | License | Used for |
|---|---|---|
| `minisign-verify` (Frank Denis) | MIT | checking the minisign signature of a release's `SHA256SUMS` |
| `tar` | MIT OR Apache-2.0 | backup archives and release archives |
| `filetime` | MIT OR Apache-2.0 | used by `tar` |
| `clap_complete` | MIT OR Apache-2.0 | shell completion scripts |

### Chat gateways

No new crates: draining on stop uses `tokio`'s `signal` feature, which
builds on `signal-hook-registry` (MIT OR Apache-2.0), already in the binary
through `crossterm`; wake words use `regex` and the Matrix recovery-key
import uses `zeroize`, both already in the binary. `oscar run` uses the same
`signal` feature to stop cleanly on Ctrl-C (exit code 130).

For the platforms' proxies (`TELEGRAM_PROXY`, `DISCORD_PROXY`,
`MATRIX_PROXY`) these pure-Rust crates were added, through `reqwest`'s
`socks` feature and directly for Discord's gateway websocket; Telegram's
webhook listener is written on `tokio` alone:

| Crate | License | Used for |
|---|---|---|
| `tokio-socks` | MIT | connections through a SOCKS5 proxy |
| `thiserror` 1.x, `thiserror-impl` 1.x | MIT OR Apache-2.0 | used by `tokio-socks` (2.x was already in the binary) |

### Voice, the browser profile copy and the vault wallet

No new crates: the Edge read-aloud voice uses `tokio-tungstenite`,
`rustls`, `webpki-roots`, `sha2` and `uuid`, and `oscar voice setup` checks
whisper.cpp models with `sha1`, all already in the binary (through the
browser tool and the vault). The programs voice uses (whisper.cpp, ffmpeg,
arecord, sox, paplay, aplay, ffplay, mpv) and the password managers' tools
(`op`, `bw`) are found on `PATH` when installed; none is shipped or linked.
The whisper.cpp models `oscar voice setup` downloads when asked are
OpenAI's Whisper weights converted by the whisper.cpp project (MIT
License); they are not part of the binary.

### Plugins and the web dashboard

These pure-Rust crates were added for plugin manifests (`oscar-plugins`);
the dashboard (`oscar-dashboard`) uses crates already in the binary
(`hyper`, `hyper-util`, `http-body-util`, `subtle`, `sha2`, `getrandom`):

| Crate | License | Used for |
|---|---|---|
| `toml`, `toml_parser`, `toml_datetime`, `serde_spanned` | MIT OR Apache-2.0 | reading `plugin.toml` |
| `winnow` | MIT | the parser `toml_parser` is built on |
| `toml_edit`, `toml_writer` | MIT OR Apache-2.0 | writing `config.toml` with its comments, blank lines and order kept |

The dashboard's page (HTML, CSS and JavaScript in
`crates/oscar-dashboard/assets/`, its charts included) is Oscar's own code
under the MIT License.

These pure-Rust crates (RustCrypto) were added for dashboard users'
passwords (`oscar dashboard user`):

| Crate | License | Used for |
|---|---|---|
| `argon2` | MIT OR Apache-2.0 | Argon2id password hashes |
| `password-hash`, `phc` | MIT OR Apache-2.0 | the PHC string format of those hashes |
| `blake2` | MIT OR Apache-2.0 | the hash Argon2 is built on |

### HTTPS trust

To trust the system's certificate store as well as the bundled roots
(`oscar-net`), these pure-Rust crates were added. Only the first two are
built on Linux; the others are the platform stores' bindings on macOS and
Windows (system frameworks, nothing compiled from C):

| Crate | License | Used for |
|---|---|---|
| `rustls-native-certs` | Apache-2.0 OR ISC OR MIT | reading the system's root certificates, `SSL_CERT_FILE` and `SSL_CERT_DIR` |
| `openssl-probe` | MIT OR Apache-2.0 | where Linux distributions keep their certificate bundle |
| `security-framework`, `security-framework-sys`, `core-foundation` | MIT OR Apache-2.0 | the macOS keychain's roots |
| `schannel` | MIT | the Windows certificate store |

Plugin catalogs, update checks, exec commands, plugin dashboard pages,
event webhooks (HMAC-SHA256 with `sha2`, sent with `reqwest`) and the boot
prompt added no crates.

### Terminals for commands and syntax checks after writes

These pure-Rust crates were added for `bash` with `pty: true` and for the
syntax check after file writes (the TOML parser, the Lua interpreter that
compiles a written `.lua` file without running it, `rustix` and `strsim`
were already in the binary):

| Crate | License | Used for |
|---|---|---|
| `pty-process` | MIT | a pseudo-terminal for interactive commands (over `rustix`) |
| `yaml-rust2` | MIT OR Apache-2.0 | checking written YAML files |
| `arraydeque` | MIT OR Apache-2.0 | used by `yaml-rust2` (as is `hashlink`, already in the binary) |

### The line chat's line editor

These pure-Rust crates were added for typing messages in the line chat
(history, completion, multi-line input, reverse search); the full-screen
chat's editing keys, input history, shell mode, `$EDITOR` and clipboard
support are Oscar's own code over crates already in the binary (`crossterm`,
`rustix`):

| Crate | License | Used for |
|---|---|---|
| `rustyline` | MIT | the line editor (no file-history, clipboard or SQLite features) |
| `nix` | MIT | terminal modes and signals in `rustyline` (Rust bindings to the C library, nothing compiled from C) |
| `radix_trie`, `endian-type`, `nibble_vec` | MIT | `rustyline`'s custom key bindings |
| `clipboard-win`, `error-code` | BSL-1.0 | Windows only; not in Linux builds |

The clipboard tools Oscar asks for images (`wl-paste`, `xclip`, `xsel`)
and the editor it opens (`$VISUAL`, `$EDITOR`, `vi`, `nano`) are found on
`PATH` when installed; none is shipped or linked.

The release workflow also uses `minisign` (ISC License) and `zig` with
`cargo-zigbuild` (MIT) to sign and build releases; they are build tools and
are not part of the binary.

## Every crate in the binary

Every Rust crate compiled into the release `oscar` binary (x86_64 and
aarch64 Linux, musl), with the license its authors give in the crate's
metadata; `A OR B` means either may be chosen. Each crate's source, with its
license text and copyright notice, is published on crates.io
(`https://crates.io/crates/<name>`). The list is what `cargo tree -e normal
-p oscar-cli` gives for both targets, Oscar's own crates left out; crates
that only run while compiling (proc-macros) are included.
`scripts/notices-check.sh` checks this table against the code (a release
build fails when a crate is missing or a license is not one reviewed for
the binary) and `scripts/notices-check.sh --update` rewrites it.

The licenses are all permissive (MIT, Apache-2.0, BSD, ISC, Zlib, BSL-1.0,
Unlicense, CC0-1.0, 0BSD, Unicode-3.0, CDLA-Permissive-2.0 for the
`webpki-roots` certificate data) and allow shipping the binary under the
MIT License, except that a few crates the Matrix client uses are under the
Mozilla Public License 2.0 (`as_variant`, `eyeball`, `eyeball-im`, `imbl`,
`imbl-sized-chunks`, `readlock`, `readlock-tokio`). MPL-2.0 applies file by
file: Oscar uses these crates unmodified, and their source code is
available from crates.io at the addresses above (for example
`https://crates.io/crates/imbl`), as MPL-2.0 asks for software distributed
in executable form. None of the crates is under the GPL, LGPL or AGPL.

<!-- crates:start -->
| Crate | License |
|---|---|
| `adler2` | 0BSD OR MIT OR Apache-2.0 |
| `aead` | MIT OR Apache-2.0 |
| `aes` | MIT OR Apache-2.0 |
| `aho-corasick` | Unlicense OR MIT |
| `alloc-no-stdlib` | BSD-3-Clause |
| `alloc-stdlib` | BSD-3-Clause |
| `allocator-api2` | MIT OR Apache-2.0 |
| `anstream` | MIT OR Apache-2.0 |
| `anstyle` | MIT OR Apache-2.0 |
| `anstyle-parse` | MIT OR Apache-2.0 |
| `anstyle-query` | MIT OR Apache-2.0 |
| `anyhow` | MIT OR Apache-2.0 |
| `archery` | MIT |
| `argon2` | MIT OR Apache-2.0 |
| `arraydeque` | MIT/Apache-2.0 |
| `arrayvec` | MIT OR Apache-2.0 |
| `as_variant` | MPL-2.0 |
| `assign` | MIT |
| `async-trait` | MIT OR Apache-2.0 |
| `atomic-waker` | Apache-2.0 OR MIT |
| `base16ct` | Apache-2.0 OR MIT |
| `base64` | MIT OR Apache-2.0 |
| `base64ct` | Apache-2.0 OR MIT |
| `bitflags` | MIT OR Apache-2.0 |
| `blake2` | MIT OR Apache-2.0 |
| `blake3` | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| `block-buffer` | MIT OR Apache-2.0 |
| `block-padding` | MIT OR Apache-2.0 |
| `brotli-decompressor` | BSD-3-Clause/MIT |
| `bs58` | MIT/Apache-2.0 |
| `bstr` | MIT OR Apache-2.0 |
| `bytemuck` | Zlib OR Apache-2.0 OR MIT |
| `byteorder` | Unlicense OR MIT |
| `byteorder-lite` | Unlicense OR MIT |
| `bytes` | MIT |
| `castaway` | MIT |
| `cbc` | MIT OR Apache-2.0 |
| `cfg-if` | MIT OR Apache-2.0 |
| `chacha20` | MIT OR Apache-2.0 |
| `chacha20poly1305` | Apache-2.0 OR MIT |
| `chrono` | MIT OR Apache-2.0 |
| `chrono-tz` | MIT OR Apache-2.0 |
| `cipher` | MIT OR Apache-2.0 |
| `clap` | MIT OR Apache-2.0 |
| `clap_builder` | MIT OR Apache-2.0 |
| `clap_complete` | MIT OR Apache-2.0 |
| `clap_derive` | MIT OR Apache-2.0 |
| `clap_lex` | MIT OR Apache-2.0 |
| `cmov` | Apache-2.0 OR MIT |
| `color_quant` | MIT |
| `colorchoice` | MIT OR Apache-2.0 |
| `compact_str` | MIT |
| `const-oid` | Apache-2.0 OR MIT |
| `const_panic` | Zlib |
| `constant_time_eq` | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `convert_case` | MIT |
| `core_detect` | MIT/Apache-2.0 |
| `cpubits` | MIT OR Apache-2.0 |
| `cpufeatures` | MIT OR Apache-2.0 |
| `crc32fast` | MIT OR Apache-2.0 |
| `crossbeam-deque` | MIT OR Apache-2.0 |
| `crossbeam-epoch` | MIT OR Apache-2.0 |
| `crossbeam-utils` | MIT OR Apache-2.0 |
| `crossterm` | MIT |
| `crypto-common` | MIT OR Apache-2.0 |
| `ctr` | MIT OR Apache-2.0 |
| `ctutils` | Apache-2.0 OR MIT |
| `curve25519-dalek` | BSD-3-Clause |
| `curve25519-dalek-derive` | MIT/Apache-2.0 |
| `darling` | MIT |
| `darling_core` | MIT |
| `darling_macro` | MIT |
| `data-encoding` | MIT |
| `date_header` | MIT/Apache-2.0 |
| `deadpool` | MIT OR Apache-2.0 |
| `deadpool-runtime` | MIT OR Apache-2.0 |
| `deadpool-sync` | MIT OR Apache-2.0 |
| `decancer` | MIT |
| `deranged` | MIT OR Apache-2.0 |
| `derive_more` | MIT |
| `derive_more-impl` | MIT |
| `digest` | MIT OR Apache-2.0 |
| `displaydoc` | MIT OR Apache-2.0 |
| `document-features` | MIT OR Apache-2.0 |
| `ecb` | MIT OR Apache-2.0 |
| `ed25519` | Apache-2.0 OR MIT |
| `ed25519-dalek` | BSD-3-Clause |
| `either` | MIT OR Apache-2.0 |
| `encoding_rs` | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| `endian-type` | MIT |
| `equivalent` | Apache-2.0 OR MIT |
| `erased-serde` | MIT OR Apache-2.0 |
| `errno` | MIT OR Apache-2.0 |
| `eyeball` | MPL-2.0 |
| `eyeball-im` | MPL-2.0 |
| `fallible-iterator` | MIT/Apache-2.0 |
| `fallible-streaming-iterator` | MIT/Apache-2.0 |
| `fdeflate` | MIT OR Apache-2.0 |
| `filetime` | MIT/Apache-2.0 |
| `flate2` | MIT OR Apache-2.0 |
| `foldhash` | Zlib |
| `form_urlencoded` | MIT OR Apache-2.0 |
| `futures-channel` | MIT OR Apache-2.0 |
| `futures-core` | MIT OR Apache-2.0 |
| `futures-macro` | MIT OR Apache-2.0 |
| `futures-sink` | MIT OR Apache-2.0 |
| `futures-task` | MIT OR Apache-2.0 |
| `futures-util` | MIT OR Apache-2.0 |
| `getrandom` | MIT OR Apache-2.0 |
| `gif` | MIT OR Apache-2.0 |
| `globset` | Unlicense OR MIT |
| `growable-bloom-filter` | MIT |
| `hashbrown` | MIT OR Apache-2.0 |
| `hashlink` | MIT OR Apache-2.0 |
| `heck` | MIT OR Apache-2.0 |
| `hkdf` | MIT OR Apache-2.0 |
| `hmac` | MIT OR Apache-2.0 |
| `hpke` | MIT/Apache-2.0 |
| `http` | MIT OR Apache-2.0 |
| `http-body` | MIT |
| `http-body-util` | MIT |
| `httparse` | MIT OR Apache-2.0 |
| `httpdate` | MIT OR Apache-2.0 |
| `hybrid-array` | MIT OR Apache-2.0 |
| `hyper` | MIT |
| `hyper-rustls` | Apache-2.0 OR ISC OR MIT |
| `hyper-util` | MIT |
| `iana-time-zone` | MIT OR Apache-2.0 |
| `icu_collections` | Unicode-3.0 |
| `icu_locale_core` | Unicode-3.0 |
| `icu_normalizer` | Unicode-3.0 |
| `icu_normalizer_data` | Unicode-3.0 |
| `icu_properties` | Unicode-3.0 |
| `icu_properties_data` | Unicode-3.0 |
| `icu_provider` | Unicode-3.0 |
| `ident_case` | MIT/Apache-2.0 |
| `idna` | MIT OR Apache-2.0 |
| `idna_adapter` | Apache-2.0 OR MIT |
| `ignore` | Unlicense OR MIT |
| `image` | MIT OR Apache-2.0 |
| `image-webp` | MIT OR Apache-2.0 |
| `imbl` | MPL-2.0+ |
| `imbl-sized-chunks` | MPL-2.0+ |
| `indexmap` | Apache-2.0 OR MIT |
| `indoc` | MIT OR Apache-2.0 |
| `inout` | MIT OR Apache-2.0 |
| `instability` | MIT |
| `ipnet` | MIT OR Apache-2.0 |
| `is_terminal_polyfill` | MIT OR Apache-2.0 |
| `itertools` | MIT OR Apache-2.0 |
| `itoa` | MIT OR Apache-2.0 |
| `js_int` | MIT |
| `js_option` | MIT |
| `kasuari` | MIT OR Apache-2.0 |
| `konst` | Zlib |
| `lazy_static` | MIT OR Apache-2.0 |
| `libc` | MIT OR Apache-2.0 |
| `libsqlite3-sys` | MIT |
| `line-clipping` | MIT OR Apache-2.0 |
| `linux-raw-sys` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `litemap` | Unicode-3.0 |
| `litrs` | MIT OR Apache-2.0 |
| `lock_api` | MIT OR Apache-2.0 |
| `log` | MIT OR Apache-2.0 |
| `lopdf` | MIT |
| `lru` | MIT |
| `maplit` | MIT/Apache-2.0 |
| `matchers` | MIT |
| `matrix-pickle` | Apache-2.0 |
| `matrix-pickle-derive` | Apache-2.0 |
| `matrix-sdk-base` | Apache-2.0 |
| `matrix-sdk-common` | Apache-2.0 |
| `matrix-sdk-crypto` | Apache-2.0 |
| `matrix-sdk-sqlite` | Apache-2.0 |
| `matrix-sdk-store-encryption` | Apache-2.0 |
| `md-5` | MIT OR Apache-2.0 |
| `memchr` | Unlicense OR MIT |
| `mime` | MIT OR Apache-2.0 |
| `mime_guess` | MIT |
| `minisign-verify` | MIT |
| `miniz_oxide` | MIT OR Zlib OR Apache-2.0 |
| `mio` | MIT |
| `mlua` | MIT |
| `mlua-sys` | MIT |
| `moxcms` | BSD-3-Clause OR Apache-2.0 |
| `multiversion_no_op` | Apache-2.0 OR MIT |
| `nibble_vec` | MIT |
| `nix` | MIT |
| `nom` | MIT |
| `nu-ansi-term` | MIT |
| `num-conv` | MIT OR Apache-2.0 |
| `num-traits` | MIT OR Apache-2.0 |
| `num_cpus` | MIT OR Apache-2.0 |
| `once_cell` | MIT OR Apache-2.0 |
| `openssl-probe` | MIT OR Apache-2.0 |
| `ordered-float` | MIT |
| `parking_lot` | MIT OR Apache-2.0 |
| `parking_lot_core` | MIT OR Apache-2.0 |
| `password-hash` | MIT OR Apache-2.0 |
| `pbkdf2` | MIT OR Apache-2.0 |
| `percent-encoding` | MIT OR Apache-2.0 |
| `phc` | Apache-2.0 OR MIT |
| `phf` | MIT |
| `phf_shared` | MIT |
| `pin-project-lite` | Apache-2.0 OR MIT |
| `png` | MIT OR Apache-2.0 |
| `poly1305` | Apache-2.0 OR MIT |
| `potential_utf` | Unicode-3.0 |
| `powerfmt` | MIT OR Apache-2.0 |
| `proc-macro-crate` | MIT OR Apache-2.0 |
| `proc-macro2` | MIT OR Apache-2.0 |
| `prost` | Apache-2.0 |
| `prost-derive` | Apache-2.0 |
| `pty-process` | MIT |
| `pulldown-cmark` | MIT |
| `pulldown-cmark-escape` | MIT |
| `pxfm` | BSD-3-Clause OR Apache-2.0 |
| `quick-error` | MIT/Apache-2.0 |
| `quick-xml` | MIT |
| `quote` | MIT OR Apache-2.0 |
| `radix_trie` | MIT |
| `rand` | MIT OR Apache-2.0 |
| `rand_core` | MIT OR Apache-2.0 |
| `rand_xoshiro` | MIT OR Apache-2.0 |
| `rangemap` | MIT/Apache-2.0 |
| `ratatui` | MIT |
| `ratatui-core` | MIT |
| `ratatui-crossterm` | MIT |
| `ratatui-widgets` | MIT |
| `readlock` | MPL-2.0 |
| `readlock-tokio` | MPL-2.0 |
| `regex` | MIT OR Apache-2.0 |
| `regex-automata` | MIT OR Apache-2.0 |
| `regex-syntax` | MIT OR Apache-2.0 |
| `reqwest` | MIT OR Apache-2.0 |
| `ring` | Apache-2.0 AND ISC |
| `rmp` | MIT |
| `rmp-serde` | MIT |
| `ruma` | MIT |
| `ruma-client-api` | MIT |
| `ruma-common` | MIT |
| `ruma-events` | MIT |
| `ruma-identifiers-validation` | MIT |
| `ruma-macros` | MIT |
| `rusqlite` | MIT |
| `rustc-hash` | Apache-2.0 OR MIT |
| `rustix` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustls` | Apache-2.0 OR ISC OR MIT |
| `rustls-native-certs` | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | MIT OR Apache-2.0 |
| `rustls-webpki` | ISC |
| `rustversion` | MIT OR Apache-2.0 |
| `rustyline` | MIT |
| `ryu` | Apache-2.0 OR BSL-1.0 |
| `safe_arch` | Zlib OR Apache-2.0 OR MIT |
| `same-file` | Unlicense/MIT |
| `scopeguard` | MIT OR Apache-2.0 |
| `serde` | MIT OR Apache-2.0 |
| `serde-value` | MIT |
| `serde_bytes` | MIT OR Apache-2.0 |
| `serde_core` | MIT OR Apache-2.0 |
| `serde_derive` | MIT OR Apache-2.0 |
| `serde_html_form` | MIT |
| `serde_json` | MIT OR Apache-2.0 |
| `serde_path_to_error` | MIT OR Apache-2.0 |
| `serde_spanned` | MIT OR Apache-2.0 |
| `serde_urlencoded` | MIT/Apache-2.0 |
| `serdect` | Apache-2.0 OR MIT |
| `sha1` | MIT OR Apache-2.0 |
| `sha2` | MIT OR Apache-2.0 |
| `sharded-slab` | MIT |
| `signal-hook` | Apache-2.0/MIT |
| `signal-hook-mio` | MIT OR Apache-2.0 |
| `signal-hook-registry` | MIT OR Apache-2.0 |
| `signature` | Apache-2.0 OR MIT |
| `simd-adler32` | MIT |
| `simdutf8` | MIT OR Apache-2.0 |
| `siphasher` | MIT OR Apache-2.0 |
| `slab` | MIT |
| `smallvec` | MIT OR Apache-2.0 |
| `socket2` | MIT OR Apache-2.0 |
| `stable_deref_trait` | MIT OR Apache-2.0 |
| `static_assertions` | MIT OR Apache-2.0 |
| `stringprep` | MIT/Apache-2.0 |
| `strsim` | MIT |
| `strum` | MIT |
| `strum_macros` | MIT |
| `subtle` | BSD-3-Clause |
| `syn` | MIT OR Apache-2.0 |
| `sync_wrapper` | Apache-2.0 |
| `synstructure` | MIT |
| `tar` | MIT OR Apache-2.0 |
| `thiserror` | MIT OR Apache-2.0 |
| `thiserror-impl` | MIT OR Apache-2.0 |
| `thread_local` | MIT OR Apache-2.0 |
| `time` | MIT OR Apache-2.0 |
| `time-core` | MIT OR Apache-2.0 |
| `tinystr` | Unicode-3.0 |
| `tinyvec` | Zlib OR Apache-2.0 OR MIT |
| `tokio` | MIT |
| `tokio-macros` | MIT |
| `tokio-rustls` | MIT OR Apache-2.0 |
| `tokio-socks` | MIT |
| `tokio-stream` | MIT |
| `tokio-tungstenite` | MIT |
| `tokio-util` | MIT |
| `toml` | MIT OR Apache-2.0 |
| `toml_datetime` | MIT OR Apache-2.0 |
| `toml_edit` | MIT OR Apache-2.0 |
| `toml_parser` | MIT OR Apache-2.0 |
| `toml_writer` | MIT OR Apache-2.0 |
| `tower` | MIT |
| `tower-http` | MIT |
| `tower-layer` | MIT |
| `tower-service` | MIT |
| `tracing` | MIT |
| `tracing-attributes` | MIT |
| `tracing-core` | MIT |
| `tracing-log` | MIT |
| `tracing-subscriber` | MIT |
| `try-lock` | MIT |
| `tungstenite` | MIT OR Apache-2.0 |
| `typed-path` | MIT OR Apache-2.0 |
| `typeid` | MIT OR Apache-2.0 |
| `typenum` | MIT OR Apache-2.0 |
| `typewit` | Zlib |
| `ulid` | MIT |
| `unicase` | MIT OR Apache-2.0 |
| `unicode-bidi` | MIT OR Apache-2.0 |
| `unicode-ident` | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-normalization` | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-properties` | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-segmentation` | MIT OR Apache-2.0 |
| `unicode-truncate` | MIT OR Apache-2.0 |
| `unicode-width` | MIT OR Apache-2.0 |
| `universal-hash` | MIT OR Apache-2.0 |
| `untrusted` | ISC |
| `url` | MIT OR Apache-2.0 |
| `utf8_iter` | Apache-2.0 OR MIT |
| `utf8parse` | Apache-2.0 OR MIT |
| `utf_types` | Apache-2.0 OR MIT |
| `uuid` | Apache-2.0 OR MIT |
| `vodozemac` | Apache-2.0 |
| `walkdir` | Unlicense/MIT |
| `want` | MIT |
| `web-time` | MIT OR Apache-2.0 |
| `webpki-roots` | CDLA-Permissive-2.0 |
| `weezl` | MIT OR Apache-2.0 |
| `wide` | Zlib OR Apache-2.0 OR MIT |
| `wildmatch` | MIT |
| `winnow` | MIT |
| `writeable` | Unicode-3.0 |
| `x25519-dalek` | BSD-3-Clause |
| `xxhash-rust` | BSL-1.0 |
| `yaml-rust2` | MIT OR Apache-2.0 |
| `yoke` | Unicode-3.0 |
| `yoke-derive` | Unicode-3.0 |
| `zerofrom` | Unicode-3.0 |
| `zerofrom-derive` | Unicode-3.0 |
| `zeroize` | Apache-2.0 OR MIT |
| `zeroize_derive` | Apache-2.0 OR MIT |
| `zerotrie` | Unicode-3.0 |
| `zerovec` | Unicode-3.0 |
| `zerovec-derive` | Unicode-3.0 |
| `zip` | MIT |
| `zmij` | MIT |
| `zune-core` | MIT OR Apache-2.0 OR Zlib |
| `zune-jpeg` | MIT OR Apache-2.0 OR Zlib |
<!-- crates:end -->
