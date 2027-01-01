# Third-party notices

Casper is licensed under the Apache License, Version 2.0 (see `LICENSE` and
`NOTICE`). This file lists material from other projects that is included in
this repository or compiled into the `casper` binary, with the notices their
licenses require.

## Adopted agent harness

The crates `casper-core`, `casper-providers`, `casper-approval`,
`casper-net`, `casper-testkit`, `casper-state`, `casper-gateway`,
`casper-cron` and `casper-tools`, and `scripts/notices-check.sh`, are
derived from an MIT-licensed Rust agent harness, Copyright (c) 2026 ArkHost.
They keep the MIT License; its full text is in `LICENSE-MIT`.

## Compiled into the binary

- **SQLite** (bundled through `rusqlite` / `libsqlite3-sys`): public domain.
- **AWS-LC** (through `aws-lc-rs` / `aws-lc-sys`), the TLS cryptography,
  including the ML-KEM post-quantum key exchange: a fork of BoringSSL and
  OpenSSL under Apache-2.0 OR ISC, with code derived from BoringSSL under
  ISC or Apache-2.0, from OpenSSL under Apache-2.0, and smaller parts under
  MIT and BSD-3-Clause, as marked in each file and in the crate's `LICENSE`.
- **Mozilla's root certificates** (through `webpki-roots`):
  CDLA-Permissive-2.0.
- **Unicode data** (through the `icu_*` crates used for URL handling):
  Unicode-3.0.
- **libyaml**, translated to Rust as `unsafe-libyaml`: MIT.
- **The Rust standard library**: MIT OR Apache-2.0.
- **Apple framework bindings**, in macOS builds only (`objc2`, `block2`,
  `dispatch2`, `core-foundation`, `security-framework`): MIT, with some also
  under Apache-2.0 or Zlib.

Linux builds link dynamically against the host's C library (glibc), and macOS
builds against the system libraries. Neither is shipped with Casper.

## Bundled dashboard assets

Oat CSS is included unmodified from
[knadh/oat](https://github.com/knadh/oat), pinned to commit
`2d4bca55f9ab7531c068f110b9dea809c0212e38`. It is embedded in the
binary and served locally, without a CDN. Oat is licensed as follows
(also retained in `crates/casper/assets/OAT-LICENSE`):

```text
The MIT License

Copyright (c) 2026 Kailash Nadh. https://nadh.in

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## Every crate in the binary

Every Rust crate compiled into the release `casper` binary (x86_64 and
aarch64 Linux, glibc), with the license its authors give in the crate's
metadata; `A OR B` means either may be chosen. Each crate's source, with its
license text and copyright notice, is published on crates.io
(`https://crates.io/crates/<name>`). The list is what `cargo tree -e normal
-p casper` gives for both targets, with Casper's own workspace crates left out;
crates that run only while compiling (proc-macros) are included.

`scripts/notices-check.sh` checks this table against the code and fails when
a crate is missing or a license has not been reviewed for the binary.
`scripts/notices-check.sh --update` rewrites it.

<!-- crates:start -->
| Crate | License |
|---|---|
| `aho-corasick` | Unlicense OR MIT |
| `anstream` | MIT OR Apache-2.0 |
| `anstyle` | MIT OR Apache-2.0 |
| `anstyle-parse` | MIT OR Apache-2.0 |
| `anstyle-query` | MIT OR Apache-2.0 |
| `anyhow` | MIT OR Apache-2.0 |
| `async-trait` | MIT OR Apache-2.0 |
| `atomic-waker` | Apache-2.0 OR MIT |
| `aws-lc-rs` | ISC AND (Apache-2.0 OR ISC) |
| `aws-lc-sys` | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) |
| `base64` | MIT OR Apache-2.0 |
| `bitflags` | MIT OR Apache-2.0 |
| `block-buffer` | MIT OR Apache-2.0 |
| `block2` | MIT |
| `bytes` | MIT |
| `cfg-if` | MIT OR Apache-2.0 |
| `chrono` | MIT OR Apache-2.0 |
| `clap` | MIT OR Apache-2.0 |
| `clap_builder` | MIT OR Apache-2.0 |
| `clap_derive` | MIT OR Apache-2.0 |
| `clap_lex` | MIT OR Apache-2.0 |
| `cmov` | Apache-2.0 OR MIT |
| `colorchoice` | MIT OR Apache-2.0 |
| `const-oid` | Apache-2.0 OR MIT |
| `core-foundation` | MIT OR Apache-2.0 |
| `core-foundation-sys` | MIT OR Apache-2.0 |
| `cpufeatures` | MIT OR Apache-2.0 |
| `crypto-common` | MIT OR Apache-2.0 |
| `ctrlc` | MIT/Apache-2.0 |
| `ctutils` | Apache-2.0 OR MIT |
| `data-encoding` | MIT |
| `digest` | MIT OR Apache-2.0 |
| `dispatch2` | Zlib OR Apache-2.0 OR MIT |
| `displaydoc` | MIT OR Apache-2.0 |
| `equivalent` | Apache-2.0 OR MIT |
| `errno` | MIT OR Apache-2.0 |
| `fallible-iterator` | MIT/Apache-2.0 |
| `fallible-streaming-iterator` | MIT/Apache-2.0 |
| `foldhash` | Zlib |
| `form_urlencoded` | MIT OR Apache-2.0 |
| `futures-channel` | MIT OR Apache-2.0 |
| `futures-core` | MIT OR Apache-2.0 |
| `futures-io` | MIT OR Apache-2.0 |
| `futures-macro` | MIT OR Apache-2.0 |
| `futures-sink` | MIT OR Apache-2.0 |
| `futures-task` | MIT OR Apache-2.0 |
| `futures-util` | MIT OR Apache-2.0 |
| `generic-array` | MIT |
| `getrandom` | MIT OR Apache-2.0 |
| `hashbrown` | MIT OR Apache-2.0 |
| `hashlink` | MIT OR Apache-2.0 |
| `heck` | MIT OR Apache-2.0 |
| `hmac` | MIT OR Apache-2.0 |
| `http` | MIT OR Apache-2.0 |
| `http-body` | MIT |
| `http-body-util` | MIT |
| `httparse` | MIT OR Apache-2.0 |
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
| `idna` | MIT OR Apache-2.0 |
| `idna_adapter` | Apache-2.0 OR MIT |
| `indexmap` | Apache-2.0 OR MIT |
| `ipnet` | MIT OR Apache-2.0 |
| `is_terminal_polyfill` | MIT OR Apache-2.0 |
| `itoa` | MIT OR Apache-2.0 |
| `libc` | MIT OR Apache-2.0 |
| `libsqlite3-sys` | MIT |
| `linux-raw-sys` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `litemap` | Unicode-3.0 |
| `log` | MIT OR Apache-2.0 |
| `memchr` | Unlicense OR MIT |
| `mio` | MIT |
| `nix` | MIT |
| `num-traits` | MIT OR Apache-2.0 |
| `objc2` | MIT |
| `objc2-encode` | MIT |
| `once_cell` | MIT OR Apache-2.0 |
| `openssl-probe` | MIT OR Apache-2.0 |
| `percent-encoding` | MIT OR Apache-2.0 |
| `pin-project-lite` | Apache-2.0 OR MIT |
| `potential_utf` | Unicode-3.0 |
| `ppv-lite86` | MIT OR Apache-2.0 |
| `proc-macro2` | MIT OR Apache-2.0 |
| `quote` | MIT OR Apache-2.0 |
| `rand` | MIT OR Apache-2.0 |
| `rand_chacha` | MIT OR Apache-2.0 |
| `rand_core` | MIT OR Apache-2.0 |
| `regex` | MIT OR Apache-2.0 |
| `regex-automata` | MIT OR Apache-2.0 |
| `regex-syntax` | MIT OR Apache-2.0 |
| `reqwest` | MIT OR Apache-2.0 |
| `rusqlite` | MIT |
| `rustix` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustls` | Apache-2.0 OR ISC OR MIT |
| `rustls-native-certs` | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | MIT OR Apache-2.0 |
| `rustls-webpki` | ISC |
| `ryu` | Apache-2.0 OR BSL-1.0 |
| `security-framework` | MIT OR Apache-2.0 |
| `security-framework-sys` | MIT OR Apache-2.0 |
| `serde` | MIT OR Apache-2.0 |
| `serde_core` | MIT OR Apache-2.0 |
| `serde_derive` | MIT OR Apache-2.0 |
| `serde_json` | MIT OR Apache-2.0 |
| `serde_urlencoded` | MIT/Apache-2.0 |
| `serde_yaml_ng` | MIT |
| `sha1` | MIT OR Apache-2.0 |
| `sha2` | MIT OR Apache-2.0 |
| `signal-hook-registry` | MIT OR Apache-2.0 |
| `slab` | MIT |
| `smallvec` | MIT OR Apache-2.0 |
| `socket2` | MIT OR Apache-2.0 |
| `stable_deref_trait` | MIT OR Apache-2.0 |
| `strsim` | MIT |
| `subtle` | BSD-3-Clause |
| `syn` | MIT OR Apache-2.0 |
| `sync_wrapper` | Apache-2.0 |
| `synstructure` | MIT |
| `thiserror` | MIT OR Apache-2.0 |
| `thiserror-impl` | MIT OR Apache-2.0 |
| `tinystr` | Unicode-3.0 |
| `tokio` | MIT |
| `tokio-macros` | MIT |
| `tokio-rustls` | MIT OR Apache-2.0 |
| `tokio-tungstenite` | MIT |
| `tokio-util` | MIT |
| `tower` | MIT |
| `tower-http` | MIT |
| `tower-layer` | MIT |
| `tower-service` | MIT |
| `tracing` | MIT |
| `tracing-attributes` | MIT |
| `tracing-core` | MIT |
| `try-lock` | MIT |
| `tungstenite` | MIT OR Apache-2.0 |
| `typenum` | MIT OR Apache-2.0 |
| `unicode-ident` | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unsafe-libyaml` | MIT |
| `untrusted` | ISC |
| `url` | MIT OR Apache-2.0 |
| `utf-8` | MIT OR Apache-2.0 |
| `utf8_iter` | Apache-2.0 OR MIT |
| `utf8parse` | Apache-2.0 OR MIT |
| `utf_types` | Apache-2.0 OR MIT |
| `uuid` | Apache-2.0 OR MIT |
| `want` | MIT |
| `webpki-roots` | CDLA-Permissive-2.0 |
| `writeable` | Unicode-3.0 |
| `yoke` | Unicode-3.0 |
| `yoke-derive` | Unicode-3.0 |
| `zerocopy` | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerofrom` | Unicode-3.0 |
| `zerofrom-derive` | Unicode-3.0 |
| `zeroize` | Apache-2.0 OR MIT |
| `zerotrie` | Unicode-3.0 |
| `zerovec` | Unicode-3.0 |
| `zerovec-derive` | Unicode-3.0 |
| `zmij` | MIT |
<!-- crates:end -->
