# Adopted source provenance

- Source: https://gitlab.com/ArkHost/oscar-agent
- Revision: f1af09a91feaf5395bca0def18455472545d31b5
- Version: 0.1.31
- Retrieved: 2026-11-29
- License: MIT, Copyright (c) 2026 ArkHost. Full text: `LICENSE`.
- Included crates: oscar-core, oscar-providers, oscar-approval, oscar-net,
  oscar-testkit (development only), including their original tests.

This is an independently maintained source snapshot, not an upstream tracking
configuration. Its workspace
metadata/dependency definitions are supplied by Casper's root Cargo.toml.
The original THIRD_PARTY_NOTICES.md is retained for provenance, but describes
Oscar's complete distribution; Casper does not ship all of those components.
Generate and review the actual Casper binary dependency notices before release.
No upstream bundled skills or Matrix components have been adopted.

## Casper modifications

- Removed mixture of agents (`oscar-providers/src/moa.rs`), side questions
  (`side.rs`), verify-on-stop (`verify.rs`), external memory providers
  (`memory_provider.rs`), and image handling (`vision.rs`, image parts on
  messages, tool results, helper inputs, and provider request encoding).
  Model catalogues still record whether a model accepts images.
- `identity.rs` is reduced to Casper's compiled-in SRE persona (`PERSONA`).
  Neither `SOUL.md` nor project instruction files (`AGENTS.md`, `CLAUDE.md`,
  `OSCAR.md`, `.cursorrules`, …) are loaded or discovered.
- Tests for removed features were deleted; affected tests now check that the
  features are absent.

The approval heredoc regression tests also retain four original source files
as fixtures under `oscar-approval/tests/fixtures/upstream/`: the dashboard's
`app.js`, CLI `live.rs`, `docs/hooks.md`, and workspace `Cargo.toml`. They are
test inputs only, not compiled or shipped as features. The test's four paths
were adapted to their fixture locations; its assertions and timing gates were
not weakened.

The providers' test RSA key is a published throwaway fixture, not a credential.
