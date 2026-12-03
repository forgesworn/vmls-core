# vmls-core

Rust crate of canonical VMLS/1 wire codecs: the outer envelope a box stores, the bucket-padded inner record, the `leaf-binding/1` extension with its BIP-340 and device-credential checks, the one-time KeyPackage capability record, exporter-based derivations and the send-lane decision table. It deliberately does not implement MLS. Byte layouts and strict Ed25519 verification are fixed by known-answer vectors and a hostile-input suite, so do not change them casually. Default builds support hosted callers; with default features off it is `no_std` plus `alloc`. Status is pre-release, not independently audited, and the contract is a draft pending independent review. This repository is generated from the maintainers' working tree; changes are made there and copied here.

**Needs:** Rust (no_std plus alloc with default features off). No network, no money, no account, no Nostr, no Lightning; it only encodes, decodes and verifies byte layouts.

## Build & Test

Run from the repository root. The crate is in `vmls-core/`.

| Command | Purpose |
|---------|---------|
| `cargo test --manifest-path vmls-core/Cargo.toml --locked` | Run the codec and vector tests (CI) |
| `cargo test --manifest-path vmls-core/Cargo.toml --no-default-features --locked` | Same vectors without std (CI) |
| `cargo fmt --manifest-path vmls-core/Cargo.toml --check` | Formatting check (CI) |
| `cargo check --manifest-path vmls-core/Cargo.toml --lib --locked` | Build check, also with `--no-default-features` (CI, on Rust 1.87.0 and 1.94.1) |
| `cargo check --manifest-path vmls-core/Cargo.toml --no-default-features --target thumbv7em-none-eabi --lib --locked` | Bare-metal target check (CI; needs `rustup target add thumbv7em-none-eabi`) |
| `cargo check --manifest-path vmls-core/Cargo.toml --tests --target i686-unknown-linux-gnu --locked` | Hosted 32-bit test compile (CI; needs that target) |
| `cargo audit --file vmls-core/Cargo.lock` | Dependency audit (CI; needs `cargo install cargo-audit --locked`) |
| `node vectors/verify-vmls.mjs` | Dependency-free independent reader of all 11 vector suites (Node 20+); must print `PASS 11 suites, 29170 independent assertions` |
| `node vectors/generate-vmls.mjs` | Regenerate vectors and compare content and bytes; must print `PASS 11 vector files regenerated` |

The README also gives `cd vmls-core && cargo test` and `cargo test --no-default-features`. CI also checks that each contract vector's SHA-256 matches the table in `VMLS-1.md`. There is no clippy step.

## Structure

```
vmls-core/
  Cargo.toml, Cargo.lock   crate manifest (edition 2024, rust-version 1.87, publish = false)
  src/                     binding, capability, cbor, derive, error, evidence, lane,
                           manifest, receipt, record, witness, allocation_witness, lib
  tests/                   vectors.rs, hostile.rs, design_vectors.rs, allocation_witness.rs, common/
  vectors/                 11 *-v1.json vector suites
vectors/                   device-credential.json, verify-vmls.mjs, generate-vmls.mjs
VMLS-1.md                  wire contract (draft)
AUDIT-INTEROP.md           baseline, independent procedures, review checklist
reviews/                   review records
.github/workflows/vmls-core.yml
```

## Conventions

- British English in prose and comments.
- Default features off must keep compiling for `no_std` plus `alloc`; the same canonical layouts and strict verifier apply in both modes.
- Cargo is run with `--locked`; keep `Cargo.lock` consistent.
- The independent Node reader and generator are dependency-free and test-only; their secp256k1 arithmetic is not constant-time and handles public fixtures only.
- Declared Rust floor is 1.87; CI also pins 1.94.1.

## Key Files

| File | Purpose |
|------|---------|
| `VMLS-1.md` | Wire formats, derivations, verification rules, error codes; holds the vector hash table |
| `AUDIT-INTEROP.md` | Reproducible baseline and review checklist |
| `vmls-core/src/lib.rs` | Crate root |
| `vmls-core/vectors/*.json` | Known-answer vectors |
| `vectors/verify-vmls.mjs` | Independent vector reader |
| `vectors/generate-vmls.mjs` | Independent vector regeneration |

## Common Pitfalls

- Do not edit vector files or their expected values to make a test pass. Each file's SHA-256 is recorded in `VMLS-1.md` and checked in CI.
- Use `node vectors/generate-vmls.mjs --write` only for a deliberate versioned fixture change; it reports files written, not compatibility equality.
- BIP-340 credential signatures are verified, not regenerated, because their auxiliary data is random.
- A `thumbv7em-none-eabi` compile does not prove constrained-device image size, stack use or runtime acceptance.
- Do not add a std-only path, RNG or default-feature dependency that breaks `no_std` builds.
- Changes belong in the upstream working tree; do not expect edits here to persist.
