# FolderBunker Engine

[![CI](https://github.com/folderbunker/folderbunker-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/folderbunker/folderbunker-engine/actions/workflows/ci.yml)
[![CodeQL](https://github.com/folderbunker/folderbunker-engine/actions/workflows/codeql.yml/badge.svg)](https://github.com/folderbunker/folderbunker-engine/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/folderbunker/folderbunker-engine/badge)](https://scorecard.dev/viewer/?uri=github.com/folderbunker/folderbunker-engine)

The open-source encryption engine behind [FolderBunker](https://folderbunker.com): the code that turns your files into a vault, and the exact byte-level rulebook every FolderBunker app follows.

## Why this is public

1. FolderBunker asks you to trust it with your most private files. You should not have to take our word for how they are protected, so the part that touches keys and encrypted bytes is published here, in full, under the GNU GPL v3.
2. Anyone can read this code, build it, and check that it contains no backdoor, no key escrow and no "phone home". The engine makes no network connections at all.
3. The FolderBunker apps for Windows and Mac both write the same vault format. The shared test vaults in `tests/vectors/` let anyone confirm that every app encrypts and decrypts identically (see [docs/TEST_VECTORS.md](docs/TEST_VECTORS.md)).
4. The apps themselves (windows, tray icon, file browser, settings, Premium) are separate products and are not in this repository.

## What is in here

| Path | What it does |
| --- | --- |
| `docs/VAULT_FORMAT.md` | The vault format, version 2: every key, every byte, every file on disk, plus the whole-vault integrity check, re-key and the upgrade from version 1. |
| `docs/BUNKER_FORMAT.md` | The .bunker file format, versions 1 and 2: files and folders packed into one encrypted file that can be sent to someone. |
| `docs/SAFETY_PASSWORDS.md` | Optional decoy and terminator passwords (iPhone): the extra slots file, the decoy vaults and what a terminator password erases. |
| `docs/SECURITY_WHITEPAPER.md` | The security whitepaper: the design in plain language, what it resists and what it does not. |
| `src/vault.rs` | Vault config, master key, password slot (Argon2id) and recovery slot. |
| `src/hybrid.rs` | Hybrid post-quantum key wrapping: X25519 + ML-KEM-1024 (FIPS 203), combined with HKDF-SHA-256. |
| `src/names.rs` | Encrypted file and folder names (AES-256-SIV). |
| `src/tree.rs` | Encrypted folder structure, so the vault reveals no names or layout. |
| `src/file.rs` | Encrypted file contents: AES-256-GCM in 64 KiB chunks, with truncation and reordering detection, and partial reads for video playback (`decrypt_range`). |
| `src/bunker.rs` | Makes and opens .bunker files (versions 1 and 2), on the same building blocks as the vault. |
| `src/integrity.rs` | Whole-vault integrity (format 2): sealed folder manifests and a sealed vault state, so deleted, swapped or rolled-back files are detected. |
| `src/local.rs` | What each computer remembers about a vault (last seen state, config backup, crash journal). |
| `src/store.rs` | Creating, opening, checking, upgrading and re-keying a vault on disk, with safe resume after a crash. |
| `src/nuke.rs` | Secure delete (crypto-shredding plus overwrite). |
| `src/safety.rs` | Decoy and terminator passwords: extra password slots tried with one Argon2id, decoy vaults up to two levels deep, and the terminator erase. |
| `src/bin/fbvault.rs` | `fbvault`, a small command-line tool to create and read vaults and .bunker files. |
| `ffi/` | A C interface to the engine, used by the Mac app (Swift). |
| `fuzz/` | Fuzz tests for every parser and for decryption (cargo-fuzz). |
| `tests/vectors/` | Reference vaults: format 1 (Rust and Mac), format 2, an interrupted re-key and four tampered vaults, and .bunker files (`bunker-v1`, `bunker-v2`). |

## How your files are protected (summary)

5. Each vault has a random 256-bit master key. It is never stored in plain form.
6. Your password unlocks it through Argon2id (1 GiB of memory per guess by default, 2 GiB optional), which makes password guessing slow and expensive even on specialised hardware.
7. The recovery key unlocks it through a hybrid wrap: an attacker must break both X25519 (classical) and ML-KEM-1024 (post-quantum, NIST FIPS 203) to recover it.
8. File contents use AES-256-GCM with a fresh random key per file. Names use AES-256-SIV. Folder structure is hidden behind HMAC-derived storage paths.
9. What stays visible: approximate file sizes, the number of files per folder, and modification times set by your operating system. Details are in `docs/VAULT_FORMAT.md`, section 1.2.
10. Since format 2, the vault also protects itself as a whole. The settings file carries a MAC, every folder has a sealed list of what it should contain, and a sealed counter detects an old copy of the vault put back in place. Deleted, swapped, re-added or rolled-back files are reported when the vault is unlocked (`docs/VAULT_FORMAT.md`, section 6).
11. "Re-key" replaces the master key and re-encrypts every file, for example after a device was lost. It can be interrupted at any time and resumed safely (`docs/VAULT_FORMAT.md`, section 7).

## Honest limits

12. Outside review is welcome: verified security bugs are rewarded (see Security below), and every parser is fuzz tested.
13. "Post-quantum" applies to the recovery-key wrap (ML-KEM-1024). Everything else uses 256-bit symmetric keys (AES-256, HMAC-SHA-256), which are considered safe against known quantum attacks. A weak password is still a weak password: no algorithm can protect a vault whose password can be guessed.
14. Encryption protects files at rest. It does not protect a computer that is already infected while the vault is unlocked.
15. The integrity check can tell that a vault was changed outside FolderBunker, but it cannot undo the change. Someone with access to your vault folder can still delete it; keep a backup.
16. Rollback of the whole vault is detected on a computer that has opened the vault before. A computer seeing the vault for the first time has nothing to compare against.

## Build and test

17. Install Rust (stable, 1.85 or later) from <https://rustup.rs>, then:

```sh
cargo test --release
```

18. This runs the unit tests and the cross-platform test-vector tests. All of them must pass on Windows, macOS and Linux.

19. Try the command-line tool (the password is read from `FB_PASSWORD` or asked for):

```sh
cargo run --release --bin fbvault -- create ./my-vault
cargo run --release --bin fbvault -- put    ./my-vault / ./some-file.pdf
cargo run --release --bin fbvault -- ls     ./my-vault
cargo run --release --bin fbvault -- get    ./my-vault some-file.pdf ./out.pdf
cargo run --release --bin fbvault -- bunker-pack   ./to-send.bunker ./some-file.pdf
cargo run --release --bin fbvault -- bunker-unpack ./to-send.bunker ./opened
```

Unpack into a new, empty folder: `bunker-unpack` follows links that are already in the output folder, keeps the files it has finished if a later one fails, and does not check the free space first.

20. Run the fuzz tests (needs Rust nightly and `cargo install cargo-fuzz`); see [fuzz/README.md](fuzz/README.md):

```sh
cargo +nightly fuzz run manifest -- -max_total_time=60
```

21. Build the C library used by the Mac app: `cargo build --release --manifest-path ffi/Cargo.toml`. The header is `ffi/include/folderbunker.h`.

## Security

22. Found a vulnerability? Please report it privately to **security@folderbunker.com** and do not open a public issue. See [SECURITY.md](SECURITY.md).
23. Bug bounty: every verified security or cryptography bug earns a free FolderBunker Family Vault lifetime licence and a place in the Hall of Fame below. The rules are in [SECURITY.md](SECURITY.md).

## Hall of Fame

24. People who found and responsibly reported a verified security bug. Thank you.

| Name | Finding | Fixed in |
| --- | --- | --- |
| *Be the first.* | | |

## Licence

25. Copyright (C) 2026 The FolderBunker authors.
26. This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
27. "FolderBunker" and the FolderBunker logo are trademarks and are not covered by this licence. A fork must use a different name.
28. Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
