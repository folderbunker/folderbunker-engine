# FolderBunker Engine

The open-source encryption engine behind [FolderBunker](https://folderbunker.com): the code that turns your files into a vault, and the exact byte-level rulebook every FolderBunker app follows.

## Why this is public

1. FolderBunker asks you to trust it with your most private files. You should not have to take our word for how they are protected, so the part that touches keys and encrypted bytes is published here, in full, under the GNU GPL v3.
2. Anyone can read this code, build it, and check that it contains no backdoor, no key escrow and no "phone home". The engine makes no network connections at all.
3. The FolderBunker apps for Windows and Mac both write the same vault format. The shared test vaults in `tests/vectors/` let anyone confirm that every app encrypts and decrypts identically (see [docs/TEST_VECTORS.md](docs/TEST_VECTORS.md)).
4. The apps themselves (windows, tray icon, file browser, settings, Premium) are separate products and are not in this repository.

## What is in here

| Path | What it does |
| --- | --- |
| `docs/VAULT_FORMAT.md` | The vault format, version 1: every key, every byte, every file on disk. |
| `docs/SECURITY_WHITEPAPER.md` | The security whitepaper: the design in plain language, what it resists and what it does not. |
| `src/vault.rs` | Vault config, master key, password slot (Argon2id) and recovery slot. |
| `src/hybrid.rs` | Hybrid post-quantum key wrapping: X25519 + ML-KEM-1024 (FIPS 203), combined with HKDF-SHA-256. |
| `src/names.rs` | Encrypted file and folder names (AES-256-SIV). |
| `src/tree.rs` | Encrypted folder structure, so the vault reveals no names or layout. |
| `src/file.rs` | Encrypted file contents: AES-256-GCM in 64 KiB chunks, with truncation and reordering detection. |
| `src/store.rs` | Creating, opening and safely re-keying a vault on disk. |
| `src/nuke.rs` | Secure delete (crypto-shredding plus overwrite). |
| `src/bin/fbvault.rs` | `fbvault`, a small command-line tool to create and read vaults. |
| `tests/vectors/` | Reference vaults made by the Rust engine and by the Mac app. |

## How your files are protected (summary)

5. Each vault has a random 256-bit master key. It is never stored in plain form.
6. Your password unlocks it through Argon2id (1 GiB of memory per guess by default, 2 GiB optional), which makes password guessing slow and expensive even on specialised hardware.
7. The recovery key unlocks it through a hybrid wrap: an attacker must break both X25519 (classical) and ML-KEM-1024 (post-quantum, NIST FIPS 203) to recover it.
8. File contents use AES-256-GCM with a fresh random key per file. Names use AES-256-SIV. Folder structure is hidden behind HMAC-derived storage paths.
9. What stays visible: approximate file sizes, the number of files per folder, and modification times set by your operating system. Details are in `docs/VAULT_FORMAT.md`, section 1.2.

## Honest limits

10. This engine has not yet had an independent security audit. One is planned; until then, treat it as unaudited software.
11. "Post-quantum" applies to the recovery-key wrap (ML-KEM-1024). Everything else uses 256-bit symmetric keys (AES-256, HMAC-SHA-256), which are considered safe against known quantum attacks. A weak password is still a weak password: no algorithm can protect a vault whose password can be guessed.
12. Encryption protects files at rest. It does not protect a computer that is already infected while the vault is unlocked.

## Build and test

13. Install Rust (stable, 1.85 or later) from <https://rustup.rs>, then:

```sh
cargo test --release
```

14. This runs the unit tests and the cross-platform test-vector tests. All of them must pass on Windows, macOS and Linux.

15. Try the command-line tool (the password is read from `FB_PASSWORD` or asked for):

```sh
cargo run --release --bin fbvault -- create ./my-vault
cargo run --release --bin fbvault -- put    ./my-vault / ./some-file.pdf
cargo run --release --bin fbvault -- ls     ./my-vault
cargo run --release --bin fbvault -- get    ./my-vault some-file.pdf ./out.pdf
```

## Security

16. Found a vulnerability? Please report it privately to **security@folderbunker.com** and do not open a public issue. See [SECURITY.md](SECURITY.md).

## Licence

17. Copyright (C) 2026 The FolderBunker authors.
18. This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
19. "FolderBunker" and the FolderBunker logo are trademarks and are not covered by this licence. A fork must use a different name.
20. Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
