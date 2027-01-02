# Fuzzing the FolderBunker engine

1. These targets throw malformed input at every parser and decryptor in the engine. None may panic, hang or use unbounded memory; bad input must only ever give an error.

| Target | What it feeds |
| --- | --- |
| `config` | `vault.fbk.json` text: parsing, the canonical form the config MAC covers, unlocking a tampered config |
| `manifest` | folder manifests (`dir.fbm`), plain and sealed |
| `state` | the state file (`vault.fbs`), plain and sealed |
| `file_decrypt` | encrypted file contents, random and with single bytes flipped |
| `names` | encrypted names as found on disk, and name encryption |
| `bunker` | .bunker files (versions 1 and 2), random and with single bytes changed |
| `bunker_inside` | version 2 .bunker files with a valid password and made-up contents: what someone who knows the password could send |
| `recovery_key` | recovery keys as a person might type them |

2. Run one (needs Rust nightly and `cargo install cargo-fuzz`):

```sh
cd fuzz
cargo +nightly fuzz run manifest -- -max_total_time=600
```

   `seeds/` has starting inputs for `bunker_inside`: `cargo +nightly fuzz run bunker_inside corpus/bunker_inside seeds/bunker_inside`.

3. CI runs each target for 60 seconds on every change (`.github/workflows/ci.yml`). Longer runs are welcome; please report a crash as described in `SECURITY.md`.
