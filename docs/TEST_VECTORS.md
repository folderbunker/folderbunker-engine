# Cross-platform test vectors

## What they prove

1. Every FolderBunker app (Windows, Mac) must read and write exactly the same vault format. The test vaults in `tests/vectors/` are the reference: if an app opens them and gets back the exact original files, it follows the format.
2. These vaults are published:

| Vault | Format | Made by | What it checks |
| --- | --- | --- | --- |
| `tests/vectors/v1-basic` | 1 | this Rust engine | `hello.txt`, and a file of exactly 64 KiB with a Unicode name inside nested folders |
| `tests/vectors/v1-mac` | 1 | the Mac app (Swift) | the same plain files |
| `tests/vectors/v2-basic` | 2 | this Rust engine | the same plain files, with config MAC, folder manifests and vault state; the unlock check must be clean |
| `tests/vectors/v2-rekey-interrupted` | 2 | this Rust engine | a re-key stopped halfway; it must open with the old password, then resume and open with the new one |
| `tests/vectors/v2-tampered/*` | 2 | this Rust engine | four vaults changed on purpose; each has `expected.txt` saying exactly what every app must report |

3. Each vector folder holds `vault/` (the encrypted vault), `plain/` (the original files) and `recovery.txt` (the vault's recovery key, published on purpose).
4. The password of every test vault is `folderbunker-test-vector`. The new password of `v2-rekey-interrupted` is `folderbunker-test-vector-2`. These vaults were made with a deliberately cheap password cost so tests run fast; real vaults use 1 GiB or more.
5. The four tampered vaults are: `deleted-file` (a file removed outside the app), `re-added-file` (a deleted file's old encrypted copy put back), `rolled-back-file` (a newer file replaced by its older encrypted copy) and `recovery-key-swapped` (the settings file's recovery public key replaced). A format 2 implementation must detect each one as its `expected.txt` describes.
6. The format 1 vaults also check the upgrade: an implementation of format 2 must upgrade a copy of each in place, then report a clean check and the same files.

## Check them yourself, with this engine

7. Install Rust from <https://rustup.rs>, clone this repository, and run:

```sh
cargo test --release --test vectors
```

8. You should see seven tests pass (and one ignored, the generator): each vault opened by password and by recovery key, with every decrypted file compared byte for byte against `plain/`, the interrupted re-key resumed, and every tampered vault reported as expected.
9. The same check runs automatically on Windows, macOS and Linux for every change (see `.github/workflows/ci.yml`).

## Check them by hand, with the command-line tool

10. List and extract a test vault:

```sh
export FB_PASSWORD=folderbunker-test-vector
cargo run --release --bin fbvault -- ls  tests/vectors/v1-mac/vault
cargo run --release --bin fbvault -- get tests/vectors/v1-mac/vault hello.txt /tmp/hello.txt
cmp /tmp/hello.txt tests/vectors/v1-mac/plain/hello.txt && echo identical
```

11. On Windows PowerShell, use `$env:FB_PASSWORD = "folderbunker-test-vector"` and `fc.exe /b` instead of `cmp`.

## Check them in the FolderBunker apps

12. Copy a `vault/` folder to the computer, choose "Open an existing vault" in the app, and unlock it with the password above, or with the recovery key from `recovery.txt`.
13. The app must show the same files and folders as `plain/`, and opened files must be identical to the originals.

## Writing your own implementation

14. You are welcome to write a compatible reader or writer in another language from `docs/VAULT_FORMAT.md` alone. Your implementation is correct for version 1 when it opens both version 1 vaults by password and by recovery key, and for version 2 when it also passes every version 2 vector, and when a vault it creates passes the `vectors` test after you add it as a new folder under `tests/vectors/`.
15. Please open a pull request if you would like your vault added as a new vector, and say which implementation made it.

## Rules for maintainers

16. Never regenerate an existing vector. A vector that changes is no longer evidence of compatibility.
17. A new vector is added for every new format feature. Format 2 added `v2-basic`, `v2-rekey-interrupted` and `v2-tampered`.
18. Any change to bytes on disk needs a new format version and new vectors; the old vectors must keep passing.

## .bunker files

19. `tests/vectors/bunker-v1/` and `bunker-v2/` hold .bunker files in versions 1 and 2 of the format (`docs/BUNKER_FORMAT.md`), made with the same cheap password cost as the vaults above:

| File | What it checks |
| --- | --- |
| `password.bunker` | opens with the password `folderbunker-test-vector`; the version 1 file was made with the engine released in FolderBunker 1.8 for iPhone |
| `id.bunker` | opens with the FolderBunker ID whose secret seed is in `bunker-v1/id-seed.txt` (published on purpose) |
| `damaged/*` | `password.bunker` with one change each: a word in its first line, a byte of its contents, a byte of its list of contents, an extra byte at the end and, in version 2, the end cut off. Every one must be refused |

20. All of them hold what is in `bunker-v1/plain/`, plus one empty folder named `Empty folder`. Check them with:

```sh
cargo test --release --test bunker_vectors
FB_PASSWORD=folderbunker-test-vector cargo run --release --bin fbvault -- bunker-unpack tests/vectors/bunker-v2/password.bunker ./opened
```
