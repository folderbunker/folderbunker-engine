# Cross-platform test vectors

## What they prove

1. Every FolderBunker app (Windows, Mac) must read and write exactly the same vault format. The test vaults in `tests/vectors/` are the reference: if an app opens them and gets back the exact original files, it follows the format.
2. Two vaults are published, each made by a different implementation:

| Vault | Made by | Contents |
| --- | --- | --- |
| `tests/vectors/v1-basic` | this Rust engine | `hello.txt`, and a file of exactly 64 KiB with a Unicode name inside nested folders |
| `tests/vectors/v1-mac` | the Mac app (Swift) | the same plain files |

3. Each vector folder holds `vault/` (the encrypted vault), `plain/` (the original files) and `recovery.txt` (the vault's recovery key, published on purpose).
4. The password of every test vault is `folderbunker-test-vector`. These vaults were made with a deliberately cheap password cost so tests run fast; real vaults use 1 GiB or more.

## Check them yourself, with this engine

5. Install Rust from <https://rustup.rs>, clone this repository, and run:

```sh
cargo test --release --test vectors
```

6. You should see four tests pass: each vault opened by password and by recovery key, with every decrypted file compared byte for byte against `plain/`.
7. The same check runs automatically on Windows, macOS and Linux for every change (see `.github/workflows/ci.yml`).

## Check them by hand, with the command-line tool

8. List and extract a test vault:

```sh
export FB_PASSWORD=folderbunker-test-vector
cargo run --release --bin fbvault -- ls  tests/vectors/v1-mac/vault
cargo run --release --bin fbvault -- get tests/vectors/v1-mac/vault hello.txt /tmp/hello.txt
cmp /tmp/hello.txt tests/vectors/v1-mac/plain/hello.txt && echo identical
```

9. On Windows PowerShell, use `$env:FB_PASSWORD = "folderbunker-test-vector"` and `fc.exe /b` instead of `cmp`.

## Check them in the FolderBunker apps

10. Copy a `vault/` folder to the computer, choose "Open an existing vault" in the app, and unlock it with the password above, or with the recovery key from `recovery.txt`.
11. The app must show the same files and folders as `plain/`, and opened files must be identical to the originals.

## Writing your own implementation

12. You are welcome to write a compatible reader or writer in another language from `docs/VAULT_FORMAT.md` alone. Your implementation is correct for version 1 when it opens both vaults by password and by recovery key, and when a vault it creates passes the `vectors` test after you add it as a new folder under `tests/vectors/`.
13. Please open a pull request if you would like your vault added as a new vector, and say which implementation made it.

## Rules for maintainers

14. Never regenerate an existing vector. A vector that changes is no longer evidence of compatibility.
15. A new vector is added for every new format feature (next planned: a vault left in the middle of a re-key, `VAULT_FORMAT.md` 3.11).
16. Any change to bytes on disk needs a new format version and new vectors; the old vectors must keep passing.
