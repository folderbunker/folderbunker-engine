# Contributing

1. Thank you for helping. Bug reports, reviews of the vault format and pull requests are all welcome. Security problems go to security@folderbunker.com, never to a public issue (see SECURITY.md).
2. Before a pull request: run `cargo test --release` and `cargo clippy`, and keep every test vector passing. Never regenerate an existing test vector.
3. A change to bytes on disk is a format change: it needs a new format version, an update to `docs/VAULT_FORMAT.md`, and new test vectors.
4. Contributor agreement: this engine is licensed under the GPL v3, and FolderBunker also ships it inside its own apps. So that we can keep doing both, contributions are accepted under the Contributor License Agreement in `CLA.md` (to be published before the first outside contribution is merged). You keep the copyright to your work.
5. Please keep pull requests small and explain the security reasoning behind any change to cryptographic code.
