# Security Policy

## Reporting a vulnerability

1. Please email **security@folderbunker.com**. Do not open a public GitHub issue, pull request or discussion for a security problem.
2. Include what you found, the commit or app version you tested, steps or code to reproduce it, and what an attacker could gain. A proof of concept is welcome but not required.
3. If you want to encrypt your report, ask for our PGP key in a first short email, or use GitHub's private vulnerability reporting ("Report a vulnerability" on the Security tab of this repository).

## What happens next

4. We acknowledge your report within 3 working days.
5. We give you a first assessment (accepted, need more information, or not a vulnerability, with reasons) within 10 working days.
6. We aim to ship a fix within 90 days of your report, sooner for critical issues, and keep you updated along the way.
7. We publish a security advisory once a fix is available, and credit you by name or handle unless you prefer to stay anonymous.
8. Please give us those 90 days before you disclose publicly. If we miss them, tell us, and we will agree a disclosure date with you.

## Scope

9. In scope: this engine (all code in this repository), the vault format in `docs/VAULT_FORMAT.md`, and how the FolderBunker apps for Windows and Mac use them.
10. Especially interesting: recovering plaintext, names or the folder structure from a locked vault; forging or silently altering vault contents; bypassing the password or recovery key; key material left in memory or on disk; differences between apps that break the test vectors.
11. Out of scope: attacks that need an already compromised, unlocked computer; guessing weak passwords; social engineering; denial of service against our website; findings from automated scanners without a demonstrated impact.

## Safe harbour

12. We will not take legal action against research done in good faith that follows this policy: test only on vaults and accounts you own, do not access other people's data, and do not degrade our services.

## Supported versions

13. Security fixes are made for the latest release of the engine and of each FolderBunker app. Vault format version 1 is supported for as long as any app can open it.
