# App download checksums

1. These are the SHA-256 checksums of the FolderBunker app downloads at https://folderbunker.com/download/. They are published here as well as on the website, so you can check a download against a second, independent place. If your file's checksum does not match the one below, do not open it, and write to security@folderbunker.com.

2. Current downloads:

| File | Version | SHA-256 |
|---|---|---|
| FolderBunker.dmg (Mac, universal: Apple silicon, Intel preview, macOS 26 or later) | 0.2.16 (signed and notarized, built from claude/mac-website-0.2.16 29ccc40) | `2d0f9a72f37d7b58bb0540a45ca668f2df9ee50aa2a3902aaa1bb2b23597371e` |
| FolderBunker.exe (Windows 10 or 11, 64-bit) | 0.3.13 (signed, built from claude/project-thread-ruzk7t-windows-icon 447cb80) | `9acddd688ce22ddbf8eecb06b4af2db010fe742e1fdddb3c06818c45d3008f8c` |

3. How to check a download:
   - Mac, in Terminal: `shasum -a 256 ~/Downloads/FolderBunker.dmg`
   - Windows, in PowerShell: `Get-FileHash $HOME\Downloads\FolderBunker.exe -Algorithm SHA256`

4. Both apps use this engine and vault format 2. Windows 0.3.13 is built on engine 0.2.4 with newer engine changes and support for .bunker and ZIP files. Mac 0.2.16 is built on engine 0.2.4 with newer engine changes and support for .bunker and ZIP files. Code that is newer than this repository will be added here later. The .bunker format is described in docs/BUNKER_FORMAT.md. Both apps open a password with letters such as ü or ş however it was typed or pasted (VAULT_FORMAT.md 3.4.6). The apps' user interfaces are not part of this repository. The Mac app is signed with the Apple Developer ID "Developer ID Application: Alper Nese (LJ579PJY74)" and notarized by Apple; on a Mac you can check this with `spctl -a -vvv -t open --context context:primary-signature ~/Downloads/FolderBunker.dmg`. The Windows app is signed by "Alper Nese" through Microsoft Artifact Signing; on Windows, right-click FolderBunker.exe, choose Properties, then Digital Signatures to see it. Download both only from folderbunker.com.

5. This file is updated with every new app download. Its Git history keeps the checksums of earlier versions.
