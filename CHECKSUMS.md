# App download checksums

1. These are the SHA-256 checksums of the FolderBunker app downloads at https://folderbunker.com/download/. They are published here as well as on the website, so you can check a download against a second, independent place. If your file's checksum does not match the one below, do not open it, and write to security@folderbunker.com.

2. Current downloads:

| File | Version | SHA-256 |
|---|---|---|
| FolderBunker.dmg (Mac, universal: Apple silicon, Intel preview, macOS 26 or later) | 0.2.15 (signed and notarized, built from claude/mac-website-0.2.15 78a2011) | `d77ab2f9a76676f8b25dcde3aa1fdb6ccf6ee2753bc454430ee812e033f94ac5` |
| FolderBunker.exe (Windows 10 or 11, 64-bit) | 0.3.11 (signed, built from claude/windows-0.3.11 160a6fe) | `3936258eba5447272335a9e11948bd7a759503537808421de8e899729c3de35f` |

3. How to check a download:
   - Mac, in Terminal: `shasum -a 256 ~/Downloads/FolderBunker.dmg`
   - Windows, in PowerShell: `Get-FileHash $HOME\Downloads\FolderBunker.exe -Algorithm SHA256`

4. Both apps use this engine and vault format 2. Windows 0.3.11 and Mac 0.2.15 are built on engine 0.2.3 (with small fixes to how folders are listed, and support for .bunker files, whose format is in docs/BUNKER_FORMAT.md; that code is not in this repository yet), which opens a password with letters such as ü or ş however it was typed or pasted (VAULT_FORMAT.md 3.4.6). The apps' user interfaces are not part of this repository. The Mac app is signed with the Apple Developer ID "Developer ID Application: Alper Nese (LJ579PJY74)" and notarized by Apple; on a Mac you can check this with `spctl -a -vvv -t open --context context:primary-signature ~/Downloads/FolderBunker.dmg`. The Windows app is signed by "Alper Nese" through Microsoft Artifact Signing; on Windows, right-click FolderBunker.exe, choose Properties, then Digital Signatures to see it. Download both only from folderbunker.com.

5. This file is updated with every new app download. Its Git history keeps the checksums of earlier versions.
