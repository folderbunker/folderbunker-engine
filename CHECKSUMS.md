# App download checksums

1. These are the SHA-256 checksums of the FolderBunker app downloads at https://folderbunker.com/download/. They are published here as well as on the website, so you can check a download against a second, independent place. If your file's checksum does not match the one below, do not open it, and write to security@folderbunker.com.

2. Current downloads:

| File | Version | SHA-256 |
|---|---|---|
| FolderBunker.dmg (Mac, universal: Apple silicon, Intel preview, macOS 26 or later) | 0.2.7 | `75ee9af0c44895c66b98f4cd6234e7ac9123909cc7c9e63c99b5c73fc0ef2eda` |
| FolderBunker.exe (Windows 10 or 11, 64-bit) | 0.3.1 | `bdf5a235934ebedb6fd706ac963776285d5a07c9bc48ff40306745311f06febd` |

3. How to check a download:
   - Mac, in Terminal: `shasum -a 256 ~/Downloads/FolderBunker.dmg`
   - Windows, in PowerShell: `Get-FileHash $HOME\Downloads\FolderBunker.exe -Algorithm SHA256`

4. Both apps use this engine (vault format 2, engine 0.2.0). The apps' user interfaces are not part of this repository. Until the apps are signed with Apple and Microsoft developer certificates, download them only from folderbunker.com.

5. This file is updated with every new app download. Its Git history keeps the checksums of earlier versions.
