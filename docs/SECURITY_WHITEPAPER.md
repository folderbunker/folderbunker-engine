# FolderBunker Security Whitepaper

Version 2.3 · 12 December 2026 · Vault format 2 · Engine 0.2.3


## 1. Summary

**1.1** FolderBunker turns one folder into an encrypted vault. Every file inside it is encrypted on your own device before it is written to disk, with its own random key. File and folder names, and the shape of the folder tree, are encrypted too. Since format 2 the vault also protects itself as a whole: deleting, swapping, putting back or rolling back files, or tampering with the settings file, is detected when the vault is unlocked. Nothing is sent to FolderBunker: there is no account, no server copy of your files and no copy of your keys.

**1.2** This paper describes exactly how that works, so that you, or anyone you trust, can check it. It names every algorithm and parameter, explains which attacks the design resists, and lists, just as plainly, what it does not protect against.

**1.3** The building blocks, in one line each:

| Purpose | Algorithm | Standard |
|---|---|---|
| File contents | AES-256-GCM, a new random 256-bit key per file, 64 KiB chunks | NIST SP 800-38D |
| File and folder names | AES-256-SIV (deterministic authenticated encryption) | RFC 5297 |
| Folder structure | HMAC-SHA-256 storage paths | RFC 2104, FIPS 180-4 |
| Key derivation | HKDF-SHA-256 | RFC 5869 |
| Password | Argon2id v1.3, 1 GiB memory per guess (2 GiB optional) | RFC 9106 |
| Recovery key | Hybrid X25519 + ML-KEM-1024 | RFC 7748, NIST FIPS 203 |
| Whole-vault integrity | HMAC-SHA-256 over the settings file; AES-256-GCM sealed folder manifests forming a SHA-256 hash tree; a sealed change counter | RFC 2104, RFC 8785, FIPS 180-4 |

**1.4** In short: a 256-bit random master key protects everything. Your password unlocks it through deliberately slow, memory-hard hashing. A printed recovery key unlocks it through a hybrid of classical and post-quantum public-key cryptography, so an attacker would have to break both.

**1.5** **Every way into a copied vault is quantum-resistant.** Quantum computers threaten public-key cryptography (RSA, elliptic curves), not symmetric encryption or password hashing. The password path uses no public-key cryptography at all, only Argon2id and AES-256-GCM, so there is nothing in it for a quantum computer to break. The recovery path is the only one stored in the vault that uses public-key cryptography, and there it is protected by NIST's post-quantum ML-KEM-1024 alongside X25519. There is no third way in: no fingerprint, face or device PIN unlock (5.15).

## 2. Scope and status

**2.1** This paper covers vault format version 2, as specified byte by byte in `docs/VAULT_FORMAT.md`, and the FolderBunker engine version 0.2.3 (Rust, licensed GPL-3.0-or-later). It also describes how the FolderBunker apps for Windows (version 0.3 and later) and Mac (version 0.2 and later) use that engine; earlier app versions use format 1, described in whitepaper 1.3. Format 2 keeps every byte of format 1 and adds whole-vault integrity (section 7A) and re-keying (8.8). Format 1 vaults still open, and are upgraded in place on request, without re-encrypting any file (8.10).

**2.2** From those versions on, both apps run the same Rust engine: the Windows app links it directly, and the Mac app calls it through a small C interface (`ffi/` in the engine repository). The Mac app's earlier Swift implementations of Argon2id and AES-SIV are retired, so there is one implementation of the cryptography to review, not two.

**2.3** Shared reference vaults ("test vectors") are part of the engine's test suite: format 1 vaults made by the Rust engine and by the earlier Swift implementation, a format 2 vault, a vault left in the middle of a re-key, and four deliberately tampered vaults, each with a note of exactly what an app must report. Every app must pass all of them. This is checked automatically on Windows, macOS and Linux.

**2.4** Status, stated plainly: the engine and format have **not yet had an independent security audit**. One is planned, and its report will be published. Until then, FolderBunker should be treated as unaudited software. Meanwhile, every parser and the decryption code are fuzz tested continuously (11.4), and verified security bugs are rewarded (section 12).

## 3. Threat model

**3.1** FolderBunker is designed to protect your files from someone who gets a copy of the encrypted vault folder while it is locked. That includes:

- someone who steals or finds your laptop, USB stick or backup drive;
- your cloud storage provider (iCloud Drive, OneDrive, Google Drive, Dropbox), anyone who breaks into it, or anyone it is compelled to hand data to;
- anyone who gets an old copy of the vault from a backup or sync history;
- an attacker with large computing resources, including GPU and ASIC password-cracking rigs, and, for the recovery-key wrap, a future large quantum computer.

**3.2** Against such an attacker, the goals are:

- **Confidentiality.** File contents, file names, folder names and the folder tree cannot be read without the password or the recovery key.
- **Integrity of each file.** Any change to an encrypted file, including cutting it short or reordering its chunks, is detected, and the file refuses to open instead of returning altered data.
- **Integrity of the whole vault (format 2).** Deleting a file or folder, putting back a deleted or older encrypted copy, swapping two files' contents, rolling the whole vault back to an earlier copy, or changing the settings file is detected and reported when the vault is unlocked or the file is opened (section 7A).
- **No back door.** There is no master password, key escrow or server-side copy of any key. Nobody at FolderBunker can open your vault, and cannot help anyone else do so.

**3.3** FolderBunker does **not** defend against the following. These limits are explained further in section 10.

- Malware, a malicious administrator or a person at the keyboard on a device **while the vault is unlocked**. While unlocked, files are readable by design.
- A guessable password. Slow hashing makes each guess expensive, but it cannot save a password that is among the first few billion an attacker would try.
- Someone who has your recovery key. It is a full key to the vault.
- Copies of your files made outside the vault: originals left elsewhere, files saved to other folders by other apps, printouts, email attachments.
- Someone who can write to the vault folder deleting or corrupting it. Format 2 detects such changes; it cannot prevent or undo them. Backups are your protection there.

## 4. Keys

**4.1** **Master key.** Each vault has one master key: 32 bytes (256 bits) from the operating system's cryptographically secure random number generator. It is never written to disk in plain form; it is stored only in wrapped (encrypted) form, once for each way of unlocking the vault (section 5).

**4.2** **Derived keys.** Working keys are derived from the master key with HKDF-SHA-256 (empty salt), each with its own label, so that compromising one use never reveals another. Format 2 adds the last three:

| Key | Length | HKDF info label | Used for |
|---|---|---|---|
| Content key | 32 bytes | `FolderBunker v1 content key` | wrapping each file's key; sealing folder ids |
| Name key | 64 bytes | `FolderBunker v1 name key` | AES-256-SIV encryption of names |
| Dir path key | 32 bytes | `FolderBunker v1 dir path key` | HMAC for storage folder paths |
| Config MAC key | 32 bytes | `FolderBunker v2 config mac key` | HMAC over the settings file (7A.2) |
| Manifest key | 32 bytes | `FolderBunker v2 manifest key` | sealing folder manifests and the vault state (7A.3, 7A.4) |
| Previous key | 32 bytes | `FolderBunker v2 previous key` | during a re-key only: sealing the old master key (8.8) |

**4.3** **File keys.** Every file gets its own fresh random 256-bit key, stored in the file's header wrapped by the content key (section 6). Two files never share a key.

**4.4** **Randomness.** All keys, salts and nonces come from the operating system's secure random source (`OsRng` in the Rust engine, which every app uses).

**4.5** **Key handling in memory.** The engine keeps the master key and file keys in buffers that are overwritten with zeros when they are no longer needed (Rust `zeroize`). The Argon2id working memory is also wiped after use.

## 5. Unlocking: password and recovery key

**5.1** The vault's configuration file, `vault.fbk.json`, holds one wrapped copy of the master key per unlock method ("slot"). Version 1 apps create two slots: a password slot and a recovery slot.

**5.2** **Slot binding.** Each wrapped copy is sealed with AES-256-GCM and associated data that names the vault, the key generation and the slot: `FolderBunker v1 vault <vault id> epoch <key epoch> slot <kind>`. A wrapped key copied from one vault, generation or slot into another fails to open.

### Password slot

**5.3** The password is turned into a 256-bit key-encryption key with **Argon2id version 1.3** (RFC 9106), using a fresh random 16-byte salt per slot. That key seals the master key with AES-256-GCM (random 96-bit nonce, 128-bit tag). The password is first put in Unicode NFC form, so a password with letters such as ü, ş or é opens the vault whichever way the keyboard, system or password manager encoded them; vaults made before engine 0.2.3 still open (VAULT_FORMAT.md 3.4.6).

**5.4** Argon2id is memory-hard: every single guess must fill and repeatedly read a large block of memory. This is what makes mass guessing on graphics cards and custom chips slow and expensive. The cost is set by three parameters stored in the slot:

| Preset | Memory per guess (`m`) | Passes (`t`) | Lanes (`p`) | When used |
|---|---|---|---|---|
| Standard | 1 GiB (1,048,576 KiB) | 2 | 4 | default for new vaults |
| Maximum | 2 GiB (2,097,152 KiB) | 2 | 4 | optional setting, needs 4 GB of RAM |
| Legacy / Light | 256 MiB (262,144 KiB) | 3 | 4 | vaults made before 8 Dec 2026, and devices with under 2 GB of RAM; still opens everywhere |

**5.5** For comparison, OWASP's current minimum recommendation for Argon2id is 19 MiB per guess, and RFC 9106's first recommended setting is 2 GiB. FolderBunker's default is about 50 times the OWASP minimum. Unlocking takes roughly one to two seconds on a typical laptop, a cost paid once by you and on every single guess by an attacker.

**5.6** **Cost travels with the vault.** Because the parameters are stored in the slot, a vault always opens with the values it was made with, on any app and any computer. To stop a damaged or tampered file from demanding absurd memory, apps refuse any slot asking for more than 4 GiB, and they reserve the memory before hashing so a device that cannot spare it gets a clear "not enough memory" message (with a suggestion to use the recovery key) instead of a crash.

**5.7** **Automatic strengthening.** After a successful password unlock, if the slot is weaker than the preset chosen on that device, the app rebuilds the password slot with the same password, a new salt and the stronger cost. The master key does not change, so no files are re-encrypted. A slot is never weakened automatically.

**5.8** **Changing the password** rewrites only the password slot. The master key, and therefore every file, stays the same (see 10.6 for what this means for old copies of the vault, and 8.8 for Re-key, which changes the master key too).

**5.9** **Wrong-password throttling.** After five wrong passwords in a row, the apps wait 30 seconds, plus 30 more for each further miss, up to 5 minutes, and report the failed attempts after the next successful unlock. This only slows someone typing into the app; against a stolen copy of the vault, the defence is Argon2id.

### Recovery slot (hybrid post-quantum)

**5.10** When a vault is created, the app generates a **recovery key**: 32 random bytes (256 bits), shown once as `FB-` followed by 52 base32 characters in groups of four. It is the only way back in if the password is forgotten. Case, spaces and dashes are ignored when it is typed.

**5.11** From the recovery key, two key pairs are derived deterministically with HKDF-SHA-256: an **X25519** key pair (classical elliptic-curve Diffie-Hellman, RFC 7748) and an **ML-KEM-1024** key pair (the module-lattice key-encapsulation mechanism standardised by NIST in FIPS 203, at its highest security category, 5). Only the public halves are stored in the vault. Using a public key here lets an app re-wrap the master key for your existing recovery key, for example during a re-key (8.8), without ever asking you to type the recovery key.

**5.12** To wrap the master key for these public keys, the app:

1. makes a fresh one-time X25519 key pair and computes the X25519 shared secret with the recovery public key, rejecting an all-zero result;
2. runs ML-KEM-1024 encapsulation against the recovery public key, giving a ciphertext and a second shared secret;
3. combines them: KEK = HKDF-SHA-256(input = X25519 secret ‖ ML-KEM secret, info = `FolderBunker v1 hybrid wrap` ‖ one-time public key ‖ ML-KEM ciphertext ‖ recipient X25519 key ‖ recipient ML-KEM key);
4. seals the master key with AES-256-GCM under that KEK, with the slot binding of 5.2.

**5.13** Because both shared secrets go into the key derivation, an attacker must break **both** X25519 and ML-KEM-1024 to unwrap the key. If a future quantum computer breaks X25519, ML-KEM still protects it; if a flaw is ever found in ML-KEM, X25519 still protects it. Binding the ciphertext and both public keys into the derivation follows current guidance for hybrid key exchange.

**5.14** Unlocking with the recovery key needs no Argon2id, and the recovery key is not a password: at 256 random bits it cannot be guessed. After a recovery unlock the app asks for a new password.

**5.15** **Password only, by design.** FolderBunker opens only with its own password, or with the recovery key when the password is lost. There is no Touch ID, Windows Hello, face, fingerprint or device PIN unlock, and no copy of the password or the master key is kept in the Mac keychain, the Secure Enclave, Windows Hello or the TPM. This is deliberate:

- **Your key stays in FolderBunker's own cryptography.** Everything that protects the vault is in this paper and in the open-source engine. Nothing depends on how Apple, Microsoft or a chip maker stores keys, on their software updates, or on a vendor account.
- **A fingerprint or face can be forced, and a device PIN is short.** A biometric shortcut is only as strong as the device's unlock, which someone can compel or watch you type. Your FolderBunker password is a separate secret that only you know.
- **One way in is one thing to protect.** Every extra unlock path is another place an attacker can try. With password only, there is exactly one secret to keep safe, plus the recovery key you store offline.

The trade-off is convenience: you type the password each time you unlock. Versions that had Touch ID or Windows Hello unlock (Mac 0.2.0 and earlier, Windows 0.3.0 and earlier) left a sealed copy of the password on the device; current versions overwrite and delete it, and delete its device key, every time they start.

**5.16** **Settings are protected too.** Settings open only while the vault is unlocked. While it is locked, the Settings window shows only "Unlock your vault to open Settings", so nobody can turn auto-lock off, show the vault as a normal folder or move it without the password. Changing the password and re-keying ask for the current password again; wrong passwords there count like wrong unlocks (5.9). Anyone at the computer while the vault is unlocked can change the other settings, just as they can read the files (3.3).

**5.17** **Reserved for later: team members.** The format already defines member slots that use the same hybrid wrap for a teammate's FolderBunker ID, and the rules for removing a member (a re-key, 8.8, which leaves the removed member's slot out). Team sharing is switched off in current apps.

## 6. File contents

**6.1** Each file is stored as a 76-byte header followed by encrypted chunks.

| Bytes | Content |
|---|---|
| 0–3 | magic `FBF1` |
| 4 | file format version (1) |
| 5 | log2 of the chunk size (16, i.e. 65,536 bytes) |
| 6–7, 15 | reserved, zero |
| 8–14 | 7-byte random nonce prefix |
| 16–75 | the file key, sealed with the content key (AES-256-GCM; associated data = header bytes 0–15) |

**6.2** The plain file is split into 65,536-byte (64 KiB) chunks. Chunk *i* is sealed with AES-256-GCM under the file key, with nonce = 7-byte prefix ‖ *i* as a 32-bit big-endian number ‖ a one-byte "last chunk" flag, and the whole 76-byte header as associated data. Each chunk carries its own 128-bit authentication tag.

**6.3** Every file ends with exactly one chunk marked "last", which may be empty. As a result:

- any change to a chunk's bytes is detected by its tag;
- swapping or reordering chunks changes their nonces and is detected;
- cutting a file short, or adding chunks after the end, is detected because the final chunk must carry the "last" flag;
- changing the header, or moving a chunk to another file, is detected because the header is authenticated with every chunk.

**6.4** Nonces never repeat: each file has its own random key, and within a file each chunk has its own index. Chunking also lets apps read the middle of a large file without decrypting all of it.

**6.5** **Size.** Encrypted size = 76 + plain size + 16 × (⌊plain size ÷ 65,536⌋ + 1) bytes. File sizes are therefore visible, to within a few bytes (see 9.1).

## 7. Names and folder structure

**7.1** **Names.** Each file or folder name is normalised to Unicode NFC, then encrypted with **AES-256-SIV** (RFC 5297) under the 512-bit name key, with the parent folder's 16-byte id as associated data. The result is stored as base64url with the suffix `.fbn`. SIV is deterministic: the same name in the same folder always encrypts the same way, which lets an app find a file by name without decrypting the whole folder. Names are authenticated, so a changed name fails to decrypt.

**7.2** **Folder ids.** Every folder has a random 16-byte id (the top folder's is all zeros). A sub-folder's id is stored in a small `dir.fbid` file, sealed with AES-256-GCM and bound by its associated data to its parent folder and its own encrypted name, so it cannot be moved elsewhere unnoticed.

**7.3** **Hidden tree.** Folders are not nested on disk. Each folder's contents live in a storage directory whose path is derived from HMAC-SHA-256(dir path key, folder id), truncated to 160 bits and written in base32, for example `d/76/KCMV2IYT2WWYBMLU5NQFMGQMENPLVE/`. On disk, the vault is a flat set of directories with random-looking names, so it reveals neither names nor which folder is inside which.

**7.4** Encrypted names longer than 220 characters are refused, so full paths stay within Windows' 260-character limit in typical locations.

## 7A. Whole-vault integrity (format 2)

**7A.1** Sections 6 and 7 stop anyone without the keys from reading or altering any single file, name or folder entry. Format 2 adds protection for the vault as a whole, against someone who can write to the vault folder but holds no key, for example through a shared or compromised cloud folder.

**7A.2** **Settings file MAC.** The settings file `vault.fbk.json` carries an HMAC-SHA-256 over its whole content in canonical JSON form (RFC 8785), under the config MAC key. An app checks it right after unwrapping the master key, before it shows any file or wraps any key. A swapped recovery public key, a removed or added slot, a changed key generation or a deleted MAC therefore stops the unlock with a "settings file changed" message. A file that claims to be format 1 next to format 2 data, or on a computer that has seen the vault as format 2, is treated the same way, so the check cannot be switched off by downgrading.

**7A.3** **Folder manifests.** Every folder's storage directory holds a manifest, `dir.fbm`, that lists its entries by encrypted name, with a fingerprint for each. A file's fingerprint is the SHA-256 of its 76-byte header, which holds a new random file key and nonce prefix every time the file is saved, so it names one exact version of the file; the GCM tags already bind every chunk to that header. A sub-folder's fingerprint is the SHA-256 digest of its own manifest. Manifests are sealed with AES-256-GCM under the manifest key, with the folder id as associated data, so they hide the folder tree and cannot be moved to another folder.

**7A.4** **Vault state.** A sealed state file, `vault.fbs`, holds the vault id, the key generation, a change counter and the digest of the top folder's manifest. Because each manifest holds its sub-folders' digests, this single digest covers every file and folder in the vault, like the root of a hash tree. Each change by an app updates the affected manifests, their parents up to the top, and the state file with the counter increased by one.

**7A.5** **Check at unlock.** After unlocking, the app compares every storage directory with its manifest and every manifest with its parent, reading only directory listings and small files. It reports items that are missing, items that are present but not listed (for example a deleted file's old copy put back), folders that changed, and damaged manifests. A file's fingerprint is checked whenever the file is opened, so a swapped file or an older copy of a file put back in its place is caught before it is shown.

**7A.6** **Rollback.** Each computer remembers the highest change counter it has seen for each vault. A vault that comes back with a lower counter, for example an old copy restored from a sync service's history, is reported as older than the last one seen on this computer.

**7A.7** **What the person decides.** Nothing is deleted by a check. The person can accept the vault as it is now (the app re-signs it), keep unexpected items hidden, or open an older version of a file deliberately. Each computer also keeps a copy of the last settings file that passed its MAC, so a deleted or damaged settings file can be put back without losing access.

**7A.8** **The app's own crashes.** Before each change, an app notes the affected folders in a journal on the computer, outside the vault. If it crashes halfway, the next unlock rebuilds those folders' manifests before checking, so an interrupted save is never reported as tampering.

## 8. Lifecycle

**8.1** **Atomic changes.** The configuration file, manifests and state file are always replaced atomically (written to a temporary file, then renamed). Re-keying (8.8) is staged in a separate folder and committed by one atomic rename.

**8.2** **Locking.** Locking erases the keys from the app's memory and removes the unlocked view of the files. The apps lock when you choose Lock, when you quit, when the screen locks, when the device sleeps, or after an idle time (15 minutes by default, adjustable). Windows also has a Ctrl+Alt+L panic shortcut.

**8.3** **Files open inside the app.** By default the apps show and open the vault only inside FolderBunker. The built-in viewers decode pictures, PDFs and text in memory, never as a temporary file, and play videos and sound from the vault (8.3a). Opening a file in another app, exporting it or sharing it first warns that a readable copy is about to leave the vault. Copies opened in other apps are kept in a private temporary folder that is excluded from search indexing (and, on Mac, from backups); they can be saved back into the vault, are shredded when the vault locks, and any left behind by a crash are shredded at the next start. Showing the unlocked vault as a normal folder (Finder on Mac) is an option, off by default.

**8.3a** **Videos and sound play inside the app.** The built-in players (Mac 0.2 and later, Windows 0.3.6 and later) never decrypt a video as a whole. The operating system's own media player (AVFoundation on Mac, Media Foundation on Windows) asks FolderBunker for the bytes it needs next, and FolderBunker answers from only the 64 KiB chunks that cover them, each decrypted and authenticated in memory with its place in the file (6.2). No decrypted copy is written to disk, the file is not handed to another app, and seeking in a long video reads only the chunks around the new position. The file is checked against its folder manifest (7A) before it plays: on Mac before every read, on Windows once when it is opened, after which playback reads from that same open file, so a copy swapped in during playback is not read. The decoded pictures and sound exist only in the app's memory and the graphics card's memory while they play; like any other decrypted data in memory they could reach the swap or hibernation file (10.2). Locking the vault stops playback at once: the player is shut down and its reader closed. Which formats play depends on the decoders the operating system provides: MP4 and MOV with H.264 play on both; MKV, AVI and WMV play on Windows but not on Mac; HEVC on Windows needs Microsoft's HEVC Video Extensions. A file that cannot be played can still be opened in another app, with the warning and temporary copy described in 8.3.

**8.4** **Moving files in.** By default, adding files moves them in: each encrypted copy is decrypted and compared with the original byte for byte, and only then is the original shredded.

**8.5** **Nuke (secure delete).** Nuke destroys a file, folder or entire vault so it cannot be decrypted again, even with the password or recovery key. For each file it:

1. overwrites the 76-byte header, which holds the wrapped file key, with random bytes, and flushes to disk;
2. encrypts the whole file again in place with a one-time key derived from a random 128-character password that is never stored (AES-256 in counter mode), and flushes to disk;
3. truncates the file to zero, renames it to a random name and deletes it.

**8.6** Nuking a whole vault first shreds `vault.fbk.json`, which holds every wrapped copy of the master key, so from that instant nothing in the vault can be decrypted even if a later step is interrupted. It asks for the vault password and for the word NUKE to be typed. The limits of Nuke are in 10.4. In format 2, nuking an item also updates its folder's manifest, and nuking a vault also shreds the state file and the settings file backups.

**8.7** **No network.** The encryption engine makes no network connections. The apps contact the payment provider (Polar) only to check a Premium licence key: a subscription key about once a day, a lifetime (Family Vault) key only once, when it is activated. That request contains the licence key, an activation id and the computer's name as a label, never vault data, file names or keys. No licence state, whether expired, unreachable or revoked, ever stops you opening, unlocking or exporting your vault; the plan only limits adding files beyond the Free allowance.

**8.8** **Re-key vault.** Settings > Password & Recovery offers "Re-key vault": a new random master key (next key generation), a new password slot (with the same or a new password), a recovery slot (re-wrapped for the existing recovery key, or for a new one), and every file, name and folder re-encrypted under the new keys. Use it if an old password or recovery key may have leaked, or after a device was lost: old copies of the vault from backups no longer open anything added after the re-key. It needs the current password and a clean integrity check.

**8.8a** **Changing the password, with or without re-encrypting.** Change password in Settings replaces only the password slot by default: the master key, every file and the recovery key stay as they are, so it takes a few seconds. Its "Also re-encrypt all files with new keys" box (Mac 0.2.4 and Windows 0.3.2 or later, format 2, off by default) runs the re-key of 8.8 instead, with the new password and the existing recovery key, so the master key changes too (see 10.6). The app warns that this takes a while for a large vault, needs about as much free space as the vault uses, and that a vault in a cloud folder is uploaded again in full. It resumes like any re-key (8.9).

**8.9** **Safe resume.** A re-key writes the new vault beside the old one (`d.next/` and `vault.fbk.json.next`) and commits by one atomic rename of the settings file. The new settings file also carries the old master key, sealed under a key derived from the new one, so an interrupted re-key can be resumed, and finished, with the new password or new recovery key alone. Files already re-encrypted are kept; files are put in place only when complete. The old data is deleted only after everything in it has been carried over, including files another computer synced in during the re-key. While a re-key is in progress, other apps open the vault read-only. Before it commits, it can also be cancelled.

**8.10** **Upgrading from format 1.** Format 2 changes no byte of format 1, so upgrading re-encrypts nothing. The app first opens every name, folder id and file header, and refuses to upgrade a vault that is already damaged, so damage is never sealed in as if it were whole. It keeps a copy of the format 1 settings file as `vault.fbk.json.v1` (shredded as soon as the password or recovery key is changed, or the vault is re-keyed, so it never keeps an old password working), writes the manifests and state file, then commits by writing the settings file as format 2 with its MAC. A crash before the commit leaves a working format 1 vault. Going back to format 1 is offered in Settings.


## 9. What a locked vault reveals

**9.1** An attacker holding a copy of a locked vault can see:

- that it is a FolderBunker vault, its random vault id, and the Argon2id cost of its password slot;
- the number of storage directories (roughly, the number of folders) and the number of entries in each;
- the size of each file, to within about 16 bytes per 64 KiB;
- file timestamps set by the operating system and the sync service;
- if they have several copies over time: which encrypted files changed, were added or were removed, and whether a name in a folder was reused (names encrypt deterministically).

**9.2** They cannot see file contents, file or folder names, which file is in which folder, or how folders are nested.

**9.3** Format 2 adds one sealed manifest per storage directory and one sealed state file. Their sizes reveal only the number of entries in each folder, which is already visible, and the change counter and folder tree inside them are encrypted.

## 10. Known limitations

**10.1** **No independent audit yet.** See 2.4. Until a third-party audit is published, the strongest evidence is the open source code, the byte-level specification and the cross-app test vectors.

**10.2** **An unlocked device is not protected.** While a vault is unlocked, its files are readable by the logged-in user and by any software running as that user, including malware. Key material and decrypted data are in memory and could reach the system's swap or hibernation file. Lock the vault when you do not need it.

**10.3** **Whole-vault integrity: solved in format 2, with limits.** Format 1 authenticated each file, name and folder entry, but not the vault as a whole. Format 2 closes that gap (section 7A): deleted, re-added, swapped or rolled-back files, rolled-back folders, an older copy of the whole vault and a changed settings file are all detected. What remains:

- Detection is not prevention. Someone who can write to the vault folder can still delete or damage it, and the app can report but not undo this. Keep backups.
- Rolling back the whole vault is detected only on a computer that has opened the vault before. A computer that sees the vault for the first time has no earlier counter to compare with.
- Vaults still in format 1 keep the format 1 behaviour until they are upgraded (8.10).
- Accepting a reported change (7A.7) is the person's decision; the app explains what changed but cannot know whether it was wanted (for example a sync service restoring an older copy on purpose).

**10.4** **Nuke cannot reach every copy.** SSDs and flash drives remap blocks internally, so overwritten data may survive inside the drive; there, destroying the keys is what makes recovery impossible. Copies outside the vault folder are not reached: cloud version history (iCloud, OneDrive, Google Drive, Dropbox), Time Machine, File History and other backups may still hold older encrypted copies. When one file is nuked from a vault that stays in use, the master key does not change, so an old backup copy of that file remains readable to anyone with the password or recovery key.

**10.5** **Backups and sync history keep old vault copies.** This is usually what you want, but it means an old copy of the vault, with the password or recovery key valid at that time, can still be opened.

**10.6** **Changing the password does not change the master key; Re-key does.** An old copy of `vault.fbk.json` (for example from a backup) still opens with the old password, and the master key it reveals would also decrypt files added later. Format 2 adds "Re-key vault" (8.8), also offered as a box when changing the password (8.8a): after a re-key, everything is encrypted under a new master key, so an old password or recovery key, and old settings file copies, open nothing added afterwards. Old backup copies of files that existed before the re-key remain readable with the old credentials, because no app can reach every backup; nuke the old backups if that matters.

**10.7** **Code signing.** Current preview builds are not yet signed with a publisher certificate (the Mac build is ad-hoc signed and the Windows build is unsigned). Download them only from folderbunker.com and check the published SHA-256 checksums. Publisher-signed releases are planned before general availability.

**10.8** **Quantum computing, precisely.** A large quantum computer running Shor's algorithm would break the public-key cryptography in wide use today (RSA, X25519 and other elliptic curves). It does not break symmetric ciphers or hash functions. FolderBunker's two unlock paths are protected as follows:

- **Password path:** Argon2id and AES-256-GCM only. There is no public-key step, so Shor's algorithm has nothing to attack. Grover's algorithm can, in theory, speed up searching by a square-root factor: against 256-bit keys that leaves about 128 bits, which is considered secure. Against a password it would mean running Argon2id, with 1 GiB of memory per guess, inside a quantum computer, which is far beyond any foreseeable machine.
- **Recovery path:** the only place public-key cryptography is used, and the reason ML-KEM-1024 is there. An attacker must break both X25519 and ML-KEM-1024 (section 5.13).
- **Everything else** (file contents, names, folder structure) uses 256-bit symmetric keys derived from the master key.

**10.9** **Why the password path has no ML-KEM.** Adding a post-quantum key exchange to the password path would not make it stronger. Its key pair would have to be derived from the password, so an attacker who could guess the password could rebuild the key pair, and one who could not guess it would gain nothing from attacking ML-KEM. The strength of the password path rests, with or without quantum computers, on the password and on Argon2id. No product can honestly be called "quantum-proof"; FolderBunker uses NIST's standardised post-quantum algorithm wherever public-key cryptography is used, and large symmetric keys everywhere else.

**10.10** **Password strength is your part.** Argon2id at 1 GiB makes each guess costly, but a password like `Summer2026!` will still be found. Use a long passphrase of several random words, or a password manager's generated password, and keep the recovery key offline.

**10.11** **Metadata.** See section 9. File sizes, counts and timestamps are visible.

## 11. Implementation

**11.1** The engine is written in Rust (edition 2024) and uses widely used, open-source cryptographic libraries:

| Function | Library |
|---|---|
| AES-256-GCM | `aes-gcm` 0.10 (RustCrypto) |
| AES-256-SIV | `aes-siv` 0.7 (RustCrypto) |
| Argon2id | `argon2` 0.5 (RustCrypto) |
| HKDF / HMAC / SHA-256 | `hkdf` 0.12, `hmac` 0.12, `sha2` 0.10 (RustCrypto) |
| X25519 | `x25519-dalek` 2 |
| ML-KEM-1024 | `libcrux-ml-kem` (Cryspen; formally verified implementation) |
| Randomness | `rand` 0.8, `OsRng` |
| Memory wiping | `zeroize` 1 |
| Canonical JSON for the settings MAC | `serde_json` (with the engine's own RFC 8785 key ordering) |

**11.2** On Mac, the app calls the same Rust engine through a C interface (`ffi/include/folderbunker.h`), built as a universal library for Apple silicon and Intel Macs. The Mac app is built the same way, as one universal app (Mac 0.2.7 and later); it is tested on Apple silicon, and Intel support is a preview. Apple CryptoKit is still used only to read vaults from the early preview format. Both apps must pass every shared test vault.

**11.3** The engine's source code, the vault format specification and the test vaults are published under the GNU GPL v3 or later at <https://github.com/alpernesew-droid/folderbunker-engine>, so anyone can read, build and test them. The apps' user interfaces are separate.

**11.4** **Fuzz testing.** Every parser that reads bytes an attacker could place in a vault folder (the settings file, folder manifests, the state file, encrypted names, recovery keys) and the file decryption code have fuzz tests (`cargo-fuzz`, `fuzz/` in the engine repository), which run on every change. The first run found one case where a manifest could be encoded in two ways; manifests must now be in exactly one canonical form.

## 12. Reporting a vulnerability

**12.1** Please report security problems privately to **security@folderbunker.com**, not in a public issue. We acknowledge reports within 3 working days, give a first assessment within 10 working days, and aim to fix within 90 days, crediting the reporter unless they prefer otherwise. Good-faith research that follows the policy is welcome and will not face legal action. The full policy is in `SECURITY.md` in the engine repository.

**12.2** **Bug bounty.** The first person to report each verified security or cryptographic bug receives a free FolderBunker Family Vault lifetime licence, and is credited in the Hall of Fame below and in the engine's `README.md` (by name, handle or link, as they choose, or not at all). The rules are in `SECURITY.md`.

**12.3** **Hall of Fame.** People who found and responsibly reported a verified security bug: none yet. Be the first.

**12.4** This paper will be updated with each format version, and when the independent audit is published.

## 13. References

**13.1** NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM), August 2024.

**13.2** IETF RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, 2021.

**13.3** IETF RFC 5297, *Synthetic Initialization Vector (SIV) Authenticated Encryption Using AES*, 2008.

**13.4** IETF RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, 2010.

**13.5** IETF RFC 7748, *Elliptic Curves for Security* (X25519), 2016.

**13.6** NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*, 2007.

**13.7** OWASP, *Password Storage Cheat Sheet* (Argon2id parameters).

**13.8** FolderBunker, *Vault Format, version 2* (`docs/VAULT_FORMAT.md` in the engine repository).

**13.9** IETF RFC 8785, *JSON Canonicalization Scheme (JCS)*, 2020.

**13.10** IETF RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*, 1997.
