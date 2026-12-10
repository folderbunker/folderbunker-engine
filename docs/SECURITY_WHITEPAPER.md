# FolderBunker Security Whitepaper

Version 1.3 · 10 December 2026 · Vault format 1 · Engine 0.1.0


## 1. Summary

**1.1** FolderBunker turns one folder into an encrypted vault. Every file inside it is encrypted on your own device before it is written to disk, with its own random key. File and folder names, and the shape of the folder tree, are encrypted too. Nothing is sent to FolderBunker: there is no account, no server copy of your files and no copy of your keys.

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

**1.4** In short: a 256-bit random master key protects everything. Your password unlocks it through deliberately slow, memory-hard hashing. A printed recovery key unlocks it through a hybrid of classical and post-quantum public-key cryptography, so an attacker would have to break both.

**1.5** **Every way into a copied vault is quantum-resistant.** Quantum computers threaten public-key cryptography (RSA, elliptic curves), not symmetric encryption or password hashing. The password path uses no public-key cryptography at all, only Argon2id and AES-256-GCM, so there is nothing in it for a quantum computer to break. The recovery path is the only one stored in the vault that uses public-key cryptography, and there it is protected by NIST's post-quantum ML-KEM-1024 alongside X25519. Optional device unlock shortcuts (5.15) live outside the vault and are covered in 10.8.

## 2. Scope and status

**2.1** This paper covers vault format version 1, as specified byte by byte in `docs/VAULT_FORMAT.md`, and the FolderBunker engine version 0.1.0 (Rust, licensed GPL-3.0-or-later). It also describes how the FolderBunker apps for Windows and Mac use that engine.

**2.2** The Windows app uses the Rust engine directly. The Mac app has its own Swift implementation of the same format, built on Apple CryptoKit (AES-GCM, HKDF, HMAC, X25519 and ML-KEM-1024) plus FolderBunker's own Swift implementations of Argon2id (checked against the RFC 9106 test vector) and AES-SIV (built on CommonCrypto AES).

**2.3** Shared reference vaults ("test vectors") made by the Rust engine and by the Mac app are part of the engine's test suite. Every app must open both, by password and by recovery key. This is checked automatically, so all apps read and write the same bytes.

**2.4** Status, stated plainly: the engine and format have **not yet had an independent security audit**. One is planned, and its report will be published. Until then, FolderBunker should be treated as unaudited software.

## 3. Threat model

**3.1** FolderBunker is designed to protect your files from someone who gets a copy of the encrypted vault folder while it is locked. That includes:

- someone who steals or finds your laptop, USB stick or backup drive;
- your cloud storage provider (iCloud Drive, OneDrive, Google Drive, Dropbox), anyone who breaks into it, or anyone it is compelled to hand data to;
- anyone who gets an old copy of the vault from a backup or sync history;
- an attacker with large computing resources, including GPU and ASIC password-cracking rigs, and, for the recovery-key wrap, a future large quantum computer.

**3.2** Against such an attacker, the goals are:

- **Confidentiality.** File contents, file names, folder names and the folder tree cannot be read without the password or the recovery key.
- **Integrity of each file.** Any change to an encrypted file, including cutting it short or reordering its chunks, is detected, and the file refuses to open instead of returning altered data.
- **No back door.** There is no master password, key escrow or server-side copy of any key. FolderBunker the company cannot open your vault, and cannot help anyone else do so.

**3.3** FolderBunker does **not** defend against the following. These limits are explained further in section 10.

- Malware, a malicious administrator or a person at the keyboard on a device **while the vault is unlocked**. While unlocked, files are readable by design.
- A guessable password. Slow hashing makes each guess expensive, but it cannot save a password that is among the first few billion an attacker would try.
- Someone who has your recovery key. It is a full key to the vault.
- Copies of your files made outside the vault: originals left elsewhere, files saved to other folders by other apps, printouts, email attachments.

## 4. Keys

**4.1** **Master key.** Each vault has one master key: 32 bytes (256 bits) from the operating system's cryptographically secure random number generator. It is never written to disk in plain form; it is stored only in wrapped (encrypted) form, once for each way of unlocking the vault (section 5).

**4.2** **Derived keys.** Three working keys are derived from the master key with HKDF-SHA-256 (empty salt), each with its own label, so that compromising one use never reveals another:

| Key | Length | HKDF info label | Used for |
|---|---|---|---|
| Content key | 32 bytes | `FolderBunker v1 content key` | wrapping each file's key; sealing folder ids |
| Name key | 64 bytes | `FolderBunker v1 name key` | AES-256-SIV encryption of names |
| Dir path key | 32 bytes | `FolderBunker v1 dir path key` | HMAC for storage folder paths |

**4.3** **File keys.** Every file gets its own fresh random 256-bit key, stored in the file's header wrapped by the content key (section 6). Two files never share a key.

**4.4** **Randomness.** All keys, salts and nonces come from the operating system's secure random source (`OsRng` in Rust, `SecRandomCopyBytes` on Apple platforms).

**4.5** **Key handling in memory.** The engine keeps the master key and file keys in buffers that are overwritten with zeros when they are no longer needed (Rust `zeroize`). The Argon2id working memory is also wiped after use.

## 5. Unlocking: password and recovery key

**5.1** The vault's configuration file, `vault.fbk.json`, holds one wrapped copy of the master key per unlock method ("slot"). Version 1 apps create two slots: a password slot and a recovery slot.

**5.2** **Slot binding.** Each wrapped copy is sealed with AES-256-GCM and associated data that names the vault, the key generation and the slot: `FolderBunker v1 vault <vault id> epoch <key epoch> slot <kind>`. A wrapped key copied from one vault, generation or slot into another fails to open.

### Password slot

**5.3** The password is turned into a 256-bit key-encryption key with **Argon2id version 1.3** (RFC 9106), using a fresh random 16-byte salt per slot. That key seals the master key with AES-256-GCM (random 96-bit nonce, 128-bit tag).

**5.4** Argon2id is memory-hard: every single guess must fill and repeatedly read a large block of memory. This is what makes mass guessing on graphics cards and custom chips slow and expensive. The cost is set by three parameters stored in the slot:

| Preset | Memory per guess (`m`) | Passes (`t`) | Lanes (`p`) | When used |
|---|---|---|---|---|
| Standard | 1 GiB (1,048,576 KiB) | 2 | 4 | default for new vaults |
| Maximum | 2 GiB (2,097,152 KiB) | 2 | 4 | optional setting, needs 4 GB of RAM |
| Legacy / Light | 256 MiB (262,144 KiB) | 3 | 4 | vaults made before 8 Dec 2026, and devices with under 2 GB of RAM; still opens everywhere |

**5.5** For comparison, OWASP's current minimum recommendation for Argon2id is 19 MiB per guess, and RFC 9106's first recommended setting is 2 GiB. FolderBunker's default is about 50 times the OWASP minimum. Unlocking takes roughly one to two seconds on a typical laptop, a cost paid once by you and on every single guess by an attacker.

**5.6** **Cost travels with the vault.** Because the parameters are stored in the slot, a vault always opens with the values it was made with, on any app and any computer. To stop a damaged or tampered file from demanding absurd memory, apps refuse any slot asking for more than 4 GiB, and they reserve the memory before hashing so a device that cannot spare it gets a clear "not enough memory" message (with a suggestion to use the recovery key) instead of a crash.

**5.7** **Automatic strengthening.** After a successful password unlock, if the slot is weaker than the preset chosen on that device, the app rebuilds the password slot with the same password, a new salt and the stronger cost. The master key does not change, so no files are re-encrypted. A slot is never weakened automatically.

**5.8** **Changing the password** rewrites only the password slot. The master key, and therefore every file, stays the same (see 10.6 for what this means for old copies of the vault).

**5.9** **Wrong-password throttling.** After five wrong passwords in a row, the apps wait 30 seconds, plus 30 more for each further miss, up to 5 minutes, and report the failed attempts after the next successful unlock. This only slows someone typing into the app; against a stolen copy of the vault, the defence is Argon2id.

### Recovery slot (hybrid post-quantum)

**5.10** When a vault is created, the app generates a **recovery key**: 32 random bytes (256 bits), shown once as `FB-` followed by 52 base32 characters in groups of four. It is the only way back in if the password is forgotten. Case, spaces and dashes are ignored when it is typed.

**5.11** From the recovery key, two key pairs are derived deterministically with HKDF-SHA-256: an **X25519** key pair (classical elliptic-curve Diffie-Hellman, RFC 7748) and an **ML-KEM-1024** key pair (the module-lattice key-encapsulation mechanism standardised by NIST in FIPS 203, at its highest security category, 5). Only the public halves are stored in the vault.

**5.12** To wrap the master key for these public keys, the app:

1. makes a fresh one-time X25519 key pair and computes the X25519 shared secret with the recovery public key, rejecting an all-zero result;
2. runs ML-KEM-1024 encapsulation against the recovery public key, giving a ciphertext and a second shared secret;
3. combines them: KEK = HKDF-SHA-256(input = X25519 secret ‖ ML-KEM secret, info = `FolderBunker v1 hybrid wrap` ‖ one-time public key ‖ ML-KEM ciphertext ‖ recipient X25519 key ‖ recipient ML-KEM key);
4. seals the master key with AES-256-GCM under that KEK, with the slot binding of 5.2.

**5.13** Because both shared secrets go into the key derivation, an attacker must break **both** X25519 and ML-KEM-1024 to unwrap the key. If a future quantum computer breaks X25519, ML-KEM still protects it; if a flaw is ever found in ML-KEM, X25519 still protects it. Binding the ciphertext and both public keys into the derivation follows current guidance for hybrid key exchange.

**5.14** Unlocking with the recovery key needs no Argon2id, and the recovery key is not a password: at 256 random bits it cannot be guessed. After a recovery unlock the app asks for a new password.

**5.15** **Device unlock shortcuts (optional).** Each app can remember an unlock on one device, so you need not type the password every time. These shortcuts are off by default, are stored outside the vault folder, and work only on the device that made them:

- **Windows (Windows Hello):** a FolderBunker key is created in Windows Hello (kept in the TPM when the PC has one, usable only after face, fingerprint or PIN). Its signature over a random challenge seals the password with AES-256-GCM, and the result is wrapped again with Windows DPAPI for the current user. Unlocking this way still runs the full Argon2id password check.
- **Mac (Touch ID):** the password is sealed with AES-256-GCM under a key agreed with a P-256 key that never leaves the Mac's Secure Enclave. By default the Secure Enclave requires Touch ID or the login password before it helps.

Changing the password, a recovery-key reset, or nuking the vault deletes the saved shortcut. Locking still locks; the shortcut only replaces typing the password.

**5.16** **Reserved for later: team members.** The format already defines member slots that use the same hybrid wrap for a teammate's FolderBunker ID, and the rules for removing a member (a new master key and re-encryption of every file). Team sharing is switched off in version 1 apps.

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

## 8. Lifecycle

**8.1** **Atomic changes.** The configuration file is always replaced atomically (written to a temporary file, then renamed). Re-keying the whole vault (needed only when a team member is removed) is staged in a separate folder and committed by one atomic rename; an interrupted re-key is rolled back or finished automatically on the next unlock.

**8.2** **Locking.** Locking erases the keys from the app's memory and removes the unlocked view of the files. The apps lock when you choose Lock, when you quit, when the screen locks, when the device sleeps, after an idle time (15 minutes by default, adjustable). Windows also has a Ctrl+Alt+L panic shortcut.

**8.3** **Files open inside the app.** By default the apps show and open the vault only inside FolderBunker. The built-in viewers decode pictures, PDFs and text in memory, never as a temporary file. Opening a file in another app, exporting it or sharing it first warns that a readable copy is about to leave the vault. Copies opened in other apps are kept in a private temporary folder that is excluded from search indexing (and, on Mac, from backups); they can be saved back into the vault, are shredded when the vault locks, and any left behind by a crash are shredded at the next start. Showing the unlocked vault as a normal folder (Finder on Mac) is an option, off by default.

**8.4** **Moving files in.** By default, adding files moves them in: each encrypted copy is decrypted and compared with the original byte for byte, and only then is the original shredded.

**8.5** **Nuke (secure delete).** Nuke destroys a file, folder or entire vault so it cannot be decrypted again, even with the password or recovery key. For each file it:

1. overwrites the 76-byte header, which holds the wrapped file key, with random bytes, and flushes to disk;
2. encrypts the whole file again in place with a one-time key derived from a random 128-character password that is never stored (AES-256 in counter mode), and flushes to disk;
3. truncates the file to zero, renames it to a random name and deletes it.

**8.6** Nuking a whole vault first shreds `vault.fbk.json`, which holds every wrapped copy of the master key, so from that instant nothing in the vault can be decrypted even if a later step is interrupted. It asks for the vault password and for the word NUKE to be typed. The limits of Nuke are in 10.4.

**8.7** **No network.** The encryption engine makes no network connections. The apps contact the payment provider (Polar) only to check a Premium licence key, about once a day; that request contains the licence key, an activation id and the computer's name as a label, never vault data, file names or keys.

## 9. What a locked vault reveals

**9.1** An attacker holding a copy of a locked vault can see:

- that it is a FolderBunker vault, its random vault id, and the Argon2id cost of its password slot;
- the number of storage directories (roughly, the number of folders) and the number of entries in each;
- the size of each file, to within about 16 bytes per 64 KiB;
- file timestamps set by the operating system and the sync service;
- if they have several copies over time: which encrypted files changed, were added or were removed, and whether a name in a folder was reused (names encrypt deterministically).

**9.2** They cannot see file contents, file or folder names, which file is in which folder, or how folders are nested.

## 10. Known limitations

**10.1** **No independent audit yet.** See 2.4. Until a third-party audit is published, the strongest evidence is the open source code, the byte-level specification and the cross-app test vectors.

**10.2** **An unlocked device is not protected.** While a vault is unlocked, its files are readable by the logged-in user and by any software running as that user, including malware. Key material and decrypted data are in memory and could reach the system's swap or hibernation file. Lock the vault when you do not need it.

**10.3** **Whole-vault integrity is per file, not global.** Each file, name and folder entry is authenticated, but there is no single signature over the whole vault in version 1. Someone who can write to the vault folder (for example through a shared cloud folder) cannot read or alter a file's contents undetected, but could delete an encrypted file, put back an older encrypted copy of a file, or swap the encrypted contents of two files in the same vault (file contents are not yet bound to their name). The configuration file is not yet covered by an overall MAC either, so such a person could delete or corrupt an unlock slot and lock you out; they cannot add a working slot or change your password, because that needs the master key. A MAC over the configuration is planned for a later format version.

**10.4** **Nuke cannot reach every copy.** SSDs and flash drives remap blocks internally, so overwritten data may survive inside the drive; there, destroying the keys is what makes recovery impossible. Copies outside the vault folder are not reached: cloud version history (iCloud, OneDrive, Google Drive, Dropbox), Time Machine, File History and other backups may still hold older encrypted copies. When one file is nuked from a vault that stays in use, the master key does not change, so an old backup copy of that file remains readable to anyone with the password or recovery key.

**10.5** **Backups and sync history keep old vault copies.** This is usually what you want, but it means an old copy of the vault, with the password or recovery key valid at that time, can still be opened.

**10.6** **Changing the password does not change the master key.** An old copy of `vault.fbk.json` (for example from a backup) still opens with the old password, and the master key it reveals also decrypts files added later. If you believe an old password or the recovery key has leaked, create a new vault and move your files into it, then nuke the old one. A one-step "re-key vault" option is planned.

**10.7** **Code signing.** Current preview builds are not yet signed with a publisher certificate (the Mac build is ad-hoc signed and the Windows build is unsigned). Download them only from folderbunker.com and check the published SHA-256 checksums. Publisher-signed releases are planned before general availability.

**10.8** **Quantum computing, precisely.** A large quantum computer running Shor's algorithm would break the public-key cryptography in wide use today (RSA, X25519 and other elliptic curves). It does not break symmetric ciphers or hash functions. FolderBunker's two unlock paths are protected as follows:

- **Password path:** Argon2id and AES-256-GCM only. There is no public-key step, so Shor's algorithm has nothing to attack. Grover's algorithm can, in theory, speed up searching by a square-root factor: against 256-bit keys that leaves about 128 bits, which is considered secure. Against a password it would mean running Argon2id, with 1 GiB of memory per guess, inside a quantum computer, which is far beyond any foreseeable machine.
- **Recovery path:** the only place public-key cryptography is used, and the reason ML-KEM-1024 is there. An attacker must break both X25519 and ML-KEM-1024 (section 5.13).
- **Everything else** (file contents, names, folder structure) uses 256-bit symmetric keys derived from the master key.
- **Device unlock shortcuts** (5.15) use each platform's own hardware security, which today relies partly on classical public-key cryptography (P-256 in the Mac's Secure Enclave, Windows Hello keys). They never leave the device, and with today's computers a copied shortcut file opens nothing without that device's chip. A future quantum computer could weaken this protection for a shortcut file that was copied off the device, for example in a backup, which is one more reason they are off by default. They are a convenience you can leave off if you want only the password and recovery paths.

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

**11.2** On Mac, the app uses Apple CryptoKit for AES-GCM, HKDF, HMAC, X25519 and ML-KEM-1024 (macOS 26 and later), with Argon2id and AES-SIV implemented in Swift. Both implementations must open the shared test vaults made by the Rust engine, and the Rust engine must open the Mac app's.

**11.3** The engine's source code, the vault format specification and the test vaults are published under the GNU GPL v3 or later at <https://github.com/alpernesew-droid/folderbunker-engine>, so anyone can read, build and test them. The apps' user interfaces are separate.

## 12. Reporting a vulnerability

**12.1** Please report security problems privately to **security@folderbunker.com**, not in a public issue. We acknowledge reports within 3 working days, give a first assessment within 10 working days, and aim to fix within 90 days, crediting the reporter unless they prefer otherwise. Good-faith research that follows the policy is welcome and will not face legal action. The full policy is in `SECURITY.md` in the engine repository.

**12.2** This paper will be updated with each format version, and when the independent audit is published.

## 13. References

**13.1** NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM), August 2024.

**13.2** IETF RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, 2021.

**13.3** IETF RFC 5297, *Synthetic Initialization Vector (SIV) Authenticated Encryption Using AES*, 2008.

**13.4** IETF RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, 2010.

**13.5** IETF RFC 7748, *Elliptic Curves for Security* (X25519), 2016.

**13.6** NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*, 2007.

**13.7** OWASP, *Password Storage Cheat Sheet* (Argon2id parameters).

**13.8** FolderBunker, *Vault Format, version 1* (`docs/VAULT_FORMAT.md` in the engine repository).
