# FolderBunker Vault Format, version 1

Status: version 1, shared by the Mac and Windows apps (Mac app adopted it 2026-12-07 and opens the
test vaults). From here on, any byte-level change needs a new format version. The test vaults in `tests/vectors/` are the
reference: every FolderBunker app must open them.

## 1. Folder layout

1.1 A vault is a folder containing:
- `vault.fbk.json`: the vault config (section 2).
- `d/`: one storage directory per folder of the vault, at `d/<2 chars>/<30 chars>/` (section 4A).

1.2 Nothing inside the vault reveals file names, folder names, the folder structure or contents.
File sizes are visible (to within 16 bytes per 64 KiB).

1.3 Scope of version 1: password and recovery key
only. Member slots (team sharing, 3.5 to 3.9 where they mention members) stay in the format as reserved
for a later version; MVP apps write `"members": []` and must still read vaults that contain members.

1.4 Vault size limits are app policy, counting plain file sizes (5.4); they are not part of the format.

## 2. Config file `vault.fbk.json`

2.1 UTF-8 JSON. Binary values are standard base64 with padding, except `vault_id` (base64url, no padding, 16 random bytes).

```json
{
  "format": 1,
  "vault_id": "<16 bytes b64url>",
  "key_epoch": 1,
  "password": { "kdf": "argon2id", "m_kib": 1048576, "t": 2, "p": 4,
                "salt": "<16 bytes>", "sealed": "<nonce12|ct32|tag16>" },
  "recovery": { "public": { "x25519": "<32>", "mlkem1024": "<1568>" },
                "wrap": { "eph_x25519": "<32>", "mlkem_ct": "<1568>", "sealed": "<nonce12|ct32|tag16>" } },
  "members": [ { "id": "<FolderBunker ID>", "name": "Alice",
                 "public": { ... }, "wrap": { ... } } ]
}
```

2.2 An app must refuse to open a vault whose `format` is higher than it supports and ask the user to update.

## 3. Keys

3.1 Master key: 32 random bytes per `key_epoch`. Never stored in plain form.

3.2 Derived keys, HKDF-SHA-256 with empty salt, input = master key:
- content key (32 bytes): info `FolderBunker v1 content key`
- name key (64 bytes, AES-256-SIV): info `FolderBunker v1 name key`
- dir path key (32 bytes): info `FolderBunker v1 dir path key`

3.3 Slot AAD (associated data) for every wrapped master key is the ASCII string
`FolderBunker v1 vault <vault_id> epoch <key_epoch> slot <kind>`, where `<kind>` is
`password`, `recovery` or `member <id>`.

3.4 Password slot: KEK = Argon2id v1.3 (password UTF-8 bytes, salt, m_kib, t, p, 32-byte output).
`sealed` = AES-256-GCM(KEK, random 12-byte nonce, master key, slot AAD), stored as nonce || ciphertext || tag.

3.4.1 The cost (`m_kib`, `t`, `p`) is stored in the slot, so a vault always opens with the values it was made with,
on any app version and any computer. Changing the cost is not a format change.

3.4.2 Presets the apps write (since 2026-12-08):

| Preset | `m_kib` | `t` | `p` | Memory per guess | Use |
|---|---|---|---|---|---|
| Standard | 1048576 | 2 | 4 | 1 GiB | default for new vaults |
| Maximum | 2097152 | 2 | 4 | 2 GiB | optional setting |
| Legacy | 262144 | 3 | 4 | 256 MiB | vaults made before 2026-12-08; still opens |

3.4.3 An app must open any slot with `p` ≥ 1 and 8·`p` ≤ `m_kib` ≤ 4194304 (4 GiB), and must refuse a larger `m_kib`
as invalid, so a damaged or tampered config can't make it ask for an absurd amount of memory.

3.4.4 Memory. Before hashing, an app reserves the memory itself and, if it can't, reports
"not enough memory" (suggesting the recovery key, which needs no Argon2id) instead of crashing.
An app offers a preset for new vaults or strengthening only on a computer with at least twice that much
installed memory (so Maximum needs 4 GB of RAM). Opening an existing vault is always attempted.

3.4.5 Strengthening. After a successful password unlock, if the slot is weaker than the preset chosen on this
computer (less `m_kib`, or equal `m_kib` and smaller `t`), the app re-makes the password slot with the same password,
a new salt and the stronger cost, and saves the config atomically. The master key is unchanged, so no file is
re-encrypted. If this fails (for example not enough memory) the old slot is kept. A slot is never weakened
automatically; going from Maximum back to Standard is an explicit setting that asks for the password.

3.5 Hybrid wrap (recovery and members). For recipient keys (X, K):
- fresh X25519 key pair (e, E); ss_x = X25519(e, X); reject all-zero ss_x.
- (ct, ss_k) = ML-KEM-1024.Encaps(K)  (FIPS 203).
- KEK = HKDF-SHA-256(salt = empty, ikm = ss_x || ss_k,
  info = `FolderBunker v1 hybrid wrap` || E || ct || X || K).
- `sealed` = AES-256-GCM(KEK, random nonce, master key, slot AAD).

3.6 Identities (people and the recovery key) are a 32-byte seed. From the seed:
- X25519 secret = HKDF(seed, info `FolderBunker v1 seed x25519`, 32 bytes)
- ML-KEM-1024 key generation randomness = HKDF(seed, info `FolderBunker v1 seed ml-kem-1024`, 64 bytes) (d || z as in FIPS 203)

3.7 FolderBunker ID = base64url(first 15 bytes of SHA-256(X || K)), 20 characters.

3.8 Recovery key = the recovery identity's seed as RFC 4648 base32 (no padding, 52 characters),
shown as `FB-` plus groups of 4 separated by `-`. Case, spaces and dashes are ignored when typed.

3.9 Removing a member: new master key, `key_epoch` + 1, re-wrap for recovery, remaining members and
(if the password is supplied) the password; then every file is re-encrypted with the new content key.

3.10 Re-keying on disk (any change of master key, e.g. a new `key_epoch`). Every file and `.fbid`
must be re-encrypted, so the work is staged and finished in one atomic step:

1. Write the fully re-encrypted tree into `d.next/` (same layout as `d/`, new keys).
2. Write the new config to `vault.fbk.json.next`.
3. Commit: atomically rename `vault.fbk.json.next` over `vault.fbk.json`. This rename is the only commit point.
4. Rename `d/` to `d.old/`, rename `d.next/` to `d/`, then delete `d.old/`.

3.11 On every unlock, before anything else, an app repairs an interrupted re-key:
- `vault.fbk.json.next` exists: the commit never happened. Roll back: delete `vault.fbk.json.next` and `d.next/`.
- no `vault.fbk.json.next`, but `d.next/` exists: the commit happened. Finish step 4.
- only `d.old/` left over: delete it.

Apps must never read data from `d.next/` or `d.old/` other than for this repair.
Password changes do not re-key: they only rewrite the password slot (3.4).

## 4. Encrypted names

4.1 Name is normalized to Unicode NFC, then AES-256-SIV(name key, AD = [folder id (16 bytes)], name).
Top folder id = 16 zero bytes.

4.2 On disk: base64url (no padding) of the SIV output, plus suffix `.fbn`.

4.3 Encrypted names (including the `.fbn` suffix) longer than 220 characters are refused in version 1.
This keeps full paths under Windows' 260-character limit for typical vault locations.

4.4 Windows display: characters `< > : " \ | ? *` and control characters show as `_`; reserved names
(CON, PRN, AUX, NUL, COM1-9, LPT1-9) get a leading `_`; a trailing dot or space shows as `_`.
The real name inside the vault is never changed.

## 4A. Folders

4A.1 Every folder has a folder id of 16 random bytes. The top folder's id is 16 zero bytes.
A new folder id must never be all zeros.

4A.2 Storage directory of a folder = `d/` + first 2 characters + `/` + remaining 30 characters of
base32 (RFC 4648, upper case, no padding) of the first 20 bytes of HMAC-SHA-256(dir path key, folder id).
Example: `d/76/KCMV2IYT2WWYBMLU5NQFMGQMENPLVE/`.

4A.3 A storage directory holds:

| Entry | Type | Meaning |
| --- | --- | --- |
| `<enc name>.fbn` | file | an encrypted file (section 5) |
| `<enc name>.fbn/` | directory | a sub-folder; holds exactly one file, `dir.fbid` |
| `dirid.fbid` | file | this folder's own id, sealed (for repair tools) |

Apps must ignore any other entry (for example `.DS_Store` or `desktop.ini`).

4A.4 `dir.fbid` = AES-256-GCM(content key, random nonce, sub-folder id,
AAD = ASCII `FolderBunker v1 dir id` + one space + parent folder id (16 bytes) + the entry's on-disk name `<enc name>.fbn` as UTF-8),
stored as nonce || ciphertext || tag (44 bytes). The AAD ties the id to its place, so an entry copied elsewhere fails to open.

4A.5 `dirid.fbid` = AES-256-GCM(content key, random nonce, the folder's own id, AAD = ASCII `FolderBunker v1 own dir id`).

4A.6 Create a folder: make its storage directory and `dirid.fbid` first, then the `<enc name>.fbn/` entry with `dir.fbid`.
A crash in between leaves an unused directory, never a broken entry.

4A.7 Rename or move a file or folder: decrypt the name, encrypt it again for the new parent (and new name), and move the entry.
For a folder, rewrite its `dir.fbid` (the AAD changes). A folder's contents never move.

4A.8 Delete a folder: delete its contents (recursively, through their own storage directories), its storage directory, then its entry.

4A.9 Case: Windows and most Macs treat `Report.pdf` and `report.pdf` as the same name. Apps must refuse
to create an entry whose name equals an existing one ignoring case (Unicode simple case folding after NFC). Renaming an entry to a different case of its own name (`report.pdf` to `Report.pdf`)
is allowed: the app writes the entry under the new encrypted name and removes the old one, so it is replaced in place.

4A.10 Symbolic links are not supported in version 1.

## 5. Encrypted file contents

5.1 Header, 76 bytes:

| Bytes | Content |
| --- | --- |
| 0..4 | magic `FBF1` |
| 4 | version, 1 |
| 5 | log2 chunk size, 16 (65,536 bytes) |
| 6..8 | zero |
| 8..15 | nonce prefix, 7 random bytes |
| 15 | zero |
| 16..76 | file key (32 random bytes) sealed with the content key: nonce(12) || ct(32) || tag(16), AAD = header bytes 0..16 |

5.2 Body: plain data split into 65,536-byte chunks. Chunk i is AES-256-GCM(file key,
nonce = prefix(7) || i as 32-bit big-endian || last flag (1 byte, 1 on the final chunk), AAD = the full 76-byte header),
stored as ciphertext || tag(16).

5.3 There is always exactly one final chunk, which is shorter than 65,536 bytes and may be empty
(an empty final chunk follows when the data ends exactly on a chunk boundary). This makes cut-off files detectable.

5.4 Encrypted size = 76 + plain size + 16 x (floor(plain size / 65,536) + 1).

## 5A. Nuke (secure delete)

Not a format change: Nuke only destroys existing files. Mac and Windows follow the same steps
(`src/nuke.rs` in this repository; the Mac app's Swift implementation follows the same steps).

5A.1 Goal: a nuked file, folder or vault can never be decrypted again, not even with the password or
recovery key. Because everything is already encrypted, this comes from destroying keys (crypto-shredding);
overwriting the data is an extra layer.

5A.2 Shred one file, in place (never copied first):
1. Overwrite bytes 0..76 (for a vault file, the header with its sealed file key, 5.1) with random bytes, then flush to disk.
2. Make a throwaway password of 128 random characters drawn from the 94 printable ASCII characters
   (letters, digits, symbols). Key = HKDF-SHA-256(salt = empty, ikm = password, info `FolderBunker nuke one-time key`, 32 bytes).
   Encrypt the whole file again in place, in 65,536-byte blocks, with AES-256-GCM using nonce = 4 random bytes || block index
   (64-bit big-endian), keeping only the ciphertext (the tag is dropped, so this is AES-256-CTR). Flush to disk.
   The password and key are never stored or shown and are wiped from memory.
3. Cut the file to zero length, rename it to a random name (removes the encrypted name from the folder), delete it.

5A.3 Nuke a folder: its `<enc name>.fbn/` entry first (so a crash never leaves a broken entry), then,
recursively, every sub-folder's storage directory, shredding every file in it (including `dir.fbid` and `dirid.fbid`),
then the empty directories.

5A.4 Nuke a whole vault (the app asks for the vault password first):
1. Shred `vault.fbk.json` (and any `.next` or `.tmp` copy). It holds every wrapped copy of the master key,
   so from this moment nothing in the vault can be decrypted, even if a later step fails.
2. Shred everything in `d/`, `d.next/` and `d.old/`, without needing any keys.
3. Remove the vault folder if nothing else is in it. Files the user put there themselves are left alone.

5A.5 Decrypted temporary copies of nuked files (Windows "Open") are shredded too.

5A.6 Confirmation: the user types `NUKE`; for a whole vault, also the vault password.

5A.7 Limits, shown in the apps: SSDs and flash drives remap blocks internally, so old copies of overwritten
data can survive inside the drive; there, destroying the keys (5A.2 step 1, 5A.4 step 1) is what makes recovery
impossible, and the overwrite is a best effort. Copies outside the vault folder are not reached: cloud sync version
history (iCloud, OneDrive, Google Drive, Dropbox), Time Machine, File History and other backups may still hold older
encrypted copies, which their password or recovery key could still open. A single file nuked from a vault that stays in
use keeps the same master key, so an old copy of that file kept by a backup stays readable to anyone with the password.

## 6. Open items before release

6.1 Done (2026-12-07): the Mac app opens `v1-basic` (made by the Rust engine) and the Rust engine opens `v1-mac` (made by the Mac app), by password and by recovery key. Next: a test vault for an interrupted re-key (3.11).

6.2 Long names (later version): proposed hashed file name plus a small side file with the full encrypted name.

6.3 Config integrity: a MAC over the config, so nobody with write access to the folder can silently drop a member slot.

6.4 Team sharing (after the MVP): who re-encrypts on member removal, and how other devices notice the new epoch.
