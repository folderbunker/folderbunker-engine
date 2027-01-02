# The .bunker file format, versions 1 and 2

Status: apps make version 1 files. Version 2 is new: apps first learn to open it, and make it once they all can. Sections 3 to 7 describe version 1; section 10 says what version 2 does differently. Reference implementation: `src/bunker.rs` in this repository.

## 1. Purpose

1.1. A .bunker file packs any number of files and folders into one file that is compressed and encrypted, so it can be sent by email, chat, USB stick or cloud storage.

1.2. It uses no new cryptography. Every building block is a published, widely reviewed standard that the FolderBunker vault already uses: Argon2id (RFC 9106), HKDF-SHA-256 (RFC 5869), HMAC-SHA-256 (RFC 2104), AES-256-GCM (NIST SP 800-38D), X25519 (RFC 7748), ML-KEM-1024 (FIPS 203) and DEFLATE (RFC 1951).

1.3. File extension: `.bunker`. Media type: `application/vnd.folderbunker.bunker`.

## 2. What an outsider can see

2.1. In both versions: that it is a .bunker file (the readable first line), the format version, how many ways it can be opened (one password slot and/or N FolderBunker ID slots), the password-hashing settings, and the total size.

2.2. File and folder names, the folder structure, dates and contents are encrypted. Who the recipients are is not stored.

2.3. Version 2 also hides the number of files, the size of each one and their exact total. The total size of the .bunker file is rounded up (section 10.4), so it shows roughly how much is inside.

2.4. Version 1 does not hide those: each file is its own encrypted stream (section 6), so the number of files and the stored size of each one can be read without a key.

## 3. Layout

3.1. All integers are unsigned big-endian. The file is, in order:

| Part | Size | Content |
|---|---|---|
| Prefix | variable, ends with `\n` | `FolderBunker encrypted file v1. Open it free with FolderBunker: https://folderbunker.com/open\n` |
| Magic | 4 | `FBX1` |
| Header length | 4 | length H of the header JSON, at most 1 MiB |
| Header | H | UTF-8 JSON, section 4 |
| Header MAC | 32 | section 5.3 |
| Body | variable | the encrypted file streams, section 6 |
| TOC | T | the sealed table of contents, section 6.3 |
| TOC length | 8 | T, at most 64 MiB (section 7.2) |
| End magic | 4 | `FBXE` |

3.2. Readers recognise the file by a first line that starts with `FolderBunker encrypted file` and is at most 512 bytes long. The rest of the line is informational. Readers must not depend on its wording; it is still covered by the header MAC. That check comes only after the file is unlocked, so readers must not show or follow a link from this line.

3.3. A different magic `FBXn` means another version of the format. A reader that does not know it must refuse the file and ask the user to update.

## 4. Header

4.1. Example:

```json
{"v":1,"id":"<16 random bytes, base64url>","slots":[
  {"type":"password","kdf":"argon2id","m_kib":1048576,"t":2,"p":4,"salt":"<16 bytes, base64>","sealed":"<base64>"},
  {"type":"id","wrap":{"eph_x25519":"<base64>","mlkem_ct":"<base64>","sealed":"<base64>"}}]}
```

4.2. `v` is 1. `id` is a random identifier for this file, used only to bind the slots to it. There are 1 to 64 slots, with at most one password slot.

4.3. Each slot wraps the same random 256-bit file key FK. Opening any one slot recovers FK.

## 5. Keys

5.1. Password slot. The password is normalised to Unicode NFC. KEK = Argon2id version 0x13 (password, salt, memory `m_kib` KiB, `t` passes, `p` lanes, 32-byte output). `sealed` = nonce(12) ‖ AES-256-GCM(KEK, FK) ‖ tag(16), always 60 bytes, with AAD = `FolderBunker bunker v1 <id> slot password`. Readers refuse a file whose `sealed` has another length before asking for a password. Readers refuse `m_kib` above 4 GiB, `t` or `p` above 16, and `m_kib` × `t` above 16 GiB. Apps use the same cost as a new vault on that device (currently 1 GiB, 2 passes, 4 lanes).

5.2. ID slot. FK is wrapped for the recipient's FolderBunker ID (an X25519 public key plus an ML-KEM-1024 encapsulation key) exactly as the vault wraps keys for members: a one-time X25519 key and an ML-KEM-1024 encapsulation, both shared secrets combined with HKDF-SHA-256 (`FolderBunker v1 hybrid wrap` ‖ eph_x25519 ‖ mlkem_ct ‖ recipient keys), then AES-256-GCM with AAD = `FolderBunker bunker v1 <id> slot id`. An attacker must break both X25519 and ML-KEM-1024. A reader tries every ID slot with its own identity.

5.3. From FK, with HKDF-SHA-256 (empty salt):
- header key = HKDF(FK, `FolderBunker bunker v1 header key`)
- TOC key = HKDF(FK, `FolderBunker bunker v1 toc key`)
- content key = HKDF(FK, `FolderBunker bunker v1 content key`)

The header MAC is HMAC-SHA-256(header key, every byte from the start of the file through the header JSON). Readers check it before trusting anything else. Let HH = SHA-256(every byte from the start of the file through the header MAC).

## 6. Body and table of contents

6.1. Each file is one stream in the FolderBunker vault's per-file format (`FBF1`): a 76-byte header holding a random per-file key sealed with the content key, then 64 KiB AES-256-GCM chunks whose nonces carry the chunk index and a last-chunk flag. Reordering, dropping or cutting chunks is detected.

6.2. Compression. A writer may compress a file's bytes with raw DEFLATE (RFC 1951) before encryption. The reference writer tries a 64 KiB sample and compresses only if it saves at least 5 percent; it never tries photo, video, audio, archive or Office formats. Compression is lossless: the reader gets back every byte exactly.

6.3. The TOC is UTF-8 JSON, padded with ASCII spaces, sealed as nonce(12) ‖ AES-256-GCM(TOC key, JSON) ‖ tag(16) with AAD = `FolderBunker bunker v1 toc` ‖ 0x00 ‖ HH:

```json
{"v":1,"entries":[
  {"path":"Empty folder","dir":true},
  {"path":"Taxes/2026/return.pdf","size":123456,"mtime":1765000000,"comp":"deflate","offset":412,"len":98765,"fh":"<SHA-256 of the stream's 76-byte header, base64>"}]}
```

6.4. `path` uses `/` between folders. It must not be empty, start with `/`, contain empty, `.` or `..` parts, backslashes, colons, control characters, or the characters that turn the reading direction (U+202A to U+202E and U+2066 to U+2069), which can make a name look like another one. No path may be both a file and a folder (`a` and `a/b`). Folders that contain files need no entry of their own. A path has at most 100 parts. A file has at most 400,000 items, counting its entries and the different folders in their paths. Writers must keep to both limits and readers must refuse a file that does not, before writing anything. Version 1 files made before January 2027 may hold characters that turn the reading direction: readers of version 1 leave these characters out of the names, and readers of version 2 refuse the file.

6.5. Readers must check that the file streams follow each other with no gaps, starting right after the header MAC and ending exactly where the TOC starts, that every `fh` matches its stream, and that each extracted file has exactly `size` bytes. Any failure means the file was damaged or changed: the reader reports that and never returns partial or altered data.

## 7. Padding

7.1. The writer adds spaces to the TOC so the total file length is padme(L) for the unpadded length L (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", 2019): E = ⌊log2 L⌋, S = ⌊log2 E⌋ + 1, mask = 2^(E−S) − 1, padme(L) = (L + mask) & ¬mask. That is at most about 12 percent for tiny files and about 3 percent or less above 64 KiB. Writers use at most 25 for E−S, so the length goes up to the next multiple of 32 MiB at most, and add less padding if the TOC would pass 64 MiB. A writer whose TOC is longer than that without any padding must stop and leave no file.

7.2. Files made by FolderBunker versions from 2026 use the full padme(L), which passes 64 MiB in some files above about 8 GB. Readers therefore accept a TOC length T of up to 64 MiB, plus 2^(E−S) bytes when E−S (of the total file length) is above 25.

## 8. Limits of version 1

8.1. A .bunker file proves that no file inside was changed, but not who made it: anyone who knows your public FolderBunker ID can make a file for you. Signed files are planned for a later version.

8.2. A password-only file is as strong as its password. Apps require at least 10 characters and suggest a passphrase. There is no recovery key; writers are encouraged to add the sender's own FolderBunker ID as a recipient.

8.3. Readers need random access (seeking) to the file. Writers do not: a .bunker can be written as a stream.

## 9. Test vectors

9.1. Test vectors are in `tests/vectors/bunker-v1/` and `bunker-v2/`, explained in `docs/TEST_VECTORS.md`. Both versions hold what is in `bunker-v1/plain/`, plus one empty folder. Every FolderBunker app must open them identically.

9.2. Files in `damaged/` must be refused.

## 10. Version 2

10.1. The prefix says `v2`, the magic is `FBX2` and the header has `"v":2`. Header, slots and header MAC are as in sections 4 and 5, with `v2` in place of `v1` in every AAD and HKDF label. Readers of version 1 refuse the file at the magic and ask the user to update.

10.2. After the header MAC there is one stream in the per-file format of section 6.1, up to the end of the file. There is no separate table of contents, no length and no end magic. Its content key is HKDF(FK, `FolderBunker bunker v2 stream key` ‖ 0x00 ‖ HH), which ties the stream to this header.

10.3. The plain content of the stream is, in order:

| Part | Size | Content |
|---|---|---|
| Files | variable | the bytes of every file (compressed or not, section 6.2), one after another |
| TOC | T, at most 64 MiB | UTF-8 JSON as in section 6.3, with `"v":2` |
| Padding | variable | zero bytes |
| TOC start | 8 | offset of the TOC in the plain content |
| TOC length | 8 | T |

`offset` and `len` in the TOC count bytes of this plain content, the first file starts at 0, and there is no `fh`.

10.4. The plain content is padded to padme(L rounded up to a multiple of 65,536), for the unpadded length L including the last 16 bytes. The smallest file is therefore about 66 KB, whatever is in it. Above 2 MiB the padding is at most about 3 percent. A writer may pad further, to any length P with P a multiple of 65,536 and padme(P) = P.

10.5. Readers must check the header MAC, that the length of the plain content is one that 10.4 allows, the last chunk of the stream, that the TOC lies before the last 16 bytes, and that the files follow each other with no gaps from 0 to the start of the TOC. Every chunk is authenticated when it is read. Padding is not checked: changing it changes no file. Limits on paths and items are those of section 6.4.

10.6. Readers skip a slot whose `type` they don't know. If they know none of the slots, or the `kdf` of the only one, they ask the user to update.

10.7. The number of slots can be seen. A writer that wants to hide how many people can open a file may add ID slots made for identities nobody holds: readers already skip every slot they can't open.
