//! .bunker files: many files and folders packed into one encrypted, compressed file
//! that can be sent to someone (docs/BUNKER_FORMAT.md).
//!
//! No new cryptography: a random 256-bit file key is wrapped once per way to open
//! the file, with the same building blocks the vault uses:
//!   * password slot - Argon2id(password, NFC) -> AES-256-GCM (as the vault's password slot)
//!   * ID slot       - hybrid X25519 + ML-KEM-1024 wrap to a FolderBunker ID (hybrid.rs)
//! Names, folders, sizes and dates are in a table of contents that is encrypted like the contents.
//!
//! Version 2 (one stream: nothing between the header and the end of the file can be told apart):
//!   PREFIX_V2    "FolderBunker encrypted file v2. Open it free with FolderBunker: https://folderbunker.com/open\n"
//!   "FBX2"       magic
//!   u32 BE       length of the header JSON
//!   header JSON  {"v":2,"id":<b64url 16>,"slots":[...]}
//!   32 bytes     HMAC-SHA-256(header key, everything above)
//!   stream       one stream in file.rs format (a random key, 64 KiB AES-256-GCM chunks) up to the end. Inside:
//!                  the files' bytes, one after another
//!                  the table of contents (JSON)
//!                  zeros, up to `padded_stream_len`
//!                  u64 BE where the table of contents starts, u64 BE its length
//!
//! Someone without a key sees the header and a rounded total length, not how many files there are or how big any
//! of them is.
//!
//! Version 1 (still read; written until `WRITE_VERSION` says 2):
//!   PREFIX       as above with "v1"; then "FBX1", header and HMAC as above, with "v":1
//!   body         each file in file.rs format, one after another. Every one starts with a readable "FBF1", so
//!                their number and stored sizes can be seen without a key.
//!   TOC          AES-256-GCM(toc key, JSON + space padding), AAD = SHA-256(everything up to the body)
//!   u64 BE       length of the sealed TOC
//!   "FBXE"       end magic

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom, Write};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use flate2::read::DeflateEncoder;
use flate2::write::DeflateDecoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::file::{decrypt_stream, encrypt_stream, encrypted_len, plain_len, FileCipher, CHUNK_LEN, TAG_LEN};
use crate::file::HEADER_LEN as FILE_HEADER_LEN;
use crate::hybrid::{HybridWrap, Identity, PublicIdentity};
use crate::util::{b64, b64url, hkdf, open, random, seal, to_array, unb64};
use crate::vault::{password_kek, password_nfc, KdfCost, MAX_M_KIB};
use crate::{Error, Result};

/// The readable first line of version 1. Readers accept any first line that starts with `PREFIX_START`.
pub const PREFIX: &[u8] = b"FolderBunker encrypted file v1. Open it free with FolderBunker: https://folderbunker.com/open\n";
pub const PREFIX_V2: &[u8] = b"FolderBunker encrypted file v2. Open it free with FolderBunker: https://folderbunker.com/open\n";
pub const PREFIX_START: &[u8] = b"FolderBunker encrypted file";
pub const MAGIC: &[u8; 4] = b"FBX1";
pub const MAGIC_V2: &[u8; 4] = b"FBX2";
pub const END_MAGIC: &[u8; 4] = b"FBXE";
pub const EXTENSION: &str = "bunker";
pub const MEDIA_TYPE: &str = "application/vnd.folderbunker.bunker";
/// The newest version this code reads (and version 1).
pub const VERSION: u32 = 2;
/// The version new files are made in. Apps older than the first one that reads version 2 answer such a file with
/// "update FolderBunker", so this becomes 2 only when every platform has an app out that reads it.
pub const WRITE_VERSION: u32 = 1;

const MAX_PREFIX: usize = 512;
const MAX_HEADER: u32 = 1 << 20;
const MAX_SLOTS: usize = 64;
const MAX_TOC: u64 = 64 << 20;
const TRAILER_LEN: u64 = 12;
/// A password slot's sealed file key: nonce, key and tag (spec 5.1).
const SEALED_KEY_LEN: usize = 12 + 32 + 16;
/// Nonce and tag around the sealed table of contents.
const TOC_SEAL_LEN: usize = 12 + 16;
/// Longest path in a .bunker file, in parts (spec 6.4).
pub const MAX_PATH_PARTS: usize = 100;
/// Most items in one file: entries and the different folders in their paths (spec 6.4). A real photo library
/// fits; a 64 MiB table of contents has room for about 350,000 entries.
pub const MAX_ITEMS: usize = 400_000;
/// Padding goes up to the next multiple of 2^25 (32 MiB) at most. It sits in the table of contents, which
/// readers limit to `MAX_TOC`.
const MAX_PAD_BITS: u32 = 25;
/// Compress a file only if a sample of it shrinks by at least 5 percent.
const SAMPLE_LEN: usize = 64 * 1024;

const INFO_HEADER: &[u8] = b"FolderBunker bunker v1 header key";
const INFO_TOC: &[u8] = b"FolderBunker bunker v1 toc key";
const INFO_CONTENT: &[u8] = b"FolderBunker bunker v1 content key";
const INFO_HEADER_V2: &[u8] = b"FolderBunker bunker v2 header key";
/// Followed by the SHA-256 of everything up to the stream, so the stream belongs to this header only.
const INFO_STREAM_V2: &[u8] = b"FolderBunker bunker v2 stream key\0";
/// The end of a version 2 stream: where the table of contents starts and its length.
const FOOTER_LEN: u64 = 16;

fn slot_aad(version: u32, file_id: &str, kind: &str) -> Vec<u8> {
    format!("FolderBunker bunker v{version} {file_id} slot {kind}").into_bytes()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Header {
    v: u32,
    id: String,
    slots: Vec<Slot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Slot {
    Password { kdf: String, m_kib: u32, t: u32, p: u32, salt: String, sealed: String },
    Id { wrap: HybridWrap },
    /// A way to open it that a later app knows. Skipped, so the other slots still work.
    #[serde(other)]
    Unknown,
}

/// One file or folder inside a .bunker file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Path inside the .bunker, folders separated by "/", no leading "/".
    pub path: String,
    /// true for a folder (then the fields below are zero / "none").
    #[serde(default)]
    pub dir: bool,
    /// Plain size in bytes.
    #[serde(default)]
    pub size: u64,
    /// Last modified, seconds since 1970, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<i64>,
    /// "none" or "deflate" (RFC 1951, applied before encryption).
    #[serde(default = "none")]
    pub comp: String,
    /// Version 1: where the file's encrypted stream starts in the .bunker file, and its length.
    /// Version 2: where its bytes start inside the one stream, and how many there are (after compression).
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub len: u64,
    /// Version 1 only: SHA-256 of the stream's 76-byte file header, base64, so streams can't be swapped.
    /// (In version 2 every chunk carries its place in the one stream.)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fh: String,
}

fn none() -> String {
    "none".into()
}

#[derive(Serialize, Deserialize)]
struct Toc {
    v: u32,
    #[serde(deserialize_with = "capped_entries")]
    entries: Vec<Entry>,
}

/// Reads the entries, stopping at `MAX_ITEMS`: millions of tiny ones would take far more memory than the file.
fn capped_entries<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<Entry>, D::Error> {
    struct Capped;
    impl<'de> serde::de::Visitor<'de> for Capped {
        type Value = Vec<Entry>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "at most {MAX_ITEMS} entries")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Vec<Entry>, A::Error> {
            let mut entries = vec![];
            while let Some(e) = seq.next_element()? {
                if entries.len() == MAX_ITEMS {
                    return Err(serde::de::Error::custom("too many files in this .bunker file"));
                }
                entries.push(e);
            }
            Ok(entries)
        }
    }
    d.deserialize_seq(Capped)
}

/// How a new .bunker file can be opened. At least one is required.
pub struct PackOptions {
    pub password: Option<String>,
    pub cost: KdfCost,
    /// FolderBunker IDs that can open it (add your own so you can reopen it).
    pub recipients: Vec<PublicIdentity>,
    /// Try to compress each file (only kept when it helps).
    pub compress: bool,
    /// Instead of `password`: a key already derived with `derive_password_key` (Android runs Argon2id
    /// in a separate process). `cost` must be the cost it was derived with.
    pub password_key: Option<PasswordKey>,
}

/// An Argon2id result for a password slot: the salt and the 32-byte key it gave.
pub struct PasswordKey {
    pub salt: [u8; 16],
    pub kek: Zeroizing<[u8; 32]>,
}

/// Argon2id(NFC password, salt, cost): the key a password slot is sealed with. Pass `salt` = None for a
/// new file (a random salt is made), or the salt from `LockedBunker::password_salt` to open one.
pub fn derive_password_key(password: &str, salt: Option<[u8; 16]>, cost: KdfCost) -> Result<PasswordKey> {
    if cost.m_kib > MAX_M_KIB {
        return Err(Error::Invalid("password memory cost above the 4 GiB limit".into()));
    }
    let salt = salt.unwrap_or_else(random::<16>);
    let kek = password_kek(&password_nfc(password), &salt, cost)?;
    Ok(PasswordKey { salt, kek })
}

/// 16 random bytes from the operating system (for the apps' passphrase suggestions).
pub fn random_bytes16() -> [u8; 16] {
    random::<16>()
}

/// 256 short, common words that are easy to say on the phone: 8 bits each. The same list as in the iPhone
/// and Mac apps (BunkerShare.swift).
const WORDS: &str = "\
    acorn almond amber anchor apple apron arch arrow aspen autumn badge bagel bakery bamboo banjo \
    barley barrel basil basket beach beacon bench berry birch biscuit blanket blossom blue bottle \
    boulder branch bread breeze brick bridge bronze brook bubble bucket butter button cabin cactus \
    camel candle canoe canyon carpet carrot castle cave cedar cello chalk cherry chess chimney cinema \
    circle citrus clay cliff cloud clover cobalt coconut comet compass cookie copper coral cotton \
    cradle crane crater crayon cricket crystal curtain cushion daffodil daisy dancer delta denim desert \
    diamond dolphin donkey dragon drum dune eagle earth echo elbow elm ember engine fable falcon \
    feather fern ferry fiddle fjord flame flint flower forest fossil fountain fox fudge galaxy garden \
    garlic gazelle geyser ginger giraffe glacier globe golden goose granite grape gravel guitar hammer \
    harbor harvest hazel helmet heron hill honey horizon hut igloo indigo iris island ivory jacket jade \
    jar jasmine jelly jungle kayak kettle kitchen kite kiwi ladder lagoon lake lantern laurel lemon \
    library lily linen lizard lobster lotus magnet mango maple marble meadow melon mirror mitten mole \
    monkey moss mountain muffin mug mustard napkin nectar needle nest noble north nutmeg oak oasis \
    ocean olive onion orange orbit orchid otter oyster paddle panda paper parade parrot pastel peach \
    pebble pencil pepper piano picnic pilot pine planet plum pocket polar pony poppy prairie pumpkin \
    puzzle quartz quill quilt rabbit radish raven ribbon river robin rocket ruby saddle saffron salmon \
    salt sandal scarf shell silver sketch spruce stone sunset thunder tiger timber tulip turtle velvet \
    violet walnut willow winter zebra";

/// A password suggestion that is easy to read out, like "river-copper-tulip-canoe-lemon-42". Five words and a
/// number are about 46 bits: a .bunker can be copied and guessed at offline, so it needs more than a vault that
/// stays on its owner's computer. Every guess also costs a full Argon2id run.
pub fn suggested_password() -> Zeroizing<String> {
    let words: Vec<&str> = WORDS.split_whitespace().collect();
    let mut password = Zeroizing::new(String::with_capacity(64));
    for i in *Zeroizing::new(random::<5>()) {
        password.push_str(words[i as usize]);
        password.push('-');
    }
    // 180 is a multiple of 90, so every number from 10 to 99 is equally likely.
    let number = loop {
        let [b] = random::<1>();
        if b < 180 {
            break 10 + b % 90;
        }
    };
    password.push_str(&number.to_string());
    password
}

/// How many low bits Padmé rounds up for this length (0 below 2 bytes).
fn padme_bits(len: u64) -> u32 {
    if len < 2 {
        return 0;
    }
    let e = 63 - len.leading_zeros(); // floor(log2 len)
    e - (32 - e.leading_zeros()) // minus floor(log2 e) + 1
}

fn round_up(len: u64, bits: u32) -> u64 {
    let mask = (1u64 << bits) - 1;
    len.saturating_add(mask) & !mask
}

/// Padmé padding (Nikitin et al. 2019): at most about 12 percent bigger, and the
/// padded size reveals only O(log log L) bits.
pub fn padme(len: u64) -> u64 {
    round_up(len, padme_bits(len))
}

/// The length a new .bunker is padded to: Padmé, but in steps of 32 MiB at most (files over 2 GiB).
pub fn padded_len(len: u64) -> u64 {
    round_up(len, padme_bits(len).min(MAX_PAD_BITS))
}

/// The length the inside of a version 2 stream is padded to: whole 64 KiB chunks, then Padmé. So everything up to
/// 64 KiB looks the same, and above 2 MiB the padding is about 3 percent at most.
pub fn padded_stream_len(len: u64) -> u64 {
    padme(round_up(len.max(1), CHUNK_LEN.trailing_zeros()))
}

/// The longest sealed table of contents to accept in a file of `total` bytes: `MAX_TOC`, plus the full Padmé
/// padding for the big files that apps before 2027 made (their padding could pass `MAX_TOC` by itself).
fn max_toc(total: u64) -> u64 {
    let bits = padme_bits(total);
    if bits > MAX_PAD_BITS { MAX_TOC + (1 << bits) } else { MAX_TOC }
}

/// Opens nonce(12) || ciphertext || tag(16) in its own memory: a padded table of contents can be big.
fn open_in_place<'a>(key: &[u8; 32], sealed: &'a mut [u8], aad: &[u8]) -> Result<&'a [u8]> {
    if sealed.len() < TOC_SEAL_LEN {
        return Err(Error::Tampered);
    }
    let (nonce, rest) = sealed.split_at_mut(12);
    let (text, tag) = rest.split_at_mut(rest.len() - 16);
    Aes256Gcm::new(key.into())
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, text, Tag::from_slice(tag))
        .map_err(|_| Error::Tampered)?;
    Ok(text)
}

/// Characters that turn the reading direction: with one, "photo\u{202E}gpj.exe" shows as "photoexe.jpg". The joiners
/// U+200C and U+200D are not among them: Persian and emoji need those.
fn turns_text(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Check a path from (or for) a .bunker file: relative, "/"-separated, no "." or ".."
/// parts, no empty parts, no backslash, colon or control characters, none that turn the reading direction,
/// not nested too deep.
pub fn check_path(p: &str) -> Result<()> {
    if p.contains(turns_text) {
        return Err(Error::Invalid(format!("unsafe path in .bunker file: {p:?}")));
    }
    check_path_v1(p)
}

/// `check_path` as it was for the first version 1 files, which may hold characters that turn the reading direction
/// (Windows adds them to names copied from some windows). They must stay readable: see `safe_paths`.
fn check_path_v1(p: &str) -> Result<()> {
    let bad = || Error::Invalid(format!("unsafe path in .bunker file: {p:?}"));
    if p.is_empty() || p.len() > 4096 || p.starts_with('/') {
        return Err(bad());
    }
    if p.split('/').count() > MAX_PATH_PARTS {
        return Err(Error::Invalid(format!("a .bunker file can't hold folders nested more than {MAX_PATH_PARTS} deep")));
    }
    for part in p.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.len() > 255 {
            return Err(bad());
        }
        if part.chars().any(|c| c.is_control() || c == '\\' || c == ':') {
            return Err(bad());
        }
    }
    Ok(())
}

/// The same paths without what `check_path` refuses in a name: characters that turn the reading direction are left out,
/// the others become "_". Names that were fine stay, and two that would become the same get " (2)" etc.
fn safe_paths(paths: Vec<&str>) -> Vec<String> {
    let odd = |c: char| turns_text(c) || c.is_control() || c == '\\' || c == ':';
    if !paths.iter().any(|p| p.contains(odd)) {
        return paths.into_iter().map(Into::into).collect();
    }
    // Every file and folder gets a number (0 is the top), found by its folder's number and its name.
    let mut ids: HashMap<(usize, &str), usize> = HashMap::new();
    let mut names = vec![String::new()];
    let mut taken: HashSet<(usize, String)> = HashSet::new();
    for p in &paths {
        let mut at = 0;
        for part in p.split('/') {
            at = *ids.entry((at, part)).or_insert_with(|| {
                let fine = !part.contains(odd);
                if fine {
                    taken.insert((at, part.into()));
                }
                names.push(if fine { part.into() } else { String::new() }); // "" gets its name below
                names.len() - 1
            });
        }
    }
    let mut next: HashMap<(usize, String), u32> = HashMap::new();
    let mut safe = Vec::with_capacity(paths.len());
    for p in &paths {
        let (mut at, mut new) = (0, String::with_capacity(p.len()));
        for part in p.split('/') {
            let id = ids[&(at, part)];
            if names[id].is_empty() {
                let mut name: String = part.chars().filter(|c| !turns_text(*c)).map(|c| if odd(c) { '_' } else { c }).collect();
                if matches!(name.as_str(), "" | "." | "..") {
                    name = "_".into();
                }
                let n = next.entry((at, name.clone())).or_insert(2);
                let mut free = name.clone();
                while !taken.insert((at, free.clone())) {
                    free = numbered(&name, *n);
                    *n += 1;
                }
                names[id] = free;
            }
            if at != 0 {
                new.push('/');
            }
            new.push_str(&names[id]);
            at = id;
        }
        safe.push(new);
    }
    safe
}

/// "name (2).txt" for "name.txt".
fn numbered(name: &str, n: u32) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

/// Checks the paths of a .bunker file together, as they are added or read: none twice, none both a file and a folder,
/// and not too many. Keeps digests only, so long paths don't fill the memory.
#[derive(Default)]
struct Paths {
    /// true for a file.
    entries: HashMap<[u8; 32], bool>,
    folders: HashSet<[u8; 32]>,
}

impl Paths {
    fn add(&mut self, path: &str, dir: bool) -> Result<()> {
        let both = |p: &str| Err(Error::Invalid(format!("{p:?} is both a file and a folder in this .bunker file")));
        let digest: [u8; 32] = Sha256::digest(path).into();
        if !dir && self.folders.contains(&digest) {
            return both(path);
        }
        if self.entries.insert(digest, !dir).is_some() {
            return Err(Error::Invalid(format!("{path:?} is twice in this .bunker file")));
        }
        for (at, _) in path.rmatch_indices('/') {
            let folder: [u8; 32] = Sha256::digest(&path[..at]).into();
            if self.entries.get(&folder) == Some(&true) {
                return both(&path[..at]);
            }
            if !self.folders.insert(folder) {
                break; // its parents are there too
            }
        }
        if self.entries.len() + self.folders.len() > MAX_ITEMS {
            return Err(too_many());
        }
        Ok(())
    }
}

/// File types that are already compressed; never worth trying.
fn already_compressed(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(
        ext.as_str(),
        "jpg" | "jpeg" | "heic" | "heif" | "png" | "gif" | "webp" | "avif" | "mp4" | "m4v" | "mov" | "avi"
            | "mkv" | "webm" | "mp3" | "m4a" | "aac" | "ogg" | "opus" | "flac" | "zip" | "gz" | "bz2" | "xz"
            | "zst" | "7z" | "rar" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "apk" | "ipa"
            | "dmg" | "bunker" | "fbf"
    )
}

/// True if deflate makes this sample at least 5 percent smaller.
fn worth_compressing(sample: &[u8]) -> bool {
    if sample.len() < 512 {
        return false;
    }
    let mut enc = DeflateEncoder::new(sample, Compression::fast());
    let mut out = Vec::with_capacity(sample.len());
    if enc.read_to_end(&mut out).is_err() {
        return false;
    }
    (out.len() as u64) * 100 <= (sample.len() as u64) * 95
}

struct Counter<W> {
    inner: W,
    n: u64,
}

impl<W: Write> Write for Counter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let k = self.inner.write(buf)?;
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct CountRead<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for CountRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        Ok(k)
    }
}

/// Copies until `input` ends, wiping the buffer after. Returns how many bytes.
fn copy(mut input: impl Read, out: &mut impl Write) -> Result<u64> {
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_LEN]);
    let mut n = 0;
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(n),
            Ok(k) => {
                out.write_all(&buf[..k])?;
                n += k as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// The one stream of a version 2 file, written piece by piece. The same bytes as `encrypt_stream` gives.
struct Stream {
    cipher: FileCipher,
    /// Plain bytes waiting for a full chunk.
    chunk: Zeroizing<Vec<u8>>,
    index: u32,
    /// Plain bytes so far.
    n: u64,
}

impl Stream {
    fn start(key: &[u8; 32], out: &mut impl Write) -> Result<Self> {
        let cipher = FileCipher::new(key);
        out.write_all(cipher.header())?;
        Ok(Stream { cipher, chunk: Zeroizing::new(Vec::with_capacity(CHUNK_LEN)), index: 0, n: 0 })
    }

    fn write(&mut self, mut data: &[u8], out: &mut impl Write) -> io::Result<()> {
        while !data.is_empty() {
            let (now, later) = data.split_at(data.len().min(CHUNK_LEN - self.chunk.len()));
            self.chunk.extend_from_slice(now);
            self.n += now.len() as u64;
            data = later;
            if self.chunk.len() == CHUNK_LEN {
                let next = self.index.checked_add(1).ok_or_else(|| io::Error::other("too much for one .bunker file"))?;
                out.write_all(&self.cipher.encrypt_chunk(self.index, false, &self.chunk))?;
                self.index = next;
                self.chunk.clear();
            }
        }
        Ok(())
    }

    fn finish(self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&self.cipher.encrypt_chunk(self.index, true, &self.chunk))
    }
}

/// `Stream` and its output together, for code that wants a `Write`.
struct StreamOut<'a, W> {
    stream: &'a mut Stream,
    out: &'a mut W,
}

impl<W: Write> Write for StreamOut<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf, self.out)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes a .bunker file from start to end without seeking, so it can stream
/// straight into a share sheet, a pipe or a cloud upload.
pub struct BunkerWriter<W: Write> {
    out: Counter<W>,
    toc_key: Zeroizing<[u8; 32]>,
    content_key: Zeroizing<[u8; 32]>,
    header_hash: [u8; 32],
    /// Version 2 only.
    stream: Option<Stream>,
    compress: bool,
    entries: Vec<Entry>,
    paths: Paths,
}

impl<W: Write> BunkerWriter<W> {
    pub fn new(out: W, opts: &PackOptions) -> Result<Self> {
        Self::with_version(out, opts, WRITE_VERSION)
    }

    /// `new`, in a chosen version of the format (1 or 2).
    pub fn with_version(out: W, opts: &PackOptions, version: u32) -> Result<Self> {
        let (prefix, magic) = match version {
            1 => (PREFIX, MAGIC),
            2 => (PREFIX_V2, MAGIC_V2),
            other => return Err(Error::UnsupportedVersion(other)),
        };
        if opts.password.is_none() && opts.password_key.is_none() && opts.recipients.is_empty() {
            return Err(Error::Invalid("a .bunker file needs a password or at least one FolderBunker ID".into()));
        }
        if opts.recipients.len() + 1 > MAX_SLOTS {
            return Err(Error::Invalid(format!("at most {} FolderBunker IDs", MAX_SLOTS - 1)));
        }
        let fk = Zeroizing::new(random::<32>());
        let id = b64url(&random::<16>());
        let mut slots = Vec::new();
        let derived;
        let pw_kek = match (&opts.password, &opts.password_key) {
            (_, Some(k)) => Some((k.salt, &*k.kek)),
            (Some(pw), None) => {
                let salt = random::<16>();
                derived = password_kek(&password_nfc(pw), &salt, opts.cost)?;
                Some((salt, &*derived))
            }
            (None, None) => None,
        };
        if let Some((salt, kek)) = pw_kek {
            slots.push(Slot::Password {
                kdf: "argon2id".into(),
                m_kib: opts.cost.m_kib,
                t: opts.cost.t,
                p: opts.cost.p,
                salt: b64(&salt),
                sealed: b64(&seal(kek, fk.as_slice(), &slot_aad(version, &id, "password"))),
            });
        }
        for r in &opts.recipients {
            slots.push(Slot::Id { wrap: r.wrap(fk.as_slice(), &slot_aad(version, &id, "id"))? });
        }
        let json = serde_json::to_vec(&Header { v: version, id, slots })?;
        let mut head = Vec::with_capacity(prefix.len() + 8 + json.len() + 32);
        head.extend_from_slice(prefix);
        head.extend_from_slice(magic);
        head.extend_from_slice(&(json.len() as u32).to_be_bytes());
        head.extend_from_slice(&json);
        let mac = header_mac(version, &fk, &head);
        head.extend_from_slice(&mac);
        let header_hash: [u8; 32] = Sha256::digest(&head).into();
        let mut out = Counter { inner: out, n: 0 };
        out.write_all(&head)?;
        let stream = if version == 2 { Some(Stream::start(&stream_key(&fk, &header_hash), &mut out)?) } else { None };
        Ok(BunkerWriter {
            out,
            toc_key: Zeroizing::new(hkdf(fk.as_slice(), INFO_TOC)),
            content_key: Zeroizing::new(hkdf(fk.as_slice(), INFO_CONTENT)),
            header_hash,
            stream,
            compress: opts.compress,
            entries: Vec::new(),
            paths: Paths::default(),
        })
    }

    /// Add an (empty) folder. Folders that hold files don't need to be added.
    pub fn add_dir(&mut self, path: &str, mtime: Option<i64>) -> Result<()> {
        check_path(path)?;
        self.paths.add(path, true)?;
        self.entries.push(Entry {
            path: path.into(),
            dir: true,
            size: 0,
            mtime,
            comp: none(),
            offset: 0,
            len: 0,
            fh: String::new(),
        });
        Ok(())
    }

    /// Add a file, reading its plain bytes from `input`.
    pub fn add_file(&mut self, path: &str, mtime: Option<i64>, mut input: impl Read) -> Result<()> {
        check_path(path)?;
        self.paths.add(path, false)?;
        let mut sample = Zeroizing::new(Vec::with_capacity(SAMPLE_LEN));
        (&mut input).take(SAMPLE_LEN as u64).read_to_end(&mut sample)?;
        let deflate = self.compress && !already_compressed(path) && worth_compressing(&sample);
        let mut plain = CountRead { inner: io::Cursor::new(&sample[..]).chain(input), n: 0 };
        if let Some(stream) = &mut self.stream {
            let offset = stream.n;
            let mut out = StreamOut { stream, out: &mut self.out };
            let size = if deflate {
                let mut enc = DeflateEncoder::new(plain, Compression::default());
                copy(&mut enc, &mut out)?;
                enc.get_ref().n
            } else {
                copy(&mut plain, &mut out)?
            };
            self.entries.push(Entry {
                path: path.into(),
                dir: false,
                size,
                mtime,
                comp: if deflate { "deflate".into() } else { none() },
                offset,
                len: stream.n - offset,
                fh: String::new(),
            });
            return Ok(());
        }
        let offset = self.out.n;
        let (fheader, size) = if deflate {
            let mut enc = DeflateEncoder::new(plain, Compression::default());
            let h = encrypt_stream(&self.content_key, &mut enc, &mut self.out)?;
            (h, enc.get_ref().n)
        } else {
            let h = encrypt_stream(&self.content_key, &mut plain, &mut self.out)?;
            (h, plain.n)
        };
        self.entries.push(Entry {
            path: path.into(),
            dir: false,
            size,
            mtime,
            comp: if deflate { "deflate".into() } else { none() },
            offset,
            len: self.out.n - offset,
            fh: b64(&Sha256::digest(fheader)),
        });
        Ok(())
    }

    /// Write the table of contents and the end marker. Returns the output.
    pub fn finish(mut self) -> Result<W> {
        let v = if self.stream.is_some() { 2 } else { 1 };
        let toc = Zeroizing::new(serde_json::to_vec(&Toc { v, entries: std::mem::take(&mut self.entries) })?);
        // No app could open a longer table of contents, so better no file than one that looks fine.
        let room = MAX_TOC.checked_sub((toc.len() + TOC_SEAL_LEN) as u64).ok_or_else(too_many)?;
        if let Some(mut stream) = self.stream.take() {
            let toc_at = stream.n;
            stream.write(&toc, &mut self.out)?;
            let mut pad = padded_stream_len(stream.n + FOOTER_LEN) - FOOTER_LEN - stream.n;
            while pad > 0 {
                let n = pad.min(CHUNK_LEN as u64);
                stream.write(&[0u8; CHUNK_LEN][..n as usize], &mut self.out)?;
                pad -= n;
            }
            stream.write(&toc_at.to_be_bytes(), &mut self.out)?;
            stream.write(&(toc.len() as u64).to_be_bytes(), &mut self.out)?;
            stream.finish(&mut self.out)?;
            self.out.flush()?;
            return Ok(self.out.inner);
        }
        // Total = written so far + sealed TOC (nonce 12 + json + pad + tag 16) + trailer.
        let unpadded = self.out.n + (toc.len() + TOC_SEAL_LEN) as u64 + TRAILER_LEN;
        let pad = (padded_len(unpadded) - unpadded).min(room);
        let mut plain = Zeroizing::new(Vec::with_capacity(toc.len() + pad as usize));
        plain.extend_from_slice(&toc);
        plain.resize(toc.len() + pad as usize, b' ');
        let sealed = seal(&self.toc_key, &plain, &toc_aad(&self.header_hash));
        self.out.write_all(&sealed)?;
        self.out.write_all(&(sealed.len() as u64).to_be_bytes())?;
        self.out.write_all(END_MAGIC)?;
        self.out.flush()?;
        Ok(self.out.inner)
    }
}

fn too_many() -> Error {
    Error::Invalid("too many files for one .bunker file; make more than one".into())
}

/// The key of a version 2 stream. `header_hash` covers everything before the stream.
fn stream_key(fk: &[u8; 32], header_hash: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hkdf(fk, &[INFO_STREAM_V2, header_hash].concat()))
}

fn header_mac(version: u32, fk: &[u8; 32], head: &[u8]) -> [u8; 32] {
    let info = if version == 1 { INFO_HEADER } else { INFO_HEADER_V2 };
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(hkdf(fk, info));
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key.as_slice()).expect("any key length");
    m.update(head);
    m.finalize().into_bytes().into()
}

fn toc_aad(header_hash: &[u8; 32]) -> Vec<u8> {
    let mut a = b"FolderBunker bunker v1 toc\0".to_vec();
    a.extend_from_slice(header_hash);
    a
}

/// A .bunker file whose header has been read but that is not unlocked yet.
pub struct LockedBunker<R: Read + Seek> {
    input: R,
    header: Header,
    /// Bytes from the start through the header JSON (what the MAC covers).
    head: Vec<u8>,
    mac: [u8; 32],
    body_start: u64,
}

/// Does this look like a .bunker file? (Reads only the first line.)
pub fn is_bunker(first_bytes: &[u8]) -> bool {
    first_bytes.starts_with(PREFIX_START)
}

impl<R: Read + Seek> LockedBunker<R> {
    pub fn open(mut input: R) -> Result<Self> {
        let not_bunker = || Error::Invalid("not a .bunker file".into());
        input.seek(SeekFrom::Start(0))?;
        let mut first = Vec::new();
        (&mut input).take(MAX_PREFIX as u64).read_to_end(&mut first)?;
        if !first.starts_with(PREFIX_START) {
            return Err(not_bunker());
        }
        let nl = first.iter().position(|b| *b == b'\n').ok_or_else(not_bunker)?;
        input.seek(SeekFrom::Start(nl as u64 + 1))?;
        let mut magic = [0u8; 8];
        input.read_exact(&mut magic)?;
        if &magic[0..3] != b"FBX" {
            return Err(not_bunker());
        }
        let version = match &magic[0..4] {
            m if m == MAGIC => 1,
            m if m == MAGIC_V2 => 2,
            _ => return Err(Error::UnsupportedVersion(magic[3].wrapping_sub(b'0') as u32)),
        };
        let hlen = u32::from_be_bytes(to_array(&magic[4..8])?);
        if hlen > MAX_HEADER {
            return Err(Error::Invalid(".bunker header too large".into()));
        }
        let mut json = vec![0u8; hlen as usize];
        input.read_exact(&mut json)?;
        let mut mac = [0u8; 32];
        input.read_exact(&mut mac)?;
        let header: Header = serde_json::from_slice(&json)?;
        if header.v != version {
            return Err(Error::UnsupportedVersion(header.v));
        }
        if header.slots.is_empty() || header.slots.len() > MAX_SLOTS {
            return Err(Error::Invalid("bad .bunker slots".into()));
        }
        // At most one password slot (spec 4.2): opening a file never costs more than one Argon2id run.
        if header.slots.iter().filter(|s| matches!(s, Slot::Password { .. })).count() > 1 {
            return Err(Error::Invalid("bad .bunker slots".into()));
        }
        // A sealed key has one length (spec 5.1).
        for s in &header.slots {
            if let Slot::Password { kdf, sealed, .. } = s {
                if kdf == "argon2id" && unb64(sealed)?.len() != SEALED_KEY_LEN {
                    return Err(Error::Invalid("bad .bunker slots".into()));
                }
            }
        }
        // Made by a later app, with nothing this one knows how to open: an update helps, so say that.
        let known = |s: &Slot| match s {
            Slot::Password { kdf, .. } => kdf == "argon2id",
            Slot::Id { .. } => true,
            Slot::Unknown => false,
        };
        if !header.slots.iter().any(known) {
            return Err(Error::UnsupportedVersion(version));
        }
        let mut head = first[..=nl].to_vec();
        head.extend_from_slice(&magic);
        head.extend_from_slice(&json);
        let body_start = head.len() as u64 + 32;
        Ok(LockedBunker { input, header, head, mac, body_start })
    }

    pub fn has_password(&self) -> bool {
        self.header.slots.iter().any(|s| matches!(s, Slot::Password { .. }))
    }

    /// How many FolderBunker IDs can open it (who they are is not stored).
    pub fn id_count(&self) -> usize {
        self.header.slots.iter().filter(|s| matches!(s, Slot::Id { .. })).count()
    }

    /// The Argon2id cost of the password slot, so the app can warn about memory first.
    pub fn password_cost(&self) -> Option<KdfCost> {
        self.header.slots.iter().find_map(|s| match s {
            Slot::Password { m_kib, t, p, .. } => Some(KdfCost { m_kib: *m_kib, t: *t, p: *p }),
            _ => None,
        })
    }

    /// The password slot's salt (with `password_cost`), for deriving its key elsewhere.
    pub fn password_salt(&self) -> Option<[u8; 16]> {
        self.header.slots.iter().find_map(|s| match s {
            Slot::Password { salt, .. } => unb64(salt).ok().and_then(|v| to_array(&v).ok()),
            _ => None,
        })
    }

    /// Open with a key from `derive_password_key` (salt and cost from this file).
    pub fn unlock_password_key(self, kek: &[u8; 32]) -> Result<Bunker<R>> {
        let aad = slot_aad(self.header.v, &self.header.id, "password");
        let mut found = None;
        for s in &self.header.slots {
            if let Slot::Password { kdf, sealed, .. } = s {
                if kdf != "argon2id" {
                    return Err(Error::Invalid(format!("unknown kdf {kdf}")));
                }
                if let Ok(k) = open(kek, &unb64(sealed)?, &aad, Error::BadCredentials) {
                    found = Some(Zeroizing::new(k));
                    break;
                }
            }
        }
        let fk = found.ok_or(Error::BadCredentials)?;
        self.unlocked(Zeroizing::new(to_array(&fk)?))
    }

    pub fn unlock_password(self, password: &str) -> Result<Bunker<R>> {
        let aad = slot_aad(self.header.v, &self.header.id, "password");
        let mut found = None;
        for s in &self.header.slots {
            if let Slot::Password { kdf, m_kib, t, p, salt, sealed } = s {
                if kdf != "argon2id" {
                    return Err(Error::Invalid(format!("unknown kdf {kdf}")));
                }
                if *m_kib > MAX_M_KIB {
                    return Err(Error::Invalid("password memory cost above the 4 GiB limit".into()));
                }
                let kek = password_kek(&password_nfc(password), &unb64(salt)?, KdfCost { m_kib: *m_kib, t: *t, p: *p })?;
                match open(&kek, &unb64(sealed)?, &aad, Error::BadCredentials) {
                    Ok(k) => {
                        found = Some(Zeroizing::new(k));
                        break;
                    }
                    Err(Error::BadCredentials) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        let fk = found.ok_or(Error::BadCredentials)?;
        self.unlocked(Zeroizing::new(to_array(&fk)?))
    }

    pub fn unlock_identity(self, me: &Identity) -> Result<Bunker<R>> {
        let aad = slot_aad(self.header.v, &self.header.id, "id");
        let mut found = None;
        for s in &self.header.slots {
            if let Slot::Id { wrap } = s {
                match me.unwrap(wrap, &aad) {
                    Ok(k) => {
                        found = Some(Zeroizing::new(k));
                        break;
                    }
                    // A slot for someone else (or a malformed one): try the next.
                    Err(_) => continue,
                }
            }
        }
        let fk = found.ok_or(Error::BadCredentials)?;
        self.unlocked(Zeroizing::new(to_array(&fk)?))
    }

    fn unlocked(mut self, fk: Zeroizing<[u8; 32]>) -> Result<Bunker<R>> {
        if !subtle_eq::ct_eq(&header_mac(self.header.v, &fk, &self.head), &self.mac) {
            return Err(Error::Tampered);
        }
        let mut full = self.head.clone();
        full.extend_from_slice(&self.mac);
        let header_hash: [u8; 32] = Sha256::digest(&full).into();

        let total = self.input.seek(SeekFrom::End(0))?;
        if self.header.v == 2 {
            return self.unlocked_v2(&stream_key(&fk, &header_hash), total);
        }
        if total < self.body_start + TRAILER_LEN {
            return Err(Error::Tampered);
        }
        self.input.seek(SeekFrom::Start(total - TRAILER_LEN))?;
        let mut trailer = [0u8; TRAILER_LEN as usize];
        self.input.read_exact(&mut trailer)?;
        if &trailer[8..12] != END_MAGIC {
            return Err(Error::Tampered);
        }
        let toc_len = u64::from_be_bytes(to_array(&trailer[0..8])?);
        if toc_len > max_toc(total) || toc_len + TRAILER_LEN > total - self.body_start {
            return Err(Error::Tampered);
        }
        let toc_start = total - TRAILER_LEN - toc_len;
        self.input.seek(SeekFrom::Start(toc_start))?;
        let mut sealed = Zeroizing::new(Vec::new());
        sealed
            .try_reserve_exact(toc_len as usize)
            .map_err(|_| Error::NotEnoughMemory(toc_len.div_ceil(1024 * 1024)))?;
        sealed.resize(toc_len as usize, 0u8);
        self.input.read_exact(&mut sealed)?;
        let toc_key: Zeroizing<[u8; 32]> = Zeroizing::new(hkdf(fk.as_slice(), INFO_TOC));
        let mut toc: Toc = serde_json::from_slice(open_in_place(&toc_key, &mut sealed, &toc_aad(&header_hash))?)?;
        if toc.v != 1 {
            return Err(Error::UnsupportedVersion(toc.v));
        }
        check_entries(&toc.entries, self.body_start, toc_start, FILE_HEADER_LEN as u64, check_path_v1)?;
        if toc.entries.iter().any(|e| e.path.contains(turns_text)) {
            let safe = safe_paths(toc.entries.iter().map(|e| e.path.as_str()).collect());
            toc.entries.iter_mut().zip(safe).for_each(|(e, path)| e.path = path);
        }
        let content_key = Zeroizing::new(hkdf(fk.as_slice(), INFO_CONTENT));
        Ok(Bunker { input: self.input, body: Body::Streams { content_key }, entries: toc.entries })
    }

    fn unlocked_v2(mut self, key: &[u8; 32], total: u64) -> Result<Bunker<R>> {
        let sealed = total - self.body_start.min(total);
        let plain = plain_len(sealed).map_err(|_| Error::Tampered)?;
        // A length that isn't padded is refused too: a program that forgot the padding would give sizes away.
        if plain < FOOTER_LEN || encrypted_len(plain) != sealed || padded_stream_len(plain) != plain {
            return Err(Error::Tampered);
        }
        self.input.seek(SeekFrom::Start(self.body_start))?;
        let mut head = [0u8; FILE_HEADER_LEN];
        self.input.read_exact(&mut head)?;
        let one = OneStream {
            cipher: FileCipher::open(key, &head).map_err(|_| Error::Tampered)?,
            start: self.body_start + FILE_HEADER_LEN as u64,
        };
        // Only the last chunk says where the stream ends. The length is a whole number of chunks, so it is empty.
        let last = u32::try_from(plain / CHUNK_LEN as u64).map_err(|_| Error::Tampered)?;
        let mut tag = [0u8; TAG_LEN];
        self.input.seek(SeekFrom::Start(total - TAG_LEN as u64))?;
        self.input.read_exact(&mut tag)?;
        one.cipher.decrypt_chunk(last, true, &tag)?;

        let mut footer = [0u8; FOOTER_LEN as usize];
        one.part(&mut self.input, plain - FOOTER_LEN, FOOTER_LEN).read_exact(&mut footer).map_err(io_bad_data)?;
        let toc_at = u64::from_be_bytes(to_array(&footer[..8])?);
        let toc_len = u64::from_be_bytes(to_array(&footer[8..])?);
        let fits = toc_at.checked_add(toc_len).is_some_and(|end| end <= plain - FOOTER_LEN);
        if toc_len > MAX_TOC || !fits {
            return Err(Error::Tampered);
        }
        let mut json = Zeroizing::new(Vec::new());
        json.try_reserve_exact(toc_len as usize)
            .map_err(|_| Error::NotEnoughMemory(toc_len.div_ceil(1024 * 1024)))?;
        json.resize(toc_len as usize, 0u8);
        one.part(&mut self.input, toc_at, toc_len).read_exact(&mut json).map_err(io_bad_data)?;
        let toc: Toc = serde_json::from_slice(&json)?;
        if toc.v != 2 {
            return Err(Error::UnsupportedVersion(toc.v));
        }
        check_entries(&toc.entries, 0, toc_at, 0, check_path)?;
        Ok(Bunker { input: self.input, body: Body::One(one), entries: toc.entries })
    }
}

/// The files must fill `start..end` exactly, in order, with no gaps, and every path must be safe.
fn check_entries(entries: &[Entry], start: u64, end: u64, min_len: u64, check: fn(&str) -> Result<()>) -> Result<()> {
    let mut pos = start;
    let mut paths = Paths::default();
    for e in entries {
        check(&e.path)?;
        paths.add(&e.path, e.dir)?;
        if e.dir {
            continue;
        }
        if e.offset != pos || e.len < min_len || !(e.comp == "none" || e.comp == "deflate") {
            return Err(Error::Tampered);
        }
        pos = pos.checked_add(e.len).ok_or(Error::Tampered)?;
    }
    if pos != end {
        return Err(Error::Tampered);
    }
    Ok(())
}

/// Constant-time comparison without another dependency.
mod subtle_eq {
    pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut d = 0u8;
        for i in 0..32 {
            d |= a[i] ^ b[i];
        }
        d == 0
    }
}

/// An unlocked .bunker file: list and extract its contents.
pub struct Bunker<R: Read + Seek> {
    input: R,
    body: Body,
    entries: Vec<Entry>,
}

enum Body {
    /// Version 1: a stream for each file.
    Streams { content_key: Zeroizing<[u8; 32]> },
    /// Version 2: one stream with everything in it.
    One(OneStream),
}

/// The opened stream of a version 2 file.
struct OneStream {
    cipher: FileCipher,
    /// Where its first chunk is in the .bunker file.
    start: u64,
}

impl OneStream {
    /// Reads the plain bytes `at..at + len`. The caller has checked that they lie inside the stream.
    fn part<'a, R: Read + Seek>(&'a self, input: &'a mut R, at: u64, len: u64) -> Part<'a, R> {
        Part { stream: self, input, at, left: len, chunk: Zeroizing::new(vec![]), index: None }
    }
}

struct Part<'a, R> {
    stream: &'a OneStream,
    input: &'a mut R,
    at: u64,
    left: u64,
    /// The opened chunk, and which one it is.
    chunk: Zeroizing<Vec<u8>>,
    index: Option<u64>,
}

impl<R: Read + Seek> Read for Part<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let index = self.at / CHUNK_LEN as u64;
        if self.index != Some(index) {
            let damaged = || io::Error::new(io::ErrorKind::InvalidData, "the .bunker file is damaged");
            let mut sealed = [0u8; CHUNK_LEN + TAG_LEN];
            // Chunks in a row need no seek, which would throw a buffered reader's buffer away every time.
            if self.index.take().is_none_or(|i| i + 1 != index) {
                self.input.seek(SeekFrom::Start(self.stream.start + index * sealed.len() as u64))?;
            }
            self.input.read_exact(&mut sealed)?;
            // Never the last chunk: that one is empty.
            let n = u32::try_from(index).map_err(|_| damaged())?;
            self.chunk = Zeroizing::new(self.stream.cipher.decrypt_chunk(n, false, &sealed).map_err(|_| damaged())?);
            self.index = Some(index);
        }
        let from = (self.at % CHUNK_LEN as u64) as usize;
        let n = buf.len().min(CHUNK_LEN - from).min(usize::try_from(self.left).unwrap_or(usize::MAX));
        buf[..n].copy_from_slice(&self.chunk[from..from + n]);
        self.at += n as u64;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Fails a write once more than `limit` bytes come out (stops decompression bombs).
struct Limit<W> {
    inner: W,
    left: u64,
}

impl<W: Write> Write for Limit<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.left {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "file is larger than its listed size"));
        }
        let k = self.inner.write(buf)?;
        self.left -= k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<R: Read + Seek> Bunker<R> {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Total plain size of the files inside, as listed (never more than the largest u64).
    pub fn total_size(&self) -> u64 {
        self.entries.iter().fold(0, |sum, e| sum.saturating_add(e.size))
    }

    /// Decrypt (and decompress) entry `index` into `out`. Every byte is authenticated,
    /// and the result must have exactly the listed size. Returns the size.
    pub fn extract(&mut self, index: usize, out: impl Write) -> Result<u64> {
        let e = self.entries.get(index).ok_or_else(|| Error::Invalid("no such entry".into()))?.clone();
        if e.dir {
            return Err(Error::Invalid(format!("{:?} is a folder", e.path)));
        }
        let mut lim = Limit { inner: out, left: e.size };
        match &self.body {
            Body::Streams { content_key } => {
                // Check the stream's header is the one the TOC lists.
                self.input.seek(SeekFrom::Start(e.offset))?;
                let mut fh = [0u8; FILE_HEADER_LEN];
                self.input.read_exact(&mut fh)?;
                if b64(&Sha256::digest(fh)) != e.fh {
                    return Err(Error::Tampered);
                }
                self.input.seek(SeekFrom::Start(e.offset))?;
                let stream = (&mut self.input).take(e.len);
                unpack(&e, &mut lim, |out| decrypt_stream(content_key, stream, out))?;
            }
            Body::One(one) => {
                let part = one.part(&mut self.input, e.offset, e.len);
                unpack(&e, &mut lim, |out| copy(part, &mut { out }).map(|_| ()))?;
            }
        }
        lim.flush()?;
        if lim.left != 0 {
            return Err(Error::Tampered);
        }
        Ok(e.size)
    }

    /// Index of the entry at `path`, if any.
    pub fn find(&self, path: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.path == path)
    }
}

/// Runs `decrypt` into `out`, decompressing on the way if the entry says so.
fn unpack<W: Write>(e: &Entry, out: &mut W, decrypt: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
    if e.comp == "deflate" {
        let mut dec = DeflateDecoder::new(out);
        decrypt(&mut dec).map_err(bad_data)?;
        dec.try_finish().map_err(|err| bad_data(Error::Io(err)))
    } else {
        decrypt(out).map_err(bad_data)
    }
}

fn io_bad_data(e: io::Error) -> Error {
    bad_data(Error::Io(e))
}

/// A broken deflate stream or a size mismatch inside authenticated data means the
/// file was made wrongly or changed: report it as tampered, never as partial success.
fn bad_data(e: Error) -> Error {
    match e {
        Error::Io(ref ioe) if ioe.kind() == io::ErrorKind::InvalidData || ioe.kind() == io::ErrorKind::InvalidInput => {
            Error::Tampered
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const FAST: KdfCost = KdfCost { m_kib: 1024, t: 1, p: 1 };

    fn opts(pw: Option<&str>, rcpt: Vec<PublicIdentity>) -> PackOptions {
        PackOptions { password: pw.map(Into::into), cost: FAST, recipients: rcpt, compress: true, password_key: None }
    }

    fn sample_files() -> Vec<(&'static str, Vec<u8>)> {
        let text = "hello FolderBunker ".repeat(20_000).into_bytes(); // compresses well
        let random_bytes: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        vec![
            ("notes.txt", text),
            ("Photos/2026/IMG_0001.jpg", random_bytes),
            ("empty.bin", vec![]),
            ("Exact/chunk – Şçğ.bin", vec![7u8; 65536]),
        ]
    }

    fn pack(o: &PackOptions) -> Vec<u8> {
        pack_version(o, 1)
    }

    fn pack_version(o: &PackOptions, version: u32) -> Vec<u8> {
        let mut w = BunkerWriter::with_version(Vec::new(), o, version).unwrap();
        w.add_dir("Empty folder", Some(1_765_000_000)).unwrap();
        for (p, d) in sample_files() {
            w.add_file(p, Some(1_765_000_000), Cursor::new(d)).unwrap();
        }
        w.finish().unwrap()
    }

    fn check_all(b: &mut Bunker<Cursor<Vec<u8>>>) {
        for (p, d) in sample_files() {
            let i = b.find(p).unwrap();
            let mut out = Vec::new();
            assert_eq!(b.extract(i, &mut out).unwrap(), d.len() as u64);
            assert_eq!(out, d, "{p}");
        }
        assert!(b.entries()[b.find("Empty folder").unwrap()].dir);
    }

    #[test]
    fn password_round_trip() {
        let bytes = pack(&opts(Some("correct horse battery"), vec![]));
        assert!(bytes.starts_with(PREFIX));
        assert_eq!(bytes.len() as u64, padme(bytes.len() as u64));
        let l = LockedBunker::open(Cursor::new(bytes.clone())).unwrap();
        assert!(l.has_password());
        assert_eq!(l.id_count(), 0);
        let mut b = l.unlock_password("correct horse battery").unwrap();
        check_all(&mut b);
        assert_eq!(b.entries()[b.find("notes.txt").unwrap()].comp, "deflate");
        assert_eq!(b.entries()[b.find("Photos/2026/IMG_0001.jpg").unwrap()].comp, "none");
        let l = LockedBunker::open(Cursor::new(bytes)).unwrap();
        assert!(matches!(l.unlock_password("wrong password!"), Err(Error::BadCredentials)));
    }

    /// What someone without any key can work out from a .bunker file: the stored size of each file, taken from the
    /// readable "FBF1" at the start of every stream in version 1.
    fn sizes_seen_without_a_key(bytes: &[u8]) -> Vec<u64> {
        let marks: Vec<usize> = bytes.windows(8).enumerate().filter(|(_, w)| w == b"FBF1\x01\x10\0\0").map(|(i, _)| i).collect();
        let toc = u64::from_be_bytes(bytes[bytes.len() - 12..bytes.len() - 4].try_into().unwrap());
        let end = (bytes.len() as u64).checked_sub(12 + toc).filter(|_| bytes.ends_with(END_MAGIC)).unwrap_or(bytes.len() as u64);
        let ends = marks.iter().skip(1).map(|m| *m as u64).chain([end]);
        marks.iter().zip(ends).map(|(m, end)| plain_len(end - *m as u64).unwrap()).collect()
    }

    fn pack_sizes(version: u32, sizes: &[usize]) -> Vec<u8> {
        let o = PackOptions { compress: false, ..opts(Some("pw-1234567890"), vec![]) };
        let mut w = BunkerWriter::with_version(Vec::new(), &o, version).unwrap();
        for (i, n) in sizes.iter().enumerate() {
            w.add_file(&format!("{i:03}.bin"), None, Cursor::new(vec![i as u8; *n])).unwrap();
        }
        w.finish().unwrap()
    }

    #[test]
    fn number_and_sizes_of_files_cannot_be_seen() {
        let sizes = [39, 70_000, 0, 65_536, 200_000];
        // The same look at a version 1 file gives every size away, so the look works.
        assert_eq!(sizes_seen_without_a_key(&pack_sizes(1, &sizes)), sizes.map(|n| n as u64));
        // Version 2: one stream, and its only size is the rounded total.
        let many = pack_sizes(2, &sizes);
        let total: usize = sizes.iter().sum();
        let seen = sizes_seen_without_a_key(&many);
        assert_eq!(seen.len(), 1);
        assert!(seen[0] > total as u64 && seen[0] % CHUNK_LEN as u64 == 0);
        // One file, or 200, with about as much in them: the same length and the same readable header but for the
        // random parts.
        for other in [pack_sizes(2, &[total]), pack_sizes(2, &[total / 200; 200]), pack_sizes(2, &[total + 40_000])] {
            assert_eq!(other.len(), many.len());
            assert_eq!(sizes_seen_without_a_key(&other), seen);
            let header = |b: &[u8]| {
                let mut h = LockedBunker::open(Cursor::new(b.to_vec())).unwrap().header;
                h.id.clear();
                if let Slot::Password { salt, sealed, .. } = &mut h.slots[0] {
                    (*salt, *sealed) = (salt.len().to_string(), sealed.len().to_string());
                }
                serde_json::to_string(&h).unwrap()
            };
            assert_eq!(header(&other), header(&many));
        }
        // No number in the file says where anything is: not the offsets, sizes or the contents list's place.
        let b = LockedBunker::open(Cursor::new(many.clone())).unwrap().unlock_password("pw-1234567890").unwrap();
        for n in b.entries().iter().flat_map(|e| [e.offset, e.len]).chain([total as u64]).filter(|n| *n > 255) {
            assert!(!many.windows(8).any(|w| w == n.to_be_bytes() || w == n.to_le_bytes()), "{n} can be read");
        }
        // Everything small looks the same.
        assert_eq!(pack_sizes(2, &[1]).len(), pack_sizes(2, &[1_000; 30]).len());
    }

    #[test]
    fn version_2_round_trip() {
        let (alice, eve) = (Identity::generate(), Identity::generate());
        let bytes = pack_version(&opts(Some("correct horse battery"), vec![alice.public().clone()]), 2);
        assert!(bytes.starts_with(PREFIX_V2) && is_bunker(&bytes));
        let open = || LockedBunker::open(Cursor::new(bytes.clone())).unwrap();
        let mut b = open().unlock_password("correct horse battery").unwrap();
        check_all(&mut b);
        check_all(&mut b); // in any order, as often as wanted
        assert_eq!(b.entries()[b.find("notes.txt").unwrap()].comp, "deflate");
        check_all(&mut open().unlock_identity(&alice).unwrap());
        assert!(matches!(open().unlock_password("wrong password!"), Err(Error::BadCredentials)));
        assert!(matches!(open().unlock_identity(&eve), Err(Error::BadCredentials)));
        // Nothing inside, and contents that end at, just before and just after a chunk edge.
        for n in [0, 1, CHUNK_LEN - 300, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN] {
            let bytes = pack_sizes(2, &[n, 5, n]);
            let mut b = LockedBunker::open(Cursor::new(bytes)).unwrap().unlock_password("pw-1234567890").unwrap();
            for (i, want) in [n, 5, n].into_iter().enumerate() {
                let mut out = vec![];
                b.extract(i, &mut out).unwrap();
                assert!(out == vec![i as u8; want], "{n}");
            }
        }
        assert!(LockedBunker::open(Cursor::new(pack_sizes(2, &[]))).unwrap().unlock_password("pw-1234567890").unwrap().entries().is_empty());
    }

    /// `Stream` must give what `encrypt_stream` gives: that is the format on paper, and what was reviewed.
    #[test]
    fn the_stream_is_the_vaults_file_format() {
        for n in [0, 1, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN + 7] {
            let data: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
            let mut out = vec![];
            let mut s = Stream::start(&[3; 32], &mut out).unwrap();
            for piece in data.chunks(10_007) {
                s.write(piece, &mut out).unwrap();
            }
            s.finish(&mut out).unwrap();
            assert_eq!(out.len() as u64, encrypted_len(n as u64));
            let mut back = vec![];
            decrypt_stream(&[3; 32], &out[..], &mut back).unwrap();
            assert!(back == data, "{n}");
        }
    }

    #[test]
    fn version_2_lengths() {
        for bits in 0..50 {
            for l in [1u64 << bits, (1 << bits) + 1, (1 << bits) + (1 << bits) / 3] {
                let p = padded_stream_len(l);
                assert!(p >= l && p % CHUNK_LEN as u64 == 0 && padded_stream_len(p) == p, "{l} -> {p}");
                assert!(p - l < CHUNK_LEN as u64 || (p - l) * 31 <= l, "{l} -> {p}: too much padding");
            }
        }
    }

    /// Ends a version 2 file by hand: `inside` is everything in the stream.
    fn by_hand(inside: &[u8]) -> Vec<u8> {
        let mut w = BunkerWriter::with_version(Vec::new(), &opts(Some("pw-1234567890"), vec![]), 2).unwrap();
        let mut stream = w.stream.take().unwrap();
        stream.write(inside, &mut w.out).unwrap();
        stream.finish(&mut w.out).unwrap();
        w.out.inner
    }

    #[test]
    fn version_2_refuses_what_is_made_wrong() {
        let unlock = |bytes: Vec<u8>| LockedBunker::open(Cursor::new(bytes)).unwrap().unlock_password("pw-1234567890").map(|_| ());
        let toc = br#"{"v":2,"entries":[{"path":"a","size":3,"offset":0,"len":3}]}"#;
        let inside = |len: usize, toc_at: u64, toc_len: u64| {
            let mut v = b"abc".to_vec();
            v.extend_from_slice(toc);
            v.resize(len - 16, 0);
            v.extend_from_slice(&toc_at.to_be_bytes());
            v.extend_from_slice(&toc_len.to_be_bytes());
            v
        };
        let n = toc.len() as u64;
        unlock(by_hand(&inside(CHUNK_LEN, 3, n))).unwrap();
        // Not padded, or not enough: the length would say how much is inside.
        for len in [100, CHUNK_LEN - 1, CHUNK_LEN + 1, 65 * CHUNK_LEN] {
            assert!(matches!(unlock(by_hand(&inside(len, 3, n))), Err(Error::Tampered)), "{len}");
        }
        // A contents list that lies outside, is too long, or leaves a gap after the files.
        for (at, len) in [(u64::MAX, n), (3, u64::MAX), (CHUNK_LEN as u64, n), (3, MAX_TOC + 1)] {
            assert!(matches!(unlock(by_hand(&inside(CHUNK_LEN, at, len))), Err(Error::Tampered)), "{at} {len}");
        }
        let mut gap = inside(CHUNK_LEN, 4, n);
        gap.insert(3, 0);
        gap.remove(CHUNK_LEN - 17);
        assert!(matches!(unlock(by_hand(&gap)), Err(Error::Tampered)));
        // A stream under another file's header, even one with the same password.
        let (a, b) = (by_hand(&inside(CHUNK_LEN, 3, n)), by_hand(&inside(CHUNK_LEN, 3, n)));
        let at = LockedBunker::open(Cursor::new(a.clone())).unwrap().body_start as usize;
        assert!(unlock([&a[..at], &b[at..]].concat()).is_err());
    }

    #[test]
    fn later_versions_and_slots_ask_for_an_update() {
        let with = |bytes: Vec<u8>, from: &[u8], to: &[u8]| {
            let at = bytes.windows(from.len()).position(|w| w == from).unwrap();
            [&bytes[..at], to, &bytes[at + from.len()..]].concat()
        };
        let new = |b| matches!(LockedBunker::open(Cursor::new(b)), Err(Error::UnsupportedVersion(_)));
        for v in [1, 2] {
            let bytes = pack_version(&opts(Some("pw-1234567890"), vec![]), v);
            let magic = format!("FBX{v}");
            assert!(new(with(bytes.clone(), magic.as_bytes(), b"FBX3")));
            assert!(new(with(bytes.clone(), br#""type":"password""#, br#""type":"passkeys""#)));
            assert!(new(with(bytes, b"argon2id", b"argon3id")));
        }
        assert!(matches!(BunkerWriter::with_version(vec![], &opts(Some("x"), vec![]), 3), Err(Error::UnsupportedVersion(3))));
    }

    #[test]
    fn nfc_and_nfd_passwords_match() {
        let bytes = pack(&opts(Some("Şifre-e\u{301}-1234"), vec![]));
        let l = LockedBunker::open(Cursor::new(bytes)).unwrap();
        assert!(l.unlock_password("S\u{327}ifre-\u{e9}-1234").is_ok());
    }

    #[test]
    fn id_round_trip_and_others_cannot_open() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let eve = Identity::generate();
        let bytes = pack(&opts(None, vec![alice.public().clone(), bob.public().clone()]));
        let l = LockedBunker::open(Cursor::new(bytes.clone())).unwrap();
        assert!(!l.has_password());
        assert_eq!(l.id_count(), 2);
        check_all(&mut l.unlock_identity(&bob).unwrap());
        check_all(&mut LockedBunker::open(Cursor::new(bytes.clone())).unwrap().unlock_identity(&alice).unwrap());
        let l = LockedBunker::open(Cursor::new(bytes)).unwrap();
        assert!(matches!(l.unlock_identity(&eve), Err(Error::BadCredentials)));
    }

    #[test]
    fn password_and_id_together() {
        let me = Identity::generate();
        let bytes = pack(&opts(Some("a long passphrase"), vec![me.public().clone()]));
        check_all(&mut LockedBunker::open(Cursor::new(bytes.clone())).unwrap().unlock_password("a long passphrase").unwrap());
        check_all(&mut LockedBunker::open(Cursor::new(bytes)).unwrap().unlock_identity(&me).unwrap());
    }

    #[test]
    fn key_derived_elsewhere_round_trip() {
        // Android: Argon2id runs in another process; the same file results.
        let key = derive_password_key("river-copper-hat-42", None, FAST).unwrap();
        let o = PackOptions { password: None, cost: FAST, recipients: vec![], compress: true, password_key: Some(key) };
        let bytes = pack(&o);
        let l = LockedBunker::open(Cursor::new(bytes.clone())).unwrap();
        let (salt, cost) = (l.password_salt().unwrap(), l.password_cost().unwrap());
        let again = derive_password_key("river-copper-hat-42", Some(salt), cost).unwrap();
        check_all(&mut l.unlock_password_key(&again.kek).unwrap());
        // And the plain password opens it too.
        check_all(&mut LockedBunker::open(Cursor::new(bytes.clone())).unwrap().unlock_password("river-copper-hat-42").unwrap());
        let wrong = derive_password_key("wrong password!!", Some(salt), cost).unwrap();
        assert!(matches!(LockedBunker::open(Cursor::new(bytes)).unwrap().unlock_password_key(&wrong.kek), Err(Error::BadCredentials)));
    }

    #[test]
    fn a_second_password_slot_is_refused() {
        let bytes = pack(&opts(Some("pw-1234567890"), vec![]));
        let start = PREFIX.len() + 4;
        let len = u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap()) as usize;
        let mut header: Header = serde_json::from_slice(&bytes[start + 4..start + 4 + len]).unwrap();
        let again = header.slots[0].clone();
        header.slots.push(again);
        let json = serde_json::to_vec(&header).unwrap();
        let mut bad = bytes[..start].to_vec();
        bad.extend_from_slice(&(json.len() as u32).to_be_bytes());
        bad.extend_from_slice(&json);
        bad.extend_from_slice(&bytes[start + 4 + len..]);
        assert!(matches!(LockedBunker::open(Cursor::new(bad)), Err(Error::Invalid(_))));
    }

    #[test]
    fn deep_paths_are_refused() {
        let deep = |parts: usize| vec!["a"; parts].join("/");
        assert!(check_path(&deep(MAX_PATH_PARTS)).is_ok());
        assert!(check_path(&deep(MAX_PATH_PARTS + 1)).is_err());
        let mut w = BunkerWriter::new(Vec::new(), &opts(Some("pw-1234567890"), vec![])).unwrap();
        assert!(w.add_dir(&deep(MAX_PATH_PARTS + 1), None).is_err());
    }

    #[test]
    fn too_many_items_are_refused() {
        let mut p = Paths::default();
        p.add("Photos/2026/a.jpg", false).unwrap();
        p.add("Photos/2026/b.jpg", false).unwrap();
        assert_eq!((p.entries.len(), p.folders.len()), (2, 2), "each folder counts once");
        assert!(p.add("Photos/2026/b.jpg", false).is_err(), "twice");
        let mut p = Paths::default();
        for i in 0..MAX_ITEMS {
            p.add(&i.to_string(), false).unwrap();
        }
        assert!(p.add("one more", false).is_err());
        // Folders that only show in paths count as well.
        let mut p = Paths::default();
        let folders = vec!["x"; MAX_PATH_PARTS - 2].join("/");
        let added = (0..MAX_ITEMS).take_while(|i| p.add(&format!("{i}/{folders}/f"), false).is_ok()).count();
        assert_eq!(added, MAX_ITEMS / MAX_PATH_PARTS);
    }

    #[test]
    fn padding_never_makes_a_file_unreadable() {
        // Around every size from 1 byte to 4 TB, just above and below each power of two and in between.
        for bits in 0..42 {
            for l in [(1u64 << bits) - 1, (1 << bits) + 1, (1 << bits) + (1 << bits) / 3, (1 << bits) / 2 * 3 + 12_345] {
                let p = padded_len(l);
                assert!(p >= l && p - l < 32 << 20, "{l} -> {p}");
                assert!(l > 1 << 30 || p == padme(l), "smaller files keep the full padding");
                // The padding of files made before the cap is still accepted.
                let old = padme(l);
                assert!(old - l + 1024 <= max_toc(old), "a file of {old} bytes could not be opened");
            }
        }
        assert_eq!(max_toc(1 << 30), MAX_TOC);
        // The full padding of a big file is more than `MAX_TOC` by itself.
        assert!(padme(9_000_000_000) - 9_000_000_000 > MAX_TOC);
        assert!(max_toc(100 << 30) < 2 << 30);
    }

    #[test]
    fn a_table_of_contents_no_app_could_open_is_not_written() {
        let mut w = BunkerWriter::new(Vec::new(), &opts(Some("pw-1234567890"), vec![])).unwrap();
        let long = vec!["n".repeat(250); 16].join("/");
        for i in 0..17_000 {
            w.add_dir(&format!("{i}/{long}"), None).unwrap();
        }
        assert!(matches!(w.finish(), Err(Error::Invalid(_))));
    }

    #[test]
    fn reading_stops_at_the_item_limit() {
        let e = Entry { path: "a".into(), dir: true, size: 0, mtime: None, comp: "none".into(), offset: 0, len: 0, fh: String::new() };
        let one = serde_json::to_string(&e).unwrap();
        let toc = |n: usize| format!(r#"{{"v":1,"entries":[{}]}}"#, vec![one.as_str(); n].join(","));
        assert_eq!(serde_json::from_str::<Toc>(&toc(3)).unwrap().entries.len(), 3);
        assert!(serde_json::from_str::<Toc>(&toc(MAX_ITEMS + 1)).is_err());
    }

    #[test]
    fn sizes_from_a_crafted_file_do_not_overflow() {
        let bytes = pack(&opts(Some("pw-1234567890"), vec![]));
        let mut b = LockedBunker::open(Cursor::new(bytes)).unwrap().unlock_password("pw-1234567890").unwrap();
        assert_eq!(b.total_size(), sample_files().iter().map(|(_, d)| d.len() as u64).sum::<u64>());
        b.entries.iter_mut().for_each(|e| e.size = u64::MAX);
        assert_eq!(b.total_size(), u64::MAX);
    }

    #[test]
    fn suggested_passwords() {
        let words: HashSet<&str> = WORDS.split_whitespace().collect();
        assert_eq!((words.len(), WORDS.split_whitespace().count()), (256, 256), "8 bits a word");
        assert!(words.iter().all(|w| w.bytes().all(|b| b.is_ascii_lowercase())));
        let mut seen = HashSet::new();
        for _ in 0..500 {
            let p = suggested_password();
            let parts: Vec<&str> = p.split('-').collect();
            assert_eq!(parts.len(), 6, "{:?}", *p);
            assert!(parts[..5].iter().all(|w| words.contains(w)));
            assert!((10..=99).contains(&parts[5].parse::<u32>().unwrap()));
            assert!(seen.insert(p.to_string()), "the same suggestion twice");
        }
    }

    #[test]
    fn needs_a_way_to_open() {
        assert!(BunkerWriter::new(Vec::new(), &opts(None, vec![])).is_err());
    }

    #[test]
    fn any_flipped_byte_is_caught() {
        for version in [1, 2] {
            flip_bytes(version);
        }
    }

    fn flip_bytes(version: u32) {
        let bytes = pack_version(&opts(Some("pw-1234567890"), vec![]), version);
        // Version 2's padding is the one place where a change does no harm and isn't looked at.
        let padding = if version == 2 {
            let b = LockedBunker::open(Cursor::new(bytes.clone())).unwrap().unlock_password("pw-1234567890").unwrap();
            let used = b.entries.iter().map(|e| e.len).sum::<u64>() as usize + 4096;
            let Body::One(one) = &b.body else { panic!("one stream") };
            let chunk = CHUNK_LEN + TAG_LEN;
            one.start as usize + used.div_ceil(CHUNK_LEN) * chunk..bytes.len() - TAG_LEN - chunk
        } else {
            0..0
        };
        // Flip one byte at many places: header, slots, body, TOC, trailer. Every case must
        // fail to open or fail to extract; never return different data.
        let step = (bytes.len() / 97).max(1);
        for pos in (PREFIX.len()..bytes.len()).step_by(step) {
            let mut bad = bytes.clone();
            bad[pos] ^= 0x01;
            let ok = (|| -> Result<bool> {
                let mut b = LockedBunker::open(Cursor::new(bad))?.unlock_password("pw-1234567890")?;
                for (p, d) in sample_files() {
                    let i = b.find(p).ok_or(Error::Tampered)?;
                    let mut out = Vec::new();
                    b.extract(i, &mut out)?;
                    if out != d {
                        return Ok(false);
                    }
                }
                Ok(true)
            })();
            match ok {
                Err(_) => {}
                Ok(true) if padding.contains(&pos) => {}
                Ok(true) => panic!("flipping byte {pos} went unnoticed"),
                Ok(false) => panic!("flipping byte {pos} returned wrong data"),
            }
        }
    }

    #[test]
    fn truncation_and_appending_are_caught() {
        for version in [1, 2] {
            let bytes = pack_version(&opts(Some("pw-1234567890"), vec![]), version);
            let fails = |b: Vec<u8>| LockedBunker::open(Cursor::new(b)).and_then(|l| l.unlock_password("pw-1234567890")).is_err();
            // Also whole chunks less, which leaves version 2 a length that looks right.
            for cut in [1usize, 12, 100, CHUNK_LEN + TAG_LEN, 2 * (CHUNK_LEN + TAG_LEN), bytes.len() / 2] {
                assert!(fails(bytes[..bytes.len() - cut].to_vec()), "version {version}, {cut} bytes less");
            }
            for more in [5, CHUNK_LEN + TAG_LEN] {
                assert!(fails([&bytes[..], &vec![0; more]].concat()), "version {version}, {more} bytes more");
            }
        }
    }

    #[test]
    fn unsafe_paths_are_refused() {
        for p in ["", "/etc/passwd", "../x", "a/../b", "a//b", "a/./b", "C:\\x", "a\\b", "a\0b", "a/"] {
            assert!(check_path(p).is_err(), "{p:?}");
        }
        for p in ["a", "Photos/2026/IMG.jpg", "Şçğ – notes.txt", ".hidden"] {
            assert!(check_path(p).is_ok(), "{p:?}");
        }
        let mut w = BunkerWriter::new(Vec::new(), &opts(Some("pw-1234567890"), vec![])).unwrap();
        assert!(w.add_file("../evil", None, Cursor::new(vec![1])).is_err());
        w.add_file("same", None, Cursor::new(vec![1])).unwrap();
        assert!(w.add_file("same", None, Cursor::new(vec![1])).is_err());
    }

    /// A version 1 file whose list names `paths` (true for a folder), made without the writer's checks.
    fn v1_with_paths(paths: &[(&str, bool)]) -> Vec<u8> {
        let mut w = BunkerWriter::with_version(Vec::new(), &opts(Some("pw-1234567890"), vec![]), 1).unwrap();
        for (i, (_, dir)) in paths.iter().enumerate() {
            let name = i.to_string();
            if *dir { w.add_dir(&name, None).unwrap() } else { w.add_file(&name, None, Cursor::new(vec![i as u8])).unwrap() }
        }
        w.entries.iter_mut().zip(paths).for_each(|(e, (path, _))| e.path = path.to_string());
        w.finish().unwrap()
    }

    fn unlock(bytes: Vec<u8>) -> Result<Bunker<Cursor<Vec<u8>>>> {
        LockedBunker::open(Cursor::new(bytes))?.unlock_password("pw-1234567890")
    }

    #[test]
    fn names_that_turn_the_reading_direction_are_refused() {
        let mut w = BunkerWriter::with_version(Vec::new(), &opts(Some("pw-1234567890"), vec![]), 2).unwrap();
        for c in ('\u{202A}'..='\u{202E}').chain('\u{2066}'..='\u{2069}') {
            let path = format!("photo{c}gpj.exe");
            assert!(check_path(&path).is_err() && w.add_file(&path, None, &b"x"[..]).is_err(), "{path:?}");
            let toc = format!(r#"{{"v":2,"entries":[{{"path":"{path}","dir":true}}]}}"#);
            let mut inside = toc.clone().into_bytes();
            inside.resize(CHUNK_LEN - 8, 0);
            inside.extend_from_slice(&(toc.len() as u64).to_be_bytes());
            assert!(matches!(unlock(by_hand(&inside)), Err(Error::Invalid(_))), "{path:?}");
        }
        for fine in ["می\u{200C}خواهم.txt", "👨\u{200D}👩\u{200D}👧.jpg", "חשבונית.pdf"] {
            check_path(fine).unwrap();
        }
    }

    /// Version 1 files made before that rule still open, whole, with names that show as they are.
    #[test]
    fn version_1_files_with_such_names_still_open() {
        let paths = [
            ("\u{202A}C.txt", false), ("C.txt", false), ("C (2).txt", false), ("\u{202D}C.txt", false),
            ("\u{202B}תמונות\u{202C}/a.jpg", false), ("\u{202B}תמונות\u{202C}/b\u{2069}.jpg", false), ("\u{202E}", true),
        ];
        let mut b = unlock(v1_with_paths(&paths)).unwrap();
        let got: Vec<&str> = b.entries().iter().map(|e| e.path.as_str()).collect();
        assert_eq!(got, ["C (3).txt", "C.txt", "C (2).txt", "C (4).txt", "תמונות/a.jpg", "תמונות/b.jpg", "_"]);
        for i in 0..6 {
            let mut out = vec![];
            b.extract(i, &mut out).unwrap();
            assert_eq!(out, [i as u8]);
        }
    }

    #[test]
    fn a_path_is_a_file_or_a_folder() {
        for bad in [[("a", false), ("a/b", false)], [("a/b", false), ("a", false)], [("a", false), ("a/b/c", true)], [("a/b/c", true), ("a", false)]] {
            assert!(matches!(unlock(v1_with_paths(&bad)), Err(Error::Invalid(_))), "{bad:?}");
            let mut w = BunkerWriter::new(Vec::new(), &opts(Some("pw-1234567890"), vec![])).unwrap();
            let added = bad.iter().try_for_each(|(p, dir)| if *dir { w.add_dir(p, None) } else { w.add_file(p, None, &b"x"[..]) });
            assert!(added.is_err(), "{bad:?}");
        }
        for fine in [[("a", true), ("a/b", false)], [("a/b", false), ("a", true)], [("a", false), ("ab/c", false)]] {
            assert!(unlock(v1_with_paths(&fine)).is_ok(), "{fine:?}");
        }
    }

    #[test]
    fn a_sealed_key_has_one_length() {
        for version in [1, 2] {
            let bytes = pack_version(&opts(Some("pw-1234567890"), vec![]), version);
            let start = PREFIX.len() + 4;
            let len = u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap()) as usize;
            for n in [0, 28, 59, 60, 61, 76, 100_000] {
                let mut header: Header = serde_json::from_slice(&bytes[start + 4..start + 4 + len]).unwrap();
                let Slot::Password { sealed, .. } = &mut header.slots[0] else { panic!() };
                *sealed = b64(&vec![7u8; n]);
                let json = serde_json::to_vec(&header).unwrap();
                let changed = [&bytes[..start], &(json.len() as u32).to_be_bytes(), &json, &bytes[start + 4 + len..]].concat();
                assert_eq!(LockedBunker::open(Cursor::new(changed)).is_ok(), n == SEALED_KEY_LEN, "version {version}: {n} bytes");
            }
        }
    }

    #[test]
    fn padme_values() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(1000), 1024);
        for l in [100u64, 4097, 1 << 20, 123_456_789, 10_000_000_000] {
            let p = padme(l);
            assert!(p >= l && (p - l) * 100 <= l * 12, "{l} -> {p}");
        }
    }

    #[test]
    fn not_a_bunker() {
        assert!(LockedBunker::open(Cursor::new(b"PK\x03\x04 zip file".to_vec())).is_err());
        assert!(!is_bunker(b"%PDF-1.7"));
        assert!(is_bunker(PREFIX));
    }
}
