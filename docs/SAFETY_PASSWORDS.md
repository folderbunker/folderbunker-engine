# Safety passwords: decoy and terminator (VAULT_FORMAT.md section 10, draft)

1. Status: used by the FolderBunker iPhone app (decoy and terminator passwords, plus safety passwords set inside a decoy, item 15). Both are free for everyone. This file will be folded into VAULT_FORMAT.md as section 10. Code: `src/safety.rs`, FFI `fb_unlock_safe`, `fb_unlock_recovery_safe` and `fb_safety_*`.

2. Purpose. Optional passwords for when someone pressures the owner of the vault to unlock it. The decoy password opens a separate decoy vault. The terminator password destroys the real vault and opens the decoy in its place.

3. Algorithms. No new primitives: Argon2id (the password slot's salt and cost), AES-256-GCM, HKDF-SHA-256.

4. `vault.fbk.extra` (vault root, separate from `vault.fbk.json`, so the config MAC of format 2 is unchanged and older apps keep working):

       { "format": 1, "vault_id": "...",
         "slots": [ b64(61 bytes), b64(61 bytes) ],
         "state": b64(nonce || ct || tag) }

5. Slots. Slot 0 is the decoy password, slot 1 the terminator password. A slot in use is AES-256-GCM(kek, kind byte || decoy master key) with kek = Argon2id(NFC(password), password slot's salt, password slot's cost) and AAD = "FolderBunker v3 extra slot <i> vault <vault_id>". The kind byte equals the slot index. A slot not in use is 61 random bytes, the same length as a sealed one, so the file looks the same whatever is set.

6. State. AES-256-GCM with key HKDF-SHA-256(master key, "FolderBunker v3 extra state key"), AAD "FolderBunker v3 extra state vault <vault_id>", plaintext decoy master key (32) || flags (1: bit 0 decoy on, bit 1 terminator on) || last change (u64 big-endian, seconds since 1970).

7. Unlock. For each password form (3.4.6) ONE Argon2id with the password slot's salt and cost, then the password slot and both extra slots are all tried, every time. The password slot wins. A vault without the file is tried against two random slots, so the work is the same.

8. Decoy. A normal vault in a folder chosen by the app (iPhone: `Application Support/FolderBunker/Spare`), made empty when the real vault is first unlocked by a version with this feature, whatever the person sets. Its password slot is sealed with a random key and its recovery key is thrown away: it opens with its master key, kept in the real vault's state and in the decoy slot.

9. Terminator. In this order: shred `vault.fbk.json` and its `.next`, `.tmp`, `.v1`, `.damaged` copies and `vault.fbk.extra` (from here nothing in the real vault can be decrypted, not with the password, the recovery key or a member key), shred this device's local state for the vault, rename the vault folder to a hidden `.<random>.shred` sibling, give the decoy a password slot made from the kek already derived (same salt and cost, so no second Argon2id), move the decoy into the vault's folder, save its config. The app shreds the `.shred` folder in the background and again at its next start if it was interrupted.

10. Safeguards. Setting a safety password needs the vault password. A safety password the same as, or one edit (Levenshtein, after NFC) from, the vault password is refused, and so is one equal to the other safety password. The vault password can't be changed to a safety password. The recovery key and wrong passwords never terminate.

11. Password changes. With the file present and the cost unchanged, a new vault password keeps the slot's salt and cost, so the safety passwords keep working. A new cost (protection level) or a re-key gives the password slot a new salt: both extra slots are refilled with random bytes and turned off, and the app tells the person.

12. Limits (stated in the app). Hidden from a person in front of the phone: no sign on screen and no readable marker in the files. A forensic copy of the whole phone can show that the decoy folder holds files, or that the real vault is larger than what was shown. Erasing does not reach files shared or exported earlier, copies on other devices, or a copy taken before the password was typed. The iPhone vault is excluded from iCloud and Finder backups.

13. Inside the decoy (fixed 2026-12-18, so the decoy behaves like a complete vault). Change password replaces the decoy slot (slot 0) with the decoy master key sealed under the new password's kek (the real config's salt and cost; the real vault stays locked), after checking the old decoy password against slot 0, or without it when the decoy was opened with its own recovery key. A new password that opens the real password slot or the terminator slot is refused. The real vault's state is not touched (it can't be opened from the decoy), so its "last change" time stays. Make a new recovery key writes a recovery slot into the decoy's own config. On the lock screen, a recovery key is tried against the real vault and the decoy every time (`fb_unlock_recovery_safe`), so both take the same time; the decoy's key opens only the decoy and never terminates. After a terminator, the decoy's recovery key (if made) opens the vault that took the real one's place.

14. Free for everyone (owner, 2026-12-18, iPhone 1.5). Both safety passwords are part of the Free plan, so seeing them in a vault says nothing about a paid plan. No engine change. Inside the decoy the Safety rows open the same screen as in any vault: the decoy password is checked as the "vault password" (decoy slot only, never an unlock), the same "too close" rule applies, and the row then shows On until the next lock. Nothing is written and the real vault's safety passwords are never changed from the decoy.

15. Safety passwords set inside a decoy (owner OK 2026-12-18, iPhone 1.5). So that "set a decoy password, lock, type it" passes in a decoy too, the decoy and terminator passwords really work there, two levels deep. The extra file holds 6 slots (files from 1.2-1.4 hold 2; the others read as random and are written out at the next change): slot `2 * owner + kind` belongs to the vault at level `owner` (0 = the real vault, 1 = its decoy, 2 = the decoy's decoy; kind 0 = decoy, 1 = terminator). One Argon2id still tries every slot. The decoy at level 1 is in the decoy folder, level 2 in `<decoy folder>2`, level 3 in `<decoy folder>3`. The decoy made inside a vault whose master key is K has master key HKDF-SHA-256(K, "FolderBunker v3 decoy child key"), so the level above can find it again after a terminator moved it up (up to 16 steps). Each decoy vault has its own `vault.fbk.extra` (all slots random, state sealed with its own master key: its On/Off flags), the same shape as a real vault's.
    1. Setting one inside a decoy needs the password that opens that decoy (checked against its slot, never an unlock), and is refused when one typo from it, when it is the decoy's other safety password, or when it opens anything else (the real vault, another level): "Pick a different password", never saying where.
    2. A decoy password set at level L opens a new, empty vault at level L+1 (made at once, kept like the real vault's decoy). A terminator password set at level L, when typed: shreds level L's keys (config, copies, Face ID copy, extra file), moves it aside to be shredded with every level below L+1, moves level L+1 (or a new, empty vault) into level L's folder, and re-seals the slot that opened level L with the terminator password. The old decoy password then opens nothing. The real vault is not touched.
    3. The next real unlock notices that the decoy's key moved down the chain, updates its state and the app tells the owner once: "Your decoy was erased with a Terminator password set inside it. It now opens with that password." The real terminator still works and brings in that vault.
    4. Turning the decoy password off in the real vault, a new protection level, or a Nuke inside a decoy ends everything set below it (slots refilled, rows Off; a Nuke also shreds the decoys below). The real vault's Nuke takes every level.
    5. Level 3 has no slots: there the rows keep the 1.5 "shows On until the next lock" behaviour (item 14).
    6. Recovery keys, Change password, Face ID and Nuke work at every level, as in item 13.
    7. Limit: a forensic copy of the phone can show that the extra decoy folders exist (item 12).

