/* FolderBunker engine: C interface (folderbunker-ffi). GPL-3.0-or-later.
 *
 * Every function returns an FbStatus (0 = OK). On failure, *err (if err is not NULL) gets a
 * message; free it with fb_string_free. Strings are UTF-8 and NUL-terminated. Paths inside a
 * vault use "/" ("" = the top folder). Free returned strings with fb_string_free, byte buffers
 * with fb_bytes_free, vault handles with fb_vault_free. Handles are thread-safe.
 * local_dir (may be NULL) is this computer's folder for per-vault state (rollback counter,
 * config backup, change journal), for example ~/Library/Application Support/FolderBunker/vaults.
 */
#ifndef FOLDERBUNKER_H
#define FOLDERBUNKER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    FB_OK = 0,
    FB_BAD_CREDENTIALS = 1,
    FB_TAMPERED = 2,
    FB_UNSUPPORTED_VERSION = 3,
    FB_INVALID = 4,
    FB_NOT_ENOUGH_MEMORY = 5, /* *err holds the megabytes needed */
    FB_IO = 6,
    FB_CHANGED = 7,           /* format 2: an older or swapped version of the file */
    FB_INTEGRITY = 8,
    FB_CONFIG_TAMPERED = 9,
    FB_REKEY_PENDING = 10,
    FB_NOT_FOUND = 11,
    FB_ALREADY_EXISTS = 12,
    FB_NO_SUCH_MEMBER = 13,
    FB_CANCELLED = 14,        /* the progress callback asked to stop */
    FB_INTERNAL = 99
} FbStatus;

typedef struct FbVault FbVault;

typedef struct {
    uint8_t *ptr;
    size_t len;
} FbBytes;

typedef void (*FbProgress)(void *ctx, uint64_t done, uint64_t total);
/* Progress for a job that can be stopped: return nonzero to cancel it. */
typedef int32_t (*FbProgressCancel)(void *ctx, uint64_t done, uint64_t total);

void fb_string_free(char *s);
void fb_bytes_free(FbBytes b);
void fb_vault_free(FbVault *v);
uint32_t fb_format_version(void);

/* Create and unlock */
FbStatus fb_create(const char *dir, const char *password, uint32_t m_kib, uint32_t t, uint32_t p,
                   const char *local_dir, FbVault **vault_out, char **recovery_key_out, char **err);
FbStatus fb_unlock_password(const char *dir, const char *password, const char *local_dir,
                            FbVault **vault_out, char **err);
FbStatus fb_unlock_recovery_key(const char *dir, const char *recovery_key, const char *local_dir,
                                FbVault **vault_out, char **err);
FbStatus fb_unlock_member(const char *dir, const uint8_t *seed32, const char *local_dir,
                          FbVault **vault_out, char **err);
FbStatus fb_unlock_master_key(const char *dir, const uint8_t *key32, const char *local_dir,
                              FbVault **vault_out, char **err);
FbStatus fb_master_key(const FbVault *v, uint8_t *out32, char **err);
int32_t fb_is_vault(const char *dir);
/* {"format","vault_id","key_epoch","m_kib","t","p","members":[{"id","name"}]} */
FbStatus fb_info(const FbVault *v, char **json_out, char **err);
FbStatus fb_password_cost_at(const char *dir, uint32_t *m_kib, uint32_t *t, uint32_t *p);
int32_t fb_has_member_at(const char *dir, const char *id);

/* Integrity (format 2). JSON: {"clean","counter","rolled_back_from","repaired",
   "issues":[{"kind":"missing|unexpected|changed|manifest_damaged|state_damaged","path","is_folder"}]} */
FbStatus fb_check(const FbVault *v, char **json_out, char **err);
FbStatus fb_accept_changes(const FbVault *v, char **json_out, char **err);
FbStatus fb_accept_file(const FbVault *v, const char *path, char **err);
FbStatus fb_restore_config(const char *dir, const char *local_dir, int32_t *restored_out, char **err);
FbStatus fb_upgrade(const FbVault *v, char **err);
FbStatus fb_downgrade(const FbVault *v, char **err);

/* Files and folders. List JSON: [{"name","dir","size","modified"}]; stat JSON: {"dir","size","modified"}. */
FbStatus fb_read(const FbVault *v, const char *path, int32_t unchecked, FbBytes *bytes_out, char **err);
/* Only len bytes from offset (fewer at the end of the file). */
FbStatus fb_read_range(const FbVault *v, const char *path, uint64_t offset, size_t len, FbBytes *bytes_out, char **err);
FbStatus fb_write(const FbVault *v, const char *path, const uint8_t *data, size_t len, char **err);
/* Encrypt the file at `source` (a path on this computer) into the vault at `path`, for big files:
 * read in pieces, encrypted without holding the vault's lock, checked against the source byte for
 * byte, then put in place. progress (may be NULL) gets bytes done of twice the file's size; return
 * nonzero from it to stop (FB_CANCELLED, nothing left behind). FB_INTEGRITY if the check fails. */
FbStatus fb_write_file(const FbVault *v, const char *path, const char *source, FbProgressCancel progress,
                       void *ctx, char **err);
FbStatus fb_mkdir(const FbVault *v, const char *path, char **err);
FbStatus fb_list(const FbVault *v, const char *path, char **json_out, char **err);
FbStatus fb_stat(const FbVault *v, const char *path, char **json_out, char **err);
FbStatus fb_remove(const FbVault *v, const char *path, char **err);
FbStatus fb_move(const FbVault *v, const char *from, const char *to, char **err);
FbStatus fb_nuke(const FbVault *v, const char *path, char **err);
FbStatus fb_nuke_vault(const char *dir, char **err);
FbStatus fb_shred_file(const char *path, char **err);
FbStatus fb_shred_dir(const char *path, char **err);

/* Password, recovery key, members */
FbStatus fb_change_password(const FbVault *v, const char *new_password, uint32_t m_kib, uint32_t t,
                            uint32_t p, char **err);
FbStatus fb_set_password_cost(const FbVault *v, const char *password, uint32_t m_kib, uint32_t t,
                              uint32_t p, char **err);
FbStatus fb_check_password(const FbVault *v, const char *password, char **err);
FbStatus fb_reset_recovery_key(const FbVault *v, char **key_out, char **err);
FbStatus fb_add_member(const FbVault *v, const char *name, const char *x25519_b64,
                       const char *mlkem1024_b64, char **id_out, char **err);

/* Re-key (format 2). Step 1 makes the new keys; show *recovery_key_out (if not NULL), then step 2. */
FbStatus fb_rekey_prepare(const FbVault *v, const char *password, const char *new_password,
                          uint32_t m_kib, uint32_t t, uint32_t p, int32_t new_recovery,
                          const char *drop_member_id, FbVault **new_vault_out,
                          char **recovery_key_out, char **err);
/* Consumes new_vault. On success v holds the re-keyed vault. */
FbStatus fb_rekey_run(const FbVault *v, FbVault *new_vault, FbProgress progress, void *ctx, char **err);
int32_t fb_rekey_pending(const char *dir);
FbStatus fb_rekey_resume(const char *dir, const char *password, const char *recovery_key,
                         const char *local_dir, FbProgress progress, void *ctx, FbVault **vault_out,
                         char **err);
FbStatus fb_rekey_cancel(const char *dir, char **err);

/* Safety passwords (decoy and terminator; iPhone 1.2). See src/safety.rs. */
/* kind_out: 0 = real vault (handle for dir), 1 = decoy (handle for decoy_dir), 2 = terminated: the real
 * vault's keys are destroyed, the decoy now sits in dir; *trash_out is a folder to shred with fb_shred_dir. */
FbStatus fb_unlock_safe(const char *dir, const char *decoy_dir, const char *password, const char *local_dir,
                        FbVault **vault_out, int32_t *kind_out, int32_t *level_out, char **trash_out, char **err);
/* The folder of the decoy at level (1 = decoy_dir). Free path_out with fb_string_free. */
FbStatus fb_safety_decoy_dir(const char *decoy_dir, uint32_t level, char **path_out, char **err);
/* replaced_out (may be NULL): 1 = a terminator set inside the decoy erased the decoy since the last real unlock. */
FbStatus fb_safety_ensure(const FbVault *v, const char *decoy_dir, int32_t *replaced_out, char **err);
/* flags_out: bit 0 = decoy on, bit 1 = terminator on. changed_out may be NULL. Real vault or decoy (its own). */
FbStatus fb_safety_status(const FbVault *v, uint32_t *flags_out, uint64_t *changed_out, char **err);
/* which: 0 = decoy, 1 = terminator. new_password NULL = turn off. result_out: 0 = done,
 * 1 = too close to the vault password, 2 = same as the other safety password, 3 = already opens something else. */
FbStatus fb_safety_set(const FbVault *v, const char *decoy_dir, const char *password, uint32_t which,
                       const char *new_password, int32_t *result_out, char **err);
/* Inside a decoy (v = decoy handle): its own decoy/terminator password, for real. password = the one that opens
 * this decoy. result_out as fb_safety_set, plus 4 = deepest decoy (nothing can be set; show-only). */
FbStatus fb_safety_set_in_decoy(const FbVault *v, const char *vault_dir, const char *decoy_dir, const char *password,
                                uint32_t which, const char *new_password, int32_t *result_out, char **err);
/* Inside a decoy: end what was set inside it. shred_below 1 after its Nuke, 0 after a new protection level. */
FbStatus fb_safety_decoy_clear(const FbVault *v, const char *vault_dir, const char *decoy_dir, int32_t shred_below, char **err);
/* Real vault, after a new protection level: the decoys' own rows go Off too. */
FbStatus fb_safety_reset_nested(const FbVault *v, const char *decoy_dir, char **err);
/* Inside a decoy (v = decoy handle, any level): change the password that opens it. old_password NULL after a
 * recovery-key unlock. result_out: 0 = done, 2 = opens something else (refused). */
FbStatus fb_safety_change_decoy_password(const FbVault *v, const char *vault_dir, const char *decoy_dir,
                                         const char *old_password, const char *new_password, int32_t *result_out,
                                         char **err);
/* Inside a decoy (v = decoy handle): check the password that opens it. Never unlocks the real vault or terminates. */
FbStatus fb_safety_check_decoy_password(const FbVault *v, const char *vault_dir, const char *decoy_dir,
                                        const char *password, char **err);
/* Recovery key: the real vault's or a decoy's. kind_out: 0 = real (dir), 1 = decoy (level_out, may be NULL). */
FbStatus fb_unlock_recovery_safe(const char *dir, const char *decoy_dir, const char *recovery_key,
                                 const char *local_dir, FbVault **vault_out, int32_t *kind_out, int32_t *level_out,
                                 char **err);

#ifdef __cplusplus
}
#endif
#endif
