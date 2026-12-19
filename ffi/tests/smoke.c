/* Exercises the C interface end to end: create, write, read, list, tamper, check, re-key. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "folderbunker.h"

static void ok(FbStatus s, char *err) {
    if (s != FB_OK) { fprintf(stderr, "status %d: %s\n", s, err ? err : ""); exit(1); }
}
static void progress(void *ctx, uint64_t done, uint64_t total) { *(uint64_t *)ctx = done; (void)total; }
typedef struct { uint64_t done, total, stop_at; } Seen;
static int32_t seen(void *ctx, uint64_t done, uint64_t total) {
    Seen *s = ctx; s->done = done; s->total = total; return s->stop_at && done >= s->stop_at;
}

int main(int argc, char **argv) {
    const char *dir = argv[1], *local = argv[2];
    FbVault *v = NULL; char *rk = NULL, *err = NULL, *json = NULL;
    ok(fb_create(dir, "pw-long-enough", 1024, 1, 1, local, &v, &rk, &err), err);
    assert(strncmp(rk, "FB-", 3) == 0);
    ok(fb_mkdir(v, "Docs/2026", &err), err);
    ok(fb_write(v, "Docs/2026/a.txt", (const uint8_t *)"alpha", 5, &err), err);
    assert(fb_write(v, "Docs/2026/A.TXT", (const uint8_t *)"x", 1, &err) == FB_ALREADY_EXISTS); fb_string_free(err); err = NULL;
    FbBytes b; ok(fb_read(v, "Docs/2026/a.txt", 0, &b, &err), err);
    assert(b.len == 5 && memcmp(b.ptr, "alpha", 5) == 0); fb_bytes_free(b);
    assert(fb_read(v, "Docs/nope.txt", 0, &b, &err) == FB_NOT_FOUND); fb_string_free(err); err = NULL;
    /* A big file from disk, with progress; then one cancelled half way, which leaves nothing. */
    {
        char src[4096]; snprintf(src, sizeof src, "%s.film", dir);
        FILE *f = fopen(src, "wb"); assert(f);
        for (int i = 0; i < 3 * 1024 * 1024 + 5; i++) fputc(i % 251, f);
        fclose(f);
        Seen s = {0, 0, 0};
        ok(fb_write_file(v, "Docs/film.mp4", src, seen, &s, &err), err);
        assert(s.total == 2ull * (3 * 1024 * 1024 + 5) && s.done == s.total);
        FbBytes part; ok(fb_read_range(v, "Docs/film.mp4", 1000000, 4, &part, &err), err);
        assert(part.len == 4 && part.ptr[0] == 1000000 % 251); fb_bytes_free(part);
        Seen stop = {0, 0, 1024 * 1024};
        assert(fb_write_file(v, "Docs/half.mp4", src, seen, &stop, &err) == FB_CANCELLED); fb_string_free(err); err = NULL;
        assert(fb_read(v, "Docs/half.mp4", 0, &b, &err) == FB_NOT_FOUND); fb_string_free(err); err = NULL;
        assert(fb_write_file(v, "Docs/2026", src, NULL, NULL, &err) == FB_ALREADY_EXISTS); fb_string_free(err); err = NULL;
        ok(fb_remove(v, "Docs/film.mp4", &err), err);
        remove(src);
    }
    ok(fb_list(v, "Docs", &json, &err), err); assert(strstr(json, "\"2026\"")); fb_string_free(json);
    ok(fb_move(v, "Docs/2026/a.txt", "b.txt", &err), err);
    ok(fb_check(v, &json, &err), err); assert(strstr(json, "\"clean\":true")); fb_string_free(json);
    /* Re-key with a new password and recovery key. */
    FbVault *nv = NULL; char *nrk = NULL; uint64_t done = 0;
    ok(fb_rekey_prepare(v, "pw-long-enough", "pw2-long-enough", 1024, 1, 1, 1, NULL, &nv, &nrk, &err), err);
    assert(nrk != NULL);
    ok(fb_rekey_run(v, nv, progress, &done, &err), err);
    assert(done == 1);
    ok(fb_read(v, "b.txt", 0, &b, &err), err); assert(b.len == 5); fb_bytes_free(b);
    fb_vault_free(v);
    assert(fb_unlock_password(dir, "pw-long-enough", local, &v, &err) == FB_BAD_CREDENTIALS); fb_string_free(err); err = NULL;
    ok(fb_unlock_recovery_key(dir, nrk, local, &v, &err), err);
    ok(fb_info(v, &json, &err), err); assert(strstr(json, "\"key_epoch\":2")); fb_string_free(json);
    fb_vault_free(v);
    fb_string_free(rk); fb_string_free(nrk);
    puts("ffi smoke test: ok");
    return 0;
}
