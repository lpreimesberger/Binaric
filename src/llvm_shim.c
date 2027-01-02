#ifndef _WIN32 /* llvm_shim_win.h precedes this file on Windows */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#define BINARIC_NATIVE_SOCKET(fd) (fd)
#define binaric_startup(argc, argv) ((void)(argc), (void)(argv))
#endif

typedef struct {
    int64_t len;
    const uint8_t *data;
} BinaricBytes;

typedef struct {
    int64_t tag;
    uint64_t *fields;
} BinaricSum;

static const uint8_t g_empty_byte[1] = {0};
static const BinaricBytes g_empty_bytes = { 0, g_empty_byte };

#define BINARIC_ARENA_CHUNK_CAP 65536u
typedef struct BinaricArenaChunk {
    struct BinaricArenaChunk *next;
    size_t used;
    size_t cap;
    uint8_t data[];
} BinaricArenaChunk;

typedef struct {
    BinaricArenaChunk *head;
    size_t min_cap; /* 0 means BINARIC_ARENA_CHUNK_CAP */
} BinaricArena;

static BinaricArena g_main_arena = { NULL, 0u };
static pthread_key_t g_arena_key;
static int g_arena_key_ready = 0;

static BinaricArena *binaric_arena_current(void) {
    if (g_arena_key_ready) {
        BinaricArena *a = (BinaricArena *)pthread_getspecific(g_arena_key);
        if (a) { return a; }
    }
    return &g_main_arena;
}

static BinaricArena *binaric_arena_swap(BinaricArena *next) {
    BinaricArena *prev = binaric_arena_current();
    if (g_arena_key_ready) {
        pthread_setspecific(g_arena_key, next == &g_main_arena ? NULL : (void *)next);
    }
    return prev;
}

static void binaric_arena_release_chunks(BinaricArena *a) {
    if (!a) { return; }
    while (a->head) {
        BinaricArenaChunk *next = a->head->next;
        free(a->head);
        a->head = next;
    }
}

static void *binaric_arena_alloc(size_t size) {
    BinaricArena *arena = binaric_arena_current();
    size_t aligned = (size + 7u) & ~(size_t)7u;
    if (aligned == 0u) { aligned = 8u; }
    if (!arena->head || aligned > arena->head->cap - arena->head->used) {
        size_t base = arena->min_cap == 0u ? BINARIC_ARENA_CHUNK_CAP : arena->min_cap;
        size_t cap = aligned > base ? aligned : base;
        BinaricArenaChunk *chunk = (BinaricArenaChunk *)malloc(sizeof(BinaricArenaChunk) + cap);
        if (!chunk) { return NULL; }
        chunk->next = arena->head;
        chunk->used = 0u;
        chunk->cap = cap;
        arena->head = chunk;
    }
    void *ptr = arena->head->data + arena->head->used;
    arena->head->used += aligned;
    return ptr;
}

static void binaric_arena_free_all(void) {
    binaric_arena_release_chunks(&g_main_arena);
}

const BinaricBytes *binaric_empty_bytes(void) { return &g_empty_bytes; }

const BinaricBytes *binaric_clone_bytes(const BinaricBytes *b) {
    if (!b || b->len <= 0 || !b->data) { return &g_empty_bytes; }
    size_t len = (size_t)b->len;
    BinaricBytes *copy = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(len);
    if (!copy || !buf) { return &g_empty_bytes; }
    memcpy(buf, b->data, len);
    copy->len = b->len;
    copy->data = buf;
    return copy;
}

const BinaricBytes *binaric_clone_str(const BinaricBytes *s) {
    return binaric_clone_bytes(s);
}

/* --- scoped theta arena reclamation (Decision 12) --------------------------
 * A long-running `theta` loop would otherwise grow the per-invocation bump
 * arena every iteration.  These helpers let the native backend reset a loop's
 * scratch arena each iteration while promoting only the values the loop state
 * still needs (scalars are carried verbatim; Str/Bytes/Buf/Sum are deep-copied
 * out of the scratch arena into the next arena *only if* their storage lives
 * in the scratch arena -- read-only outer values are left untouched). */

BinaricArena *binaric_arena_enter(BinaricArena *slot) {
    if (slot) { slot->head = NULL; slot->min_cap = 0u; }
    return binaric_arena_swap(slot);
}

int64_t binaric_arena_used_bytes(const BinaricArena *a) {
    int64_t n = 0;
    if (!a) { return 0; }
    for (const BinaricArenaChunk *c = a->head; c; c = c->next) { n += (int64_t)c->used; }
    return n;
}

void binaric_arena_set_min_cap(BinaricArena *a, int64_t cap) {
    if (a) { a->min_cap = cap > 0 ? (size_t)cap : 0u; }
}

void binaric_arena_switch(BinaricArena *arena) {
    (void)binaric_arena_swap(arena);
}

void binaric_arena_reset_keep_one(BinaricArena *arena) {
    if (!arena) { return; }
    if (!arena->head) { return; }
    BinaricArenaChunk *tail = arena->head->next;
    arena->head->next = NULL;
    while (tail) {
        BinaricArenaChunk *n = tail->next;
        free(tail);
        tail = n;
    }
    if (arena->head->cap > BINARIC_ARENA_CHUNK_CAP) {
        /* A single oversized allocation would stay pinned forever; release it. */
        free(arena->head);
        arena->head = NULL;
    } else {
        /* Steady-state iterations reuse the same chunk: zero malloc/free. */
        arena->head->used = 0u;
    }
}

void binaric_arena_destroy(BinaricArena *arena) {
    binaric_arena_release_chunks(arena);
}

int64_t binaric_arena_contains_ptr(const BinaricArena *arena, const void *p) {
    if (!arena || !p) { return 0; }
    const BinaricArenaChunk *chunk = arena->head;
    uintptr_t u = (uintptr_t)p;
    while (chunk) {
        uintptr_t lo = (uintptr_t)chunk->data;
        uintptr_t hi = lo + chunk->cap;
        if (u >= lo && u < hi) { return 1; }
        chunk = chunk->next;
    }
    return 0;
}

const BinaricBytes *binaric_promote_bytes(const BinaricArena *from, const BinaricBytes *b) {
    if (!b) { return &g_empty_bytes; }
    if (!binaric_arena_contains_ptr(from, b) &&
        !(b->len > 0 && b->data && binaric_arena_contains_ptr(from, b->data))) {
        /* Not owned by the scratch arena: keep it untouched (O(1), 0 bytes copied). */
        return b;
    }
    return binaric_clone_bytes(b);
}

const BinaricBytes *binaric_promote_str(const BinaricArena *from, const BinaricBytes *s) {
    return binaric_promote_bytes(from, s);
}

const BinaricBytes *binaric_str_from_cstr(const char *s) {
    if (!s || s[0] == '\0') { return &g_empty_bytes; }
    size_t len = strlen(s);
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    if (!res) { return &g_empty_bytes; }
    res->len = (int64_t)len;
    res->data = (const uint8_t *)s;
    return res;
}

BinaricSum *binaric_sum_alloc(int64_t tag, int64_t n_fields) {
    BinaricSum *s = (BinaricSum *)binaric_arena_alloc(sizeof(BinaricSum));
    if (!s) { return NULL; }
    s->tag = tag;
    if (n_fields > 0) {
        size_t bytes = (size_t)n_fields * sizeof(uint64_t);
        s->fields = (uint64_t *)binaric_arena_alloc(bytes);
        if (s->fields) {
            memset(s->fields, 0, bytes);
        }
    } else {
        s->fields = NULL;
    }
    return s;
}

extern void binaric_entry(int64_t *args_i64, const void **args_str, int64_t *outs_i64, const void **outs_str);

#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#define BINARIC_RESOLVE_NO_SYMLINKS 0x4ULL
#define BINARIC_RESOLVE_BENEATH 0x8ULL

#define BINARIC_MAX_CAPS 8192
#define BINARIC_RES_LOG 8
#define BINARIC_RES_FS_ROOT 9
#define BINARIC_RES_FILE 10
#define BINARIC_RES_DNS 11
#define BINARIC_RES_NET 12
#define BINARIC_RES_NET_SCOPED 13
#define BINARIC_RES_CONN 14
#define BINARIC_RES_LISTENER 15
#define BINARIC_RES_PUBLIC_RNG 16
#define BINARIC_RES_KEY_RNG 17
#define BINARIC_RES_NONCE_COUNTER 18
#define BINARIC_RES_KEY_MLDSA87 19
#define BINARIC_RES_KEY_ED25519 20
#define BINARIC_RES_KEY_AES256GCM 21
#define BINARIC_RES_KEY_HMAC_SHA256 22
#define BINARIC_RES_TLS 24
#define BINARIC_RES_SCHED 25
#define BINARIC_RES_TX 26
#define BINARIC_RES_RX 27
#define BINARIC_RES_ARGS 31
#define BINARIC_RES_KEY_HMAC_SHA384 32
#define BINARIC_RES_KEY_HMAC_SHA512 33
#define BINARIC_RES_KEY_MLKEM1024 34
#define BINARIC_RES_KEY_KDF_SECRET 35
#define BINARIC_RES_KEYSTORE 36
#define BINARIC_RES_KEY_ECDSA_P384 37
#define BINARIC_RES_EXIT 41

/* v0.19b: set once any --key-slot / --key-policy / --allow-keystore host flag was parsed. The
 * generated main refuses to start a program whose entry wants (cap keystore) otherwise. */
static int g_keystore_granted = 0;
int binaric_keystore_granted(void) { return g_keystore_granted; }

/* Key resource code of a KeyAlg wire parameter, or -1 when out of range. */
static __attribute__((unused)) int binaric_key_res_of_alg(int64_t alg) {
    if (alg >= 0 && alg <= 3) { return BINARIC_RES_KEY_MLDSA87 + (int)alg; }
    if (alg >= 4 && alg <= 7) { return BINARIC_RES_KEY_HMAC_SHA384 + (int)(alg - 4); }
    if (alg == 8) { return BINARIC_RES_KEY_ECDSA_P384; }
    return -1;
}

/* KeyAlg wire parameter of a key resource code, or -1 when `res` is not a key. */
static __attribute__((unused)) int binaric_key_alg_of_res(int64_t res) {
    if (res >= BINARIC_RES_KEY_MLDSA87 && res <= BINARIC_RES_KEY_HMAC_SHA256) {
        return (int)(res - BINARIC_RES_KEY_MLDSA87);
    }
    if (res >= BINARIC_RES_KEY_HMAC_SHA384 && res <= BINARIC_RES_KEY_KDF_SECRET) {
        return 4 + (int)(res - BINARIC_RES_KEY_HMAC_SHA384);
    }
    if (res == BINARIC_RES_KEY_ECDSA_P384) { return 8; }
    return -1;
}

#ifdef BINARIC_ENABLE_CRYPTO_RT
extern void binaric_rt_free(uint8_t *ptr, size_t len);
extern void binaric_rt_vault_cleanup(void);
extern int32_t binaric_rt_random_bytes(int64_t len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_sha256(const uint8_t *in_ptr, size_t in_len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_gzip_compress(const uint8_t *in_ptr, size_t in_len, int64_t level, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_gzip_decompress(const uint8_t *in_ptr, size_t in_len, int64_t max_out, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_inflate_raw(const uint8_t *in_ptr, size_t in_len, int64_t max_out, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_keygen_mldsa87(uint64_t tok, uint8_t **pk_out_ptr, size_t *pk_out_len);
extern int32_t binaric_rt_sign_mldsa87(uint64_t tok, const uint8_t *msg_ptr, size_t msg_len, uint8_t **sig_out_ptr, size_t *sig_out_len);
extern int32_t binaric_rt_sign_mldsa87_ctx(uint64_t tok, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *ctx_ptr, size_t ctx_len, uint8_t **sig_out_ptr, size_t *sig_out_len);
extern int64_t binaric_rt_verify_mldsa87(const uint8_t *pk_ptr, size_t pk_len, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *sig_ptr, size_t sig_len);
extern uint8_t binaric_rt_verify_mldsa87_ctx(const uint8_t *pk_ptr, size_t pk_len, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *ctx_ptr, size_t ctx_len, const uint8_t *sig_ptr, size_t sig_len);
extern int32_t binaric_rt_keygen_ed25519(uint64_t tok, uint8_t **pk_out_ptr, size_t *pk_out_len);
extern int32_t binaric_rt_sign_ed25519(uint64_t tok, const uint8_t *msg_ptr, size_t msg_len, uint8_t **sig_out_ptr, size_t *sig_out_len);
extern int64_t binaric_rt_verify_ed25519(const uint8_t *pk_ptr, size_t pk_len, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *sig_ptr, size_t sig_len);
extern int32_t binaric_rt_keygen_aes256gcm(uint64_t tok);
extern int32_t binaric_rt_aead_seal(uint64_t key_tok, uint64_t nonce_tok, const uint8_t *aad_ptr, size_t aad_len, const uint8_t *pt_ptr, size_t pt_len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_aead_open(uint64_t key_tok, const uint8_t *aad_ptr, size_t aad_len, const uint8_t *sealed_ptr, size_t sealed_len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_keygen_hmac_sha256(uint64_t tok);
extern int32_t binaric_rt_hmac_sha256_sign(uint64_t key_tok, const uint8_t *msg_ptr, size_t msg_len, uint8_t **out_ptr, size_t *out_len);
extern int64_t binaric_rt_hmac_sha256_verify(uint64_t key_tok, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *tag_ptr, size_t tag_len);
extern int32_t binaric_rt_sha384(const uint8_t *in_ptr, size_t in_len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_sha512(const uint8_t *in_ptr, size_t in_len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_keygen_hmac_sha384(uint64_t tok);
extern int32_t binaric_rt_hmac_sha384_sign(uint64_t key_tok, const uint8_t *msg_ptr, size_t msg_len, uint8_t **out_ptr, size_t *out_len);
extern int64_t binaric_rt_hmac_sha384_verify(uint64_t key_tok, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *tag_ptr, size_t tag_len);
extern int32_t binaric_rt_keygen_hmac_sha512(uint64_t tok);
extern int32_t binaric_rt_hmac_sha512_sign(uint64_t key_tok, const uint8_t *msg_ptr, size_t msg_len, uint8_t **out_ptr, size_t *out_len);
extern int64_t binaric_rt_hmac_sha512_verify(uint64_t key_tok, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *tag_ptr, size_t tag_len);
extern int32_t binaric_rt_keygen_mlkem1024(uint64_t tok, uint8_t **ek_out_ptr, size_t *ek_out_len);
extern int32_t binaric_rt_mlkem1024_encap(uint64_t new_tok, const uint8_t *ek_ptr, size_t ek_len, uint8_t **ct_out_ptr, size_t *ct_out_len);
extern int32_t binaric_rt_mlkem1024_decap(uint64_t key_tok, uint64_t new_tok, const uint8_t *ct_ptr, size_t ct_len);
extern int32_t binaric_rt_hkdf_derive(uint32_t kind, uint64_t src_tok, uint64_t new_tok, const uint8_t *salt_ptr, size_t salt_len, const uint8_t *info_ptr, size_t info_len);
extern int32_t binaric_rt_key_destroy(uint64_t key_tok, uint16_t expected_alg);
extern int32_t binaric_rt_key_destroy_total(uint64_t key_tok, uint16_t expected_alg);
extern int32_t binaric_rt_key_release(uint64_t key_tok, uint16_t expected_alg);
extern int32_t binaric_rt_key_configure_slot(const uint8_t *name_ptr, size_t name_len, const uint8_t *uri_ptr, size_t uri_len);
extern int32_t binaric_rt_key_set_min_tier(uint32_t tier);
extern int32_t binaric_rt_key_allow_keystore(void);
extern int32_t binaric_rt_key_load_policy(const uint8_t *path_ptr, size_t path_len, uint8_t **msg_out, size_t *msg_len);
extern int32_t binaric_rt_key_open(uint16_t alg, uint64_t tok, const uint8_t *slot_ptr, size_t slot_len, uint8_t **pk_out, size_t *pk_len);
/* `left_ns`: time left on the conn's deadline, as binaric_deadline_left reports it. */
extern int32_t binaric_rt_tls_connect(uint64_t tok, int32_t fd, int64_t left_ns, const uint8_t *sni_ptr, size_t sni_len);
extern int32_t binaric_rt_tls_accept(uint64_t tok, int32_t fd, int64_t left_ns);
extern int32_t binaric_rt_keygen_ecdsa_p384(uint64_t tok, uint8_t **pk_out_ptr, size_t *pk_out_len);
extern int32_t binaric_rt_sign_ecdsa_p384(uint64_t tok, const uint8_t *msg_ptr, size_t msg_len, uint8_t **sig_out_ptr, size_t *sig_out_len);
extern int64_t binaric_rt_verify_ecdsa_p384(const uint8_t *pk_ptr, size_t pk_len, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *sig_ptr, size_t sig_len);
extern int32_t binaric_rt_tls_accept_with_key(uint64_t tok, int32_t fd, int64_t left_ns, uint64_t key_tok, const uint8_t *pem_ptr, size_t pem_len);
extern int32_t binaric_rt_tls_read(uint64_t tok, int32_t fd, int64_t left_ns, int64_t max_len, uint8_t **out_ptr, size_t *out_len);
extern int32_t binaric_rt_tls_write(uint64_t tok, int32_t fd, int64_t left_ns, const uint8_t *data_ptr, size_t data_len, int64_t *out_written);
extern int32_t binaric_rt_tls_close(uint64_t tok, int32_t fd, int64_t left_ns);
extern void binaric_rt_tls_abort(uint64_t tok);
#endif

struct binaric_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

typedef struct BinaricReclaimList BinaricReclaimList;
typedef void (*BinaricChanDropFn)(uint64_t val, BinaricReclaimList *reclaim);

typedef struct BinaricChanMsg {
    struct BinaricChanMsg *next;
    uint8_t *data;
    size_t len;
    int is_typed;
    uint64_t val;
    BinaricArena msg_arena;
} BinaricChanMsg;

typedef struct BinaricChan {
    uint64_t id;
    int refs;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_cond_t send_cv;
    BinaricChanMsg *head;
    BinaricChanMsg *tail;
    size_t q_len;
    size_t q_bytes;
    size_t max_msgs;
    size_t max_bytes;
    size_t live_tx;
    size_t live_rx;
    size_t waiting;
    size_t send_waiting;
    BinaricChanDropFn drop_fn;
} BinaricChan;

#define BINARIC_RECV_KEY(id) ((id) << 1)
#define BINARIC_SEND_KEY(id) (((id) << 1) | 1u)

typedef struct {
    uint64_t chan_id;
    BinaricChan *chan;
    size_t count;
} BinaricSchedEntry;

typedef struct {
    BinaricSchedEntry *items;
    size_t len;
    size_t cap;
} BinaricSchedVec;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t all_done_cv;
    size_t runnable;
    size_t live_tasks;
    size_t task_limit;
    size_t chan_max_msgs;
    size_t chan_max_bytes;
    uint64_t next_chan_id;
    BinaricSchedVec blocked;
    BinaricSchedVec woken;
    BinaricSchedVec released;
} BinaricSched;

static pthread_mutex_t g_chan_ref_mu = PTHREAD_MUTEX_INITIALIZER;
static BinaricSched g_sched = {
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_COND_INITIALIZER,
    1u,
    0u,
    1024u,
    4096u,
    67108864u,
    1ULL,
    { NULL, 0u, 0u },
    { NULL, 0u, 0u },
    { NULL, 0u, 0u }
};

static size_t binaric_env_size(const char *name, size_t fallback) {
    const char *raw = getenv(name);
    if (!raw || raw[0] == '\0') { return fallback; }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(raw, &end, 10);
    if (errno != 0 || !end || *end != '\0') { return fallback; }
    return (size_t)val;
}

static void binaric_chan_drop_val(BinaricChan *ch, uint64_t val);
static void binaric_reclaim_drain(BinaricReclaimList *list);

static void binaric_chan_free_queue(BinaricChan *ch) {
    BinaricChanMsg *m = ch->head;
    while (m) {
        BinaricChanMsg *next = m->next;
        if (m->is_typed) {
            binaric_chan_drop_val(ch, m->val);
            binaric_arena_destroy(&m->msg_arena);
        } else {
            free(m->data);
        }
        free(m);
        m = next;
    }
    ch->head = NULL;
    ch->tail = NULL;
    ch->q_len = 0u;
    ch->q_bytes = 0u;
}

static void binaric_chan_ref(BinaricChan *ch) {
    pthread_mutex_lock(&g_chan_ref_mu);
    ch->refs++;
    pthread_mutex_unlock(&g_chan_ref_mu);
}

static void binaric_chan_unref(BinaricChan *ch) {
    if (!ch) { return; }
    int last = 0;
    pthread_mutex_lock(&g_chan_ref_mu);
    ch->refs--;
    if (ch->refs == 0) { last = 1; }
    pthread_mutex_unlock(&g_chan_ref_mu);
    if (last) {
        binaric_chan_free_queue(ch);
        pthread_cond_destroy(&ch->cv);
        pthread_cond_destroy(&ch->send_cv);
        pthread_mutex_destroy(&ch->mu);
        free(ch);
    }
}

static void binaric_sched_vec_add(BinaricSchedVec *v, uint64_t chan_id, BinaricChan *chan, size_t delta) {
    for (size_t i = 0u; i < v->len; i++) {
        if (v->items[i].chan_id == chan_id) {
            v->items[i].count += delta;
            return;
        }
    }
    if (v->len == v->cap) {
        size_t ncap = v->cap == 0u ? 8u : v->cap * 2u;
        BinaricSchedEntry *ni = (BinaricSchedEntry *)realloc(v->items, ncap * sizeof(BinaricSchedEntry));
        if (!ni) { return; }
        v->items = ni;
        v->cap = ncap;
    }
    if (chan) { binaric_chan_ref(chan); }
    v->items[v->len].chan_id = chan_id;
    v->items[v->len].chan = chan;
    v->items[v->len].count = delta;
    v->len++;
}

static int binaric_sched_vec_consume(BinaricSchedVec *v, uint64_t chan_id) {
    for (size_t i = 0u; i < v->len; i++) {
        if (v->items[i].chan_id == chan_id) {
            v->items[i].count--;
            if (v->items[i].count == 0u) {
                v->items[i] = v->items[v->len - 1u];
                v->len--;
            }
            return 1;
        }
    }
    return 0;
}

static int binaric_sched_blocked_take_one(uint64_t chan_id, BinaricChan **out_drop_ref) {
    *out_drop_ref = NULL;
    BinaricSchedVec *v = &g_sched.blocked;
    for (size_t i = 0u; i < v->len; i++) {
        if (v->items[i].chan_id == chan_id) {
            v->items[i].count--;
            if (v->items[i].count == 0u) {
                *out_drop_ref = v->items[i].chan;
                v->items[i] = v->items[v->len - 1u];
                v->len--;
            }
            return 1;
        }
    }
    return 0;
}

static size_t binaric_sched_blocked_take_all(uint64_t chan_id, BinaricChan **out_drop_ref) {
    *out_drop_ref = NULL;
    BinaricSchedVec *v = &g_sched.blocked;
    for (size_t i = 0u; i < v->len; i++) {
        if (v->items[i].chan_id == chan_id) {
            size_t count = v->items[i].count;
            *out_drop_ref = v->items[i].chan;
            v->items[i] = v->items[v->len - 1u];
            v->len--;
            return count;
        }
    }
    return 0u;
}

static size_t binaric_sched_declare_locked(BinaricChan ***out_rel) {
    *out_rel = NULL;
    if (g_sched.runnable != 0u || g_sched.blocked.len == 0u) {
        return 0u;
    }
    size_t n = g_sched.blocked.len;
    BinaricChan **rel = (BinaricChan **)malloc(n * sizeof(BinaricChan *));
    if (!rel) { return 0u; }
    size_t total = 0u;
    for (size_t i = 0u; i < n; i++) {
        BinaricSchedEntry e = g_sched.blocked.items[i];
        rel[i] = e.chan;
        total += e.count;
        binaric_sched_vec_add(&g_sched.released, e.chan_id, NULL, e.count);
    }
    g_sched.blocked.len = 0u;
    g_sched.runnable += total;
    *out_rel = rel;
    return n;
}

static void binaric_sched_notify_released(BinaricChan **rel, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        BinaricChan *ch = rel[i];
        if (ch) {
            pthread_mutex_lock(&ch->mu);
            pthread_cond_broadcast(&ch->cv);
            pthread_cond_broadcast(&ch->send_cv);
            pthread_mutex_unlock(&ch->mu);
            binaric_chan_unref(ch);
        }
    }
    free(rel);
}

static void binaric_sched_reset(void) {
    pthread_mutex_lock(&g_sched.mu);
    for (size_t i = 0u; i < g_sched.blocked.len; i++) {
        binaric_chan_unref(g_sched.blocked.items[i].chan);
    }
    g_sched.blocked.len = 0u;
    g_sched.woken.len = 0u;
    g_sched.released.len = 0u;
    g_sched.runnable = 1u;
    g_sched.live_tasks = 0u;
    g_sched.task_limit = binaric_env_size("BINARIC_MAX_TASKS", 1024u);
    g_sched.chan_max_msgs = binaric_env_size("BINARIC_CHAN_MAX_MSGS", 4096u);
    g_sched.chan_max_bytes = binaric_env_size("BINARIC_CHAN_MAX_BYTES", 67108864u);
    g_sched.next_chan_id = 1ULL;
    pthread_mutex_unlock(&g_sched.mu);
}

static void binaric_sched_free_vecs(void) {
    pthread_mutex_lock(&g_sched.mu);
    for (size_t i = 0u; i < g_sched.blocked.len; i++) {
        binaric_chan_unref(g_sched.blocked.items[i].chan);
    }
    free(g_sched.blocked.items); g_sched.blocked.items = NULL; g_sched.blocked.len = 0u; g_sched.blocked.cap = 0u;
    free(g_sched.woken.items); g_sched.woken.items = NULL; g_sched.woken.len = 0u; g_sched.woken.cap = 0u;
    free(g_sched.released.items); g_sched.released.items = NULL; g_sched.released.len = 0u; g_sched.released.cap = 0u;
    pthread_mutex_unlock(&g_sched.mu);
}

static void binaric_chan_wake_one_locked(BinaricChan *ch) {
    if (ch->waiting == 0u) { return; }
    BinaricChan *drop_ref = NULL;
    pthread_mutex_lock(&g_sched.mu);
    if (binaric_sched_blocked_take_one(BINARIC_RECV_KEY(ch->id), &drop_ref)) {
        g_sched.runnable++;
        binaric_sched_vec_add(&g_sched.woken, BINARIC_RECV_KEY(ch->id), NULL, 1u);
    }
    pthread_mutex_unlock(&g_sched.mu);
    if (drop_ref) { binaric_chan_unref(drop_ref); }
    pthread_cond_signal(&ch->cv);
}

static void binaric_chan_wake_all_locked(BinaricChan *ch) {
    if (ch->waiting == 0u) { return; }
    BinaricChan *drop_ref = NULL;
    pthread_mutex_lock(&g_sched.mu);
    size_t count = binaric_sched_blocked_take_all(BINARIC_RECV_KEY(ch->id), &drop_ref);
    if (count > 0u) {
        g_sched.runnable += count;
        binaric_sched_vec_add(&g_sched.woken, BINARIC_RECV_KEY(ch->id), NULL, count);
    }
    pthread_mutex_unlock(&g_sched.mu);
    if (drop_ref) { binaric_chan_unref(drop_ref); }
    pthread_cond_broadcast(&ch->cv);
}

/* Every blocked sender of this channel becomes runnable. Caller holds ch->mu. */
static void binaric_chan_wake_senders_locked(BinaricChan *ch) {
    if (ch->send_waiting == 0u) { return; }
    BinaricChan *drop_ref = NULL;
    pthread_mutex_lock(&g_sched.mu);
    size_t count = binaric_sched_blocked_take_all(BINARIC_SEND_KEY(ch->id), &drop_ref);
    if (count > 0u) {
        g_sched.runnable += count;
        binaric_sched_vec_add(&g_sched.woken, BINARIC_SEND_KEY(ch->id), NULL, count);
    }
    pthread_mutex_unlock(&g_sched.mu);
    if (drop_ref) { binaric_chan_unref(drop_ref); }
    pthread_cond_broadcast(&ch->send_cv);
}

static void binaric_chan_close_tx(BinaricChan *ch) {
    pthread_mutex_lock(&ch->mu);
    if (ch->live_tx > 0u) { ch->live_tx--; }
    if (ch->live_tx == 0u) {
        binaric_chan_wake_all_locked(ch);
    }
    pthread_mutex_unlock(&ch->mu);
}

static void binaric_chan_close_rx(BinaricChan *ch) {
    pthread_mutex_lock(&ch->mu);
    if (ch->live_rx > 0u) { ch->live_rx--; }
    if (ch->live_rx == 0u) {
        binaric_chan_free_queue(ch);
        binaric_chan_wake_senders_locked(ch);
    }
    pthread_mutex_unlock(&ch->mu);
}

typedef struct {
    int alive;
    int res;
    int64_t tok;
    int fd;
    int udp_fd;
    int err;
    void *policy;
    int tls_busy;
    int64_t tls_tok;
    int64_t conn_tok;
    int tls_dead;
    int64_t deadline_ns; /* conn: conn_set_deadline, on CLOCK_MONOTONIC (0 = none) */
    BinaricChan *chan;
} BinaricCapEntry;

static pthread_mutex_t g_cap_mu = PTHREAD_MUTEX_INITIALIZER;
static BinaricCapEntry g_caps[BINARIC_MAX_CAPS];
static int g_cap_count = 0;
static int64_t g_next_tok = 1;

static void binaric_cap_init(void) {
    signal(SIGPIPE, SIG_IGN);
    if (!g_arena_key_ready) {
        pthread_key_create(&g_arena_key, NULL);
        g_arena_key_ready = 1;
    }
    pthread_mutex_lock(&g_cap_mu);
    for (int i = 0; i < BINARIC_MAX_CAPS; i++) {
        g_caps[i].alive = 0;
        g_caps[i].res = 0;
        g_caps[i].tok = 0;
        g_caps[i].fd = -1;
        g_caps[i].udp_fd = -1;
        g_caps[i].err = 0;
        g_caps[i].policy = NULL;
        g_caps[i].tls_busy = 0;
        g_caps[i].tls_tok = 0;
        g_caps[i].conn_tok = 0;
        g_caps[i].tls_dead = 0;
        g_caps[i].deadline_ns = 0;
        g_caps[i].chan = NULL;
    }
    g_cap_count = 0;
    g_next_tok = 1;
    pthread_mutex_unlock(&g_cap_mu);
    binaric_sched_reset();
}

static void binaric_cap_cleanup(void) {
#ifdef BINARIC_ENABLE_CRYPTO_RT
    binaric_rt_vault_cleanup();
#endif
    for (;;) {
        int fd = -1, udp_fd = -1;
        void *policy = NULL;
        BinaricChan *chan = NULL;
        int found = 0;
        pthread_mutex_lock(&g_cap_mu);
        for (int i = 0; i < g_cap_count; i++) {
            if (g_caps[i].alive || g_caps[i].fd >= 0 || g_caps[i].udp_fd >= 0 || g_caps[i].policy || g_caps[i].chan) {
                fd = g_caps[i].fd; g_caps[i].fd = -1;
                udp_fd = g_caps[i].udp_fd; g_caps[i].udp_fd = -1;
                policy = g_caps[i].policy; g_caps[i].policy = NULL;
                chan = g_caps[i].chan; g_caps[i].chan = NULL;
                g_caps[i].alive = 0;
                g_caps[i].tls_busy = 0;
                g_caps[i].tls_tok = 0;
                g_caps[i].conn_tok = 0;
                g_caps[i].tls_dead = 0;
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&g_cap_mu);
        if (!found) { break; }
        if (fd >= 0) { close(fd); }
        if (udp_fd >= 0) { close(udp_fd); }
        if (policy) { free(policy); }
        if (chan) { binaric_chan_unref(chan); }
    }
    binaric_sched_free_vecs();
}

static int binaric_cap_find_locked(int res, int64_t tok) {
    if (tok <= 0) { return -1; }
    for (int i = 0; i < g_cap_count; i++) {
        if (g_caps[i].alive && g_caps[i].res == res && g_caps[i].tok == tok) {
            return i;
        }
    }
    return -1;
}

static void binaric_cap_abort_violation(int res, int64_t tok) {
    fprintf(stderr, "capability token violation (res=%d, tok=%" PRId64 ")\n", res, tok);
    binaric_cap_cleanup();
    binaric_arena_free_all();
    exit(2);
}

static void binaric_cap_require(int res, int64_t tok) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(res, tok);
    pthread_mutex_unlock(&g_cap_mu);
    if (idx < 0) { binaric_cap_abort_violation(res, tok); }
}

static int binaric_cap_get_fd(int res, int64_t tok, int *out_err) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(res, tok);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation(res, tok);
    }
    int fd = g_caps[idx].fd;
    if (out_err) { *out_err = g_caps[idx].err; }
    pthread_mutex_unlock(&g_cap_mu);
    return fd;
}

/* Real monotonic time: a deadline does not follow BINARIC_MONO_NS. */
static int64_t binaric_deadline_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0; }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* Nanoseconds left: -1 with no deadline, 0 once it has passed. */
static int64_t binaric_deadline_left(int64_t deadline_ns) {
    if (deadline_ns == 0) { return -1; }
    int64_t left = deadline_ns - binaric_deadline_now();
    return left > 0 ? left : 0;
}

static int64_t binaric_conn_deadline(int64_t ctok) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(BINARIC_RES_CONN, ctok);
    int64_t deadline_ns = idx >= 0 ? g_caps[idx].deadline_ns : 0;
    pthread_mutex_unlock(&g_cap_mu);
    return deadline_ns;
}

static int binaric_cap_get_conn_fd(int64_t ctok, int *out_busy) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(BINARIC_RES_CONN, ctok);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation(BINARIC_RES_CONN, ctok);
    }
    int fd = g_caps[idx].fd;
    if (out_busy) { *out_busy = g_caps[idx].tls_busy; }
    pthread_mutex_unlock(&g_cap_mu);
    return fd;
}

static void binaric_cap_release_slot(int res, int64_t tok) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(res, tok);
    if (idx >= 0) {
        g_caps[idx].alive = 0;
        g_caps[idx].tls_busy = 0;
        g_caps[idx].tls_tok = 0;
        g_caps[idx].conn_tok = 0;
        g_caps[idx].tls_dead = 0;
        g_caps[idx].chan = NULL;
    }
    pthread_mutex_unlock(&g_cap_mu);
}

static BinaricChan *binaric_cap_ref_chan(int res, int64_t tok) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(res, tok);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation(res, tok);
    }
    BinaricChan *ch = g_caps[idx].chan;
    if (ch) { binaric_chan_ref(ch); }
    pthread_mutex_unlock(&g_cap_mu);
    return ch;
}

void binaric_cap_mint_root(int res, int64_t tok) {
    int fs_fd = -1;
    int fs_err = 0;
    if (res == BINARIC_RES_FS_ROOT) {
        const char *root = getenv("BINARIC_FS_ROOT");
        if (!root || root[0] == '\0') { root = "."; }
        errno = 0;
        fs_fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fs_fd < 0) { fs_err = errno ? errno : 2; }
    }
    pthread_mutex_lock(&g_cap_mu);
    if (g_cap_count >= BINARIC_MAX_CAPS) {
        pthread_mutex_unlock(&g_cap_mu);
        if (fs_fd >= 0) { close(fs_fd); }
        return;
    }
    if (tok >= g_next_tok) { g_next_tok = tok + 1; }
    int idx = g_cap_count++;
    g_caps[idx].alive = 1;
    g_caps[idx].res = res;
    g_caps[idx].tok = tok;
    g_caps[idx].fd = fs_fd;
    g_caps[idx].udp_fd = -1;
    g_caps[idx].err = fs_err;
    g_caps[idx].policy = NULL;
    g_caps[idx].tls_busy = 0;
    g_caps[idx].tls_tok = 0;
    g_caps[idx].conn_tok = 0;
    g_caps[idx].tls_dead = 0;
    g_caps[idx].deadline_ns = 0;
    g_caps[idx].chan = NULL;
    pthread_mutex_unlock(&g_cap_mu);
}

static int64_t binaric_cap_mint_derived_ext(int res, int fd, void *policy, BinaricChan *chan) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = -1;
    for (int i = 0; i < g_cap_count; i++) {
        if (!g_caps[i].alive) { idx = i; break; }
    }
    if (idx < 0) {
        if (g_cap_count >= BINARIC_MAX_CAPS) {
            pthread_mutex_unlock(&g_cap_mu);
            return -1;
        }
        idx = g_cap_count++;
    }
    int64_t tok = g_next_tok++;
    g_caps[idx].alive = 1;
    g_caps[idx].res = res;
    g_caps[idx].tok = tok;
    g_caps[idx].fd = fd;
    g_caps[idx].udp_fd = -1;
    g_caps[idx].err = 0;
    g_caps[idx].policy = policy;
    g_caps[idx].tls_busy = 0;
    g_caps[idx].tls_tok = 0;
    g_caps[idx].conn_tok = 0;
    g_caps[idx].tls_dead = 0;
    g_caps[idx].deadline_ns = 0;
    g_caps[idx].chan = chan;
    pthread_mutex_unlock(&g_cap_mu);
    return tok;
}

static int64_t binaric_cap_mint_derived(int res, int fd, void *policy) {
    return binaric_cap_mint_derived_ext(res, fd, policy, NULL);
}

static int binaric_cap_verify_exit(const int *ret_res, const int64_t *ret_tok, int ret_n) {
    pthread_mutex_lock(&g_cap_mu);
    int live_n = 0;
    for (int j = 0; j < g_cap_count; j++) {
        if (g_caps[j].alive) { live_n++; }
    }
    if (ret_n != live_n) {
        pthread_mutex_unlock(&g_cap_mu);
        fprintf(stderr, "capability token count mismatch\n");
        return 0;
    }
    uint8_t matched[BINARIC_MAX_CAPS];
    memset(matched, 0, sizeof(matched));
    for (int i = 0; i < ret_n; i++) {
        int found = 0;
        for (int j = 0; j < g_cap_count; j++) {
            if (g_caps[j].alive && !matched[j] && g_caps[j].res == ret_res[i] && g_caps[j].tok == ret_tok[i]) {
                matched[j] = 1;
                found = 1;
                break;
            }
        }
        if (!found) {
            pthread_mutex_unlock(&g_cap_mu);
            fprintf(stderr, "capability token mismatch\n");
            return 0;
        }
    }
    pthread_mutex_unlock(&g_cap_mu);
    return 1;
}

int64_t binaric_bytes_eq(const BinaricBytes *a, const BinaricBytes *b);
const BinaricBytes *binaric_bytes_concat(const BinaricBytes *a, const BinaricBytes *b);
static const BinaricBytes *binaric_bytes_alloc_copy(const void *data, size_t len);

int64_t binaric_str_eq(const BinaricBytes *a, const BinaricBytes *b) {
    return binaric_bytes_eq(a, b);
}

const BinaricBytes *binaric_str_concat(const BinaricBytes *a, const BinaricBytes *b) {
    return binaric_bytes_concat(a, b);
}

const BinaricBytes *binaric_i64_to_str(int64_t val) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRId64, val);
    if (n <= 0) { return &g_empty_bytes; }
    size_t len = (size_t)n < sizeof(tmp) ? (size_t)n : sizeof(tmp) - 1u;
    const BinaricBytes *res = binaric_bytes_alloc_copy(tmp, len);
    return res ? res : &g_empty_bytes;
}

int64_t binaric_bytes_eq(const BinaricBytes *a, const BinaricBytes *b) {
    const BinaricBytes *ba = a ? a : &g_empty_bytes;
    const BinaricBytes *bb = b ? b : &g_empty_bytes;
    if (ba->len != bb->len || ba->len < 0) { return 0; }
    if (ba->len == 0) { return 1; }
    return memcmp(ba->data, bb->data, (size_t)ba->len) == 0 ? 1 : 0;
}

const BinaricBytes *binaric_bytes_concat(const BinaricBytes *a, const BinaricBytes *b) {
    const BinaricBytes *ba = a ? a : &g_empty_bytes;
    const BinaricBytes *bb = b ? b : &g_empty_bytes;
    size_t la = ba->len > 0 ? (size_t)ba->len : 0u;
    size_t lb = bb->len > 0 ? (size_t)bb->len : 0u;
    if (la > SIZE_MAX - lb) { return &g_empty_bytes; }
    size_t total = la + lb;
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    if (!res) { return &g_empty_bytes; }
    if (total == 0u) {
        res->len = 0;
        res->data = g_empty_bytes.data;
        return res;
    }
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(total);
    if (!buf) { return &g_empty_bytes; }
    if (la > 0u && ba->data) { memcpy(buf, ba->data, la); }
    if (lb > 0u && bb->data) { memcpy(buf + la, bb->data, lb); }
    res->len = (int64_t)total;
    res->data = buf;
    return res;
}

int64_t binaric_bytes_at(const BinaricBytes *b, int64_t idx, int64_t *out_val) {
    const BinaricBytes *src = b ? b : &g_empty_bytes;
    if (idx >= 0 && src->len >= 0 && (uint64_t)idx < (uint64_t)src->len && src->data) {
        if (out_val) { *out_val = (int64_t)src->data[(size_t)idx]; }
        return 1;
    }
    if (out_val) { *out_val = 0; }
    return 0;
}

int64_t binaric_bytes_slice(const BinaricBytes *b, int64_t start, int64_t len, const BinaricBytes **out_slice) {
    const BinaricBytes *src = b ? b : &g_empty_bytes;
    if (start < 0 || len < 0 || src->len < 0) {
        if (out_slice) { *out_slice = &g_empty_bytes; }
        return 0;
    }
    uint64_t ustart = (uint64_t)start;
    uint64_t ulen = (uint64_t)len;
    uint64_t src_len = (uint64_t)src->len;
    if (ustart > src_len || ulen > src_len - ustart) {
        if (out_slice) { *out_slice = &g_empty_bytes; }
        return 0;
    }
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    if (!res) {
        if (out_slice) { *out_slice = &g_empty_bytes; }
        return 0;
    }
    res->len = len;
    res->data = (len > 0 && src->data) ? (src->data + (size_t)ustart) : g_empty_bytes.data;
    if (out_slice) { *out_slice = res; }
    return 1;
}

const BinaricBytes *binaric_bytes_of_u8(int64_t v) {
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(1u);
    if (!res || !buf) { return &g_empty_bytes; }
    buf[0] = (uint8_t)((uint64_t)v & 0xffu);
    res->len = 1;
    res->data = buf;
    return res;
}

int64_t binaric_rotl(int64_t a, int64_t b) {
    uint64_t u = (uint64_t)a;
    uint32_t sh = (uint32_t)(((uint64_t)b) & 63u);
    return (int64_t)((u << sh) | (u >> ((64u - sh) & 63u)));
}

int64_t binaric_rotr(int64_t a, int64_t b) {
    uint64_t u = (uint64_t)a;
    uint32_t sh = (uint32_t)(((uint64_t)b) & 63u);
    return (int64_t)((u >> sh) | (u << ((64u - sh) & 63u)));
}

int64_t binaric_clz(int64_t a) {
    uint64_t u = (uint64_t)a;
    if (u == 0) { return 64; }
    return (int64_t)__builtin_clzll(u);
}

int64_t binaric_ctz(int64_t a) {
    uint64_t u = (uint64_t)a;
    if (u == 0) { return 64; }
    return (int64_t)__builtin_ctzll(u);
}

int64_t binaric_popcnt(int64_t a) {
    return (int64_t)__builtin_popcountll((uint64_t)a);
}

int64_t binaric_div_s(int64_t a, int64_t b, int64_t *out_val) {
    if (b == 0 || (a == INT64_MIN && b == -1)) {
        if (out_val) { *out_val = 0; }
        return 0;
    }
    if (out_val) { *out_val = a / b; }
    return 1;
}

int64_t binaric_rem_s(int64_t a, int64_t b, int64_t *out_val) {
    if (b == 0 || (a == INT64_MIN && b == -1)) {
        if (out_val) { *out_val = 0; }
        return 0;
    }
    if (out_val) { *out_val = a % b; }
    return 1;
}

int64_t binaric_div_u(int64_t a, int64_t b, int64_t *out_val) {
    if (b == 0) {
        if (out_val) { *out_val = 0; }
        return 0;
    }
    if (out_val) { *out_val = (int64_t)((uint64_t)a / (uint64_t)b); }
    return 1;
}

int64_t binaric_rem_u(int64_t a, int64_t b, int64_t *out_val) {
    if (b == 0) {
        if (out_val) { *out_val = 0; }
        return 0;
    }
    if (out_val) { *out_val = (int64_t)((uint64_t)a % (uint64_t)b); }
    return 1;
}

const BinaricBytes *binaric_str_as_bytes(const BinaricBytes *s) {
    return s ? s : &g_empty_bytes;
}

static int binaric_is_valid_utf8(const uint8_t *s, size_t n) {
    size_t i = 0u;
    while (i < n) {
        uint8_t b0 = s[i];
        if (b0 <= 0x7fu) {
            i += 1u;
        } else if (b0 >= 0xc2u && b0 <= 0xdfu) {
            if (i + 1u >= n) { return 0; }
            uint8_t b1 = s[i + 1u];
            if (b1 < 0x80u || b1 > 0xbfu) { return 0; }
            i += 2u;
        } else if (b0 >= 0xe0u && b0 <= 0xefu) {
            if (i + 2u >= n) { return 0; }
            uint8_t b1 = s[i + 1u];
            uint8_t b2 = s[i + 2u];
            if (b2 < 0x80u || b2 > 0xbfu) { return 0; }
            if (b0 == 0xe0u) {
                if (b1 < 0xa0u || b1 > 0xbfu) { return 0; }
            } else if (b0 == 0xedu) {
                if (b1 < 0x80u || b1 > 0x9fu) { return 0; }
            } else {
                if (b1 < 0x80u || b1 > 0xbfu) { return 0; }
            }
            i += 3u;
        } else if (b0 >= 0xf0u && b0 <= 0xf4u) {
            if (i + 3u >= n) { return 0; }
            uint8_t b1 = s[i + 1u];
            uint8_t b2 = s[i + 2u];
            uint8_t b3 = s[i + 3u];
            if (b2 < 0x80u || b2 > 0xbfu || b3 < 0x80u || b3 > 0xbfu) { return 0; }
            if (b0 == 0xf0u) {
                if (b1 < 0x90u || b1 > 0xbfu) { return 0; }
            } else if (b0 == 0xf4u) {
                if (b1 < 0x80u || b1 > 0x8fu) { return 0; }
            } else {
                if (b1 < 0x80u || b1 > 0xbfu) { return 0; }
            }
            i += 4u;
        } else {
            return 0;
        }
    }
    return 1;
}

int64_t binaric_str_from_bytes(const BinaricBytes *b, const BinaricBytes **out_str) {
    const BinaricBytes *src = b ? b : &g_empty_bytes;
    if (src->len < 0) {
        if (out_str) { *out_str = &g_empty_bytes; }
        return 0;
    }
    size_t n = (size_t)src->len;
    if (n == 0u) {
        if (out_str) { *out_str = &g_empty_bytes; }
        return 1;
    }
    if (!src->data || !binaric_is_valid_utf8(src->data, n)) {
        if (out_str) { *out_str = &g_empty_bytes; }
        return 0;
    }
    if (out_str) { *out_str = src; }
    return 1;
}

int64_t binaric_secret_get(int64_t cap, const BinaricBytes *key, const BinaricBytes **out_val) {
    const BinaricBytes *k = key ? key : &g_empty_bytes;
    const char *found = NULL;
    if (k->len >= 0 && (size_t)k->len < 496u) {
        size_t klen = (size_t)k->len;
        if (klen == 0u || (k->data && memchr(k->data, 0, klen) == NULL)) {
            char prefixed[512];
            memcpy(prefixed, "BINARIC_SECRET_", 15u);
            if (klen > 0u) { memcpy(prefixed + 15u, k->data, klen); }
            prefixed[15u + klen] = '\0';
            found = getenv(prefixed);
            if (!found) { found = getenv(prefixed + 15u); }
        }
    }
    if (out_val) {
        if (found) {
            const BinaricBytes *copied = binaric_bytes_alloc_copy(found, strlen(found));
            *out_val = copied ? copied : &g_empty_bytes;
        } else {
            *out_val = &g_empty_bytes;
        }
    }
    return cap;
}

int64_t binaric_clock_now_ms(int64_t cap, int64_t *out_ms) {
    int64_t ms = 0;
    const char *fixed = getenv("BINARIC_CLOCK_MS");
    if (fixed && fixed[0] != '\0') {
        ms = (int64_t)strtoll(fixed, NULL, 10);
    } else {
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
            ms = (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
        }
    }
    if (out_ms) { *out_ms = ms; }
    return cap;
}

int64_t binaric_http_respond(int64_t cap, int64_t status, const BinaricBytes *body) {
    printf("HTTP %" PRId64 "\n", status);
    if (body && body->len > 0 && body->data) {
        fwrite(body->data, 1u, (size_t)body->len, stdout);
    }
    putchar('\n');
    return cap;
}

int64_t binaric_stdout_write(int64_t cap, const BinaricBytes *msg) {
    if (msg && msg->len > 0 && msg->data) {
        fwrite(msg->data, 1u, (size_t)msg->len, stdout);
    }
    putchar('\n');
    return cap;
}

typedef struct {
    uint8_t key[256];
    size_t key_len;
    int64_t val;
    int used;
} BinaricKvSlot;

static BinaricKvSlot g_kv[256];

static void binaric_kv_key_view(const BinaricBytes *key, const uint8_t **out_data, size_t *out_len) {
    const BinaricBytes *k = key ? key : &g_empty_bytes;
    if (k->len <= 0 || !k->data) {
        *out_data = g_empty_byte;
        *out_len = 0u;
        return;
    }
    size_t len = (size_t)k->len;
    if (len > sizeof(g_kv[0].key)) { len = sizeof(g_kv[0].key); }
    *out_data = k->data;
    *out_len = len;
}

static int binaric_kv_key_eq(const BinaricKvSlot *slot, const uint8_t *kdata, size_t klen) {
    return slot->key_len == klen && (klen == 0u || memcmp(slot->key, kdata, klen) == 0);
}

int64_t binaric_kv_get(int64_t cap, const BinaricBytes *key, int64_t *out_val) {
    const uint8_t *kdata = g_empty_byte;
    size_t klen = 0u;
    binaric_kv_key_view(key, &kdata, &klen);
    int64_t val = 0;
    for (int i = 0; i < 256; i++) {
        if (g_kv[i].used && binaric_kv_key_eq(&g_kv[i], kdata, klen)) {
            val = g_kv[i].val;
            break;
        }
    }
    if (out_val) {
        *out_val = val;
    }
    return cap;
}

int64_t binaric_kv_put(int64_t cap, const BinaricBytes *key, int64_t val) {
    const uint8_t *kdata = g_empty_byte;
    size_t klen = 0u;
    binaric_kv_key_view(key, &kdata, &klen);
    int free_idx = -1;
    for (int i = 0; i < 256; i++) {
        if (g_kv[i].used) {
            if (binaric_kv_key_eq(&g_kv[i], kdata, klen)) {
                g_kv[i].val = val;
                return cap;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx >= 0) {
        if (klen > 0u) { memcpy(g_kv[free_idx].key, kdata, klen); }
        g_kv[free_idx].key_len = klen;
        g_kv[free_idx].val = val;
        g_kv[free_idx].used = 1;
    }
    return cap;
}

int64_t binaric_kv_lookup(int64_t cap, const BinaricBytes *key, int64_t *out_hit, int64_t *out_val) {
    const uint8_t *kdata = g_empty_byte;
    size_t klen = 0u;
    binaric_kv_key_view(key, &kdata, &klen);
    int64_t hit = 0;
    int64_t val = 0;
    for (int i = 0; i < 256; i++) {
        if (g_kv[i].used && binaric_kv_key_eq(&g_kv[i], kdata, klen)) {
            hit = 1;
            val = g_kv[i].val;
            break;
        }
    }
    if (out_hit) { *out_hit = hit; }
    if (out_val) { *out_val = val; }
    return cap;
}

int64_t binaric_secret_eq(int64_t cap, const BinaricBytes *name, const BinaricBytes *provided, int64_t *out_eq) {
    const BinaricBytes *n = name ? name : &g_empty_bytes;
    const BinaricBytes *p = provided ? provided : &g_empty_bytes;
    int64_t eq = 0;
    if (n->len >= 0 && p->len >= 0 && (size_t)n->len < 496u) {
        size_t nlen = (size_t)n->len;
        int has_nul = 0;
        for (size_t i = 0u; i < nlen; i++) {
            if (n->data[i] == 0u) { has_nul = 1; break; }
        }
        if (!has_nul) {
            char keybuf[512];
            memcpy(keybuf, "BINARIC_SECRET_", 15u);
            if (nlen > 0u) { memcpy(keybuf + 15u, n->data, nlen); }
            keybuf[15u + nlen] = '\0';
            const char *found = getenv(keybuf);
            if (!found) { found = getenv(keybuf + 15u); }
            if (found) {
                size_t exp_len = strlen(found);
                size_t plen = (size_t)p->len;
                size_t max_len = exp_len > plen ? exp_len : plen;
                volatile uint8_t diff = (uint8_t)(exp_len != plen ? 1u : 0u);
                for (size_t i = 0u; i < max_len; i++) {
                    uint8_t a = i < exp_len ? (uint8_t)found[i] : 0u;
                    uint8_t b = (i < plen && p->data) ? p->data[i] : 0u;
                    diff = (uint8_t)(diff | (uint8_t)(a ^ b));
                }
                eq = (diff == 0u) ? 1 : 0;
            }
        }
    }
    if (out_eq) { *out_eq = eq; }
    return cap;
}

static int64_t g_mono_offset_ns = 0;

int64_t binaric_mono_now_ns(int64_t cap, int64_t *out_ns) {
    int64_t ns = 0;
    const char *fixed = getenv("BINARIC_MONO_NS");
    if (fixed && fixed[0] != '\0') {
        ns = (int64_t)strtoll(fixed, NULL, 10) + g_mono_offset_ns;
    } else {
        struct timespec ts;
        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
            ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
        }
    }
    if (out_ns) { *out_ns = ns; }
    return cap;
}

int64_t binaric_sleep_ms(int64_t cap, int64_t ms) {
    if (ms > 0) {
        const char *fixed = getenv("BINARIC_MONO_NS");
        if (fixed && fixed[0] != '\0') {
            g_mono_offset_ns += ms * 1000000LL;
        } else {
            struct timespec req;
            req.tv_sec = (time_t)(ms / 1000);
            req.tv_nsec = (long)((ms % 1000) * 1000000LL);
            nanosleep(&req, NULL);
        }
    }
    return cap;
}

static void binaric_write_file_stream(FILE *fp, const BinaricBytes *data, int64_t *out_ok, int64_t *out_n) {
    const BinaricBytes *b = data ? data : &g_empty_bytes;
    if (b->len < 0) {
        if (out_ok) { *out_ok = 0; }
        if (out_n) { *out_n = 0; }
        return;
    }
    size_t len = (size_t)b->len;
    if (len == 0u) {
        if (out_ok) { *out_ok = 1; }
        if (out_n) { *out_n = 0; }
        return;
    }
    size_t written = b->data ? fwrite(b->data, 1u, len, fp) : 0u;
    fflush(fp);
    int ok = (written == len && !ferror(fp)) ? 1 : 0;
    if (out_ok) { *out_ok = ok; }
    if (out_n) { *out_n = (int64_t)written; }
}

int64_t binaric_stream_write(int64_t cap, const BinaricBytes *data, int64_t *out_ok, int64_t *out_n) {
    binaric_write_file_stream(stdout, data, out_ok, out_n);
    return cap;
}

int64_t binaric_stderr_write(int64_t cap, const BinaricBytes *data, int64_t *out_ok, int64_t *out_n) {
    binaric_write_file_stream(stderr, data, out_ok, out_n);
    return cap;
}

int64_t binaric_stream_read(int64_t cap, int64_t max_len, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    if (max_len < 0 || (uint64_t)max_len > (uint64_t)(SIZE_MAX / 2u)) {
        if (out_ok) { *out_ok = 0; }
        if (out_data) { *out_data = &g_empty_bytes; }
        if (out_err) { *out_err = 22; }
        return cap;
    }
    size_t want = (size_t)max_len;
    if (want == 0u) {
        if (out_ok) { *out_ok = 1; }
        if (out_data) { *out_data = &g_empty_bytes; }
        if (out_err) { *out_err = 0; }
        return cap;
    }
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(want);
    if (!res || !buf) {
        if (out_ok) { *out_ok = 0; }
        if (out_data) { *out_data = &g_empty_bytes; }
        if (out_err) { *out_err = 12; }
        return cap;
    }
    errno = 0;
    size_t got = fread(buf, 1u, want, stdin);
    if (got == 0u && ferror(stdin)) {
        int err = errno ? errno : 5;
        if (out_ok) { *out_ok = 0; }
        if (out_data) { *out_data = &g_empty_bytes; }
        if (out_err) { *out_err = (int64_t)err; }
        return cap;
    }
    res->len = (int64_t)got;
    res->data = buf;
    if (out_ok) { *out_ok = 1; }
    if (out_data) { *out_data = res; }
    if (out_err) { *out_err = 0; }
    return cap;
}

static const char *binaric_res_cname(int res) {
    switch (res) {
        case 0: return "stdout";
        case 1: return "kv";
        case 2: return "secret";
        case 3: return "clock";
        case 4: return "http";
        case 5: return "mono";
        case 6: return "stdin";
        case 7: return "stderr";
        case 8: return "log";
        case 9: return "fs_root";
        case 10: return "file";
        case 11: return "dns";
        case 12: return "net";
        case 13: return "net_scoped";
        case 14: return "conn";
        case 15: return "listener";
        case 24: return "tls";
        case 25: return "sched";
        case 26: return "tx";
        case 27: return "rx";
        default: return "";
    }
}

static int binaric_env_fail_close(int res) {
    const char *env = getenv("BINARIC_FAIL_CLOSE");
    const char *name = binaric_res_cname(res);
    if (!env || env[0] == '\0' || name[0] == '\0') { return 0; }
    size_t nlen = strlen(name);
    const char *p = env;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') { p++; }
        if (*p == '\0') { break; }
        const char *q = p;
        while (*q && *q != ',' && *q != ' ' && *q != '\t') { q++; }
        size_t tok_len = (size_t)(q - p);
        if (tok_len == nlen && memcmp(p, name, nlen) == 0) { return 1; }
        p = q;
    }
    return 0;
}

int64_t binaric_trace_emit(int64_t cap, const char *subgraph_hex, int64_t region, int64_t node, int64_t level, const BinaricBytes *msg) {
    binaric_cap_require(BINARIC_RES_LOG, cap);
    const char *out_path = getenv("BINARIC_TRACE_OUT");
    if (out_path && out_path[0] != '\0') {
        FILE *f = fopen(out_path, "a");
        if (f) {
            const BinaricBytes *b = msg ? msg : &g_empty_bytes;
            fprintf(f, "{\"subgraph\":\"%s\",\"region\":%" PRId64 ",\"node\":%" PRId64 ",\"level\":%" PRId64 ",\"msg_hex\":\"", subgraph_hex ? subgraph_hex : "", region, node, level);
            if (b->len > 0 && b->data) {
                for (int64_t i = 0; i < b->len; i++) {
                    fprintf(f, "%02x", (unsigned int)b->data[i]);
                }
            }
            fprintf(f, "\"}\n");
            fclose(f);
        }
    }
    return cap;
}

const BinaricSum *binaric_cap_close(int64_t res, int64_t cap) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked((int)res, cap);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation((int)res, cap);
    }
    if (binaric_env_fail_close((int)res)) {
        pthread_mutex_unlock(&g_cap_mu);
        BinaricSum *err_sum = binaric_sum_alloc(1, 2);
        if (err_sum && err_sum->fields) {
            err_sum->fields[0] = (uint64_t)cap;
            err_sum->fields[1] = 5ULL;
        }
        return err_sum;
    }
    if (res == BINARIC_RES_CONN && g_caps[idx].tls_busy) {
        pthread_mutex_unlock(&g_cap_mu);
        BinaricSum *err_sum = binaric_sum_alloc(1, 2);
        if (err_sum && err_sum->fields) {
            err_sum->fields[0] = (uint64_t)cap;
            err_sum->fields[1] = 16ULL;
        }
        return err_sum;
    }
    if (res == BINARIC_RES_TLS) {
        int dead = g_caps[idx].tls_dead;
        int tls_fd = -1;
        int64_t tls_deadline = 0;
        if (!dead) {
            int64_t conn_tok = g_caps[idx].conn_tok;
            int cidx = binaric_cap_find_locked(BINARIC_RES_CONN, conn_tok);
            if (cidx >= 0) {
                tls_fd = g_caps[cidx].fd;
                tls_deadline = g_caps[cidx].deadline_ns;
                g_caps[cidx].tls_busy = 0;
                g_caps[cidx].tls_tok = 0;
            }
        }
        g_caps[idx].alive = 0;
        g_caps[idx].conn_tok = 0;
        g_caps[idx].tls_dead = 0;
        pthread_mutex_unlock(&g_cap_mu);
#ifdef BINARIC_ENABLE_CRYPTO_RT
        if (!dead) { (void)binaric_rt_tls_close((uint64_t)cap, BINARIC_NATIVE_SOCKET(tls_fd), binaric_deadline_left(tls_deadline)); }
#else
        (void)tls_fd;
        (void)tls_deadline;
        (void)dead;
#endif
        return binaric_sum_alloc(0, 0);
    }
    if (res == BINARIC_RES_TX || res == BINARIC_RES_RX) {
        BinaricChan *ch = g_caps[idx].chan;
        g_caps[idx].chan = NULL;
        g_caps[idx].alive = 0;
        pthread_mutex_unlock(&g_cap_mu);
        if (ch) {
            if (res == BINARIC_RES_TX) { binaric_chan_close_tx(ch); }
            else { binaric_chan_close_rx(ch); }
            binaric_chan_unref(ch);
        }
        return binaric_sum_alloc(0, 0);
    }
#ifdef BINARIC_ENABLE_CRYPTO_RT
    if (binaric_key_alg_of_res(res) >= 0) {
        pthread_mutex_unlock(&g_cap_mu);
        int32_t rc = binaric_rt_key_destroy(
            (uint64_t)cap,
            (uint16_t)binaric_key_alg_of_res(res)
        );
        if (rc != 0) {
            BinaricSum *err_sum = binaric_sum_alloc(1, 2);
            if (err_sum && err_sum->fields) {
                err_sum->fields[0] = (uint64_t)cap;
                err_sum->fields[1] = (uint64_t)(int64_t)rc;
            }
            return err_sum;
        }
        binaric_cap_release_slot((int)res, cap);
        return binaric_sum_alloc(0, 0);
    }
#endif
    int fd = g_caps[idx].fd; g_caps[idx].fd = -1;
    int udp_fd = g_caps[idx].udp_fd; g_caps[idx].udp_fd = -1;
    void *policy = g_caps[idx].policy; g_caps[idx].policy = NULL;
    g_caps[idx].alive = 0;
    pthread_mutex_unlock(&g_cap_mu);
    if (res == 0) { fflush(stdout); }
    else if (res == 7) { fflush(stderr); }
    if (fd >= 0) { close(fd); }
    if (udp_fd >= 0) { close(udp_fd); }
    if (policy) { free(policy); }
    return binaric_sum_alloc(0, 0);
}

/* v0.15 total destructors (the "/2" closes and key destroys): the handle is released on
 * every path and the errno comes back (0 = ok). */
int64_t binaric_cap_close_total(int64_t res, int64_t cap) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked((int)res, cap);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation((int)res, cap);
    }
    int64_t err = 0;
    if (binaric_env_fail_close((int)res)) { err = 5; }
    if (res == BINARIC_RES_CONN && g_caps[idx].tls_busy) {
        int64_t tls_tok = g_caps[idx].tls_tok;
        int tidx = binaric_cap_find_locked(BINARIC_RES_TLS, tls_tok);
        if (tidx >= 0) {
            g_caps[tidx].tls_dead = 1;
            g_caps[tidx].conn_tok = 0;
        }
        g_caps[idx].tls_busy = 0;
        g_caps[idx].tls_tok = 0;
        int fd = g_caps[idx].fd; g_caps[idx].fd = -1;
        int udp_fd = g_caps[idx].udp_fd; g_caps[idx].udp_fd = -1;
        void *policy = g_caps[idx].policy; g_caps[idx].policy = NULL;
        g_caps[idx].alive = 0;
        pthread_mutex_unlock(&g_cap_mu);
#ifdef BINARIC_ENABLE_CRYPTO_RT
        binaric_rt_tls_abort((uint64_t)tls_tok);
#endif
        if (fd >= 0) { close(fd); }
        if (udp_fd >= 0) { close(udp_fd); }
        if (policy) { free(policy); }
        return err ? err : 16;
    }
    if (res == BINARIC_RES_TLS) {
        int dead = g_caps[idx].tls_dead;
        int tls_fd = -1;
        int64_t tls_deadline = 0;
        if (!dead) {
            int64_t conn_tok = g_caps[idx].conn_tok;
            int cidx = binaric_cap_find_locked(BINARIC_RES_CONN, conn_tok);
            if (cidx >= 0) {
                tls_fd = g_caps[cidx].fd;
                tls_deadline = g_caps[cidx].deadline_ns;
                g_caps[cidx].tls_busy = 0;
                g_caps[cidx].tls_tok = 0;
            }
        }
        g_caps[idx].alive = 0;
        g_caps[idx].conn_tok = 0;
        g_caps[idx].tls_dead = 0;
        pthread_mutex_unlock(&g_cap_mu);
#ifdef BINARIC_ENABLE_CRYPTO_RT
        if (!dead) { (void)binaric_rt_tls_close((uint64_t)cap, BINARIC_NATIVE_SOCKET(tls_fd), binaric_deadline_left(tls_deadline)); }
#else
        (void)tls_fd;
        (void)tls_deadline;
        (void)dead;
#endif
        return err;
    }
    if (res == BINARIC_RES_TX || res == BINARIC_RES_RX) {
        BinaricChan *ch = g_caps[idx].chan;
        g_caps[idx].chan = NULL;
        g_caps[idx].alive = 0;
        pthread_mutex_unlock(&g_cap_mu);
        if (ch) {
            if (res == BINARIC_RES_TX) { binaric_chan_close_tx(ch); }
            else { binaric_chan_close_rx(ch); }
            binaric_chan_unref(ch);
        }
        return err;
    }
    int fd = g_caps[idx].fd; g_caps[idx].fd = -1;
    int udp_fd = g_caps[idx].udp_fd; g_caps[idx].udp_fd = -1;
    void *policy = g_caps[idx].policy; g_caps[idx].policy = NULL;
    g_caps[idx].alive = 0;
    pthread_mutex_unlock(&g_cap_mu);
    if (res == 0) { fflush(stdout); }
    else if (res == 7) { fflush(stderr); }
#ifdef BINARIC_ENABLE_CRYPTO_RT
    if (binaric_key_alg_of_res(res) >= 0) {
        int32_t rc = binaric_rt_key_destroy_total(
            (uint64_t)cap,
            (uint16_t)binaric_key_alg_of_res(res)
        );
        if (rc != 0 && err == 0) { err = (int64_t)rc; }
    }
#endif
    if (fd >= 0) { close(fd); }
    if (udp_fd >= 0) { close(udp_fd); }
    if (policy) { free(policy); }
    return err;
}

static const BinaricSum *binaric_make_mint_sum(int ok, int64_t child_tok, int has_extra, int64_t extra_val, int64_t err_code) {
    if (ok) {
        int64_t nf = has_extra ? 2 : 1;
        BinaricSum *s = binaric_sum_alloc(0, nf);
        if (s && s->fields) {
            s->fields[0] = (uint64_t)child_tok;
            if (has_extra) { s->fields[1] = (uint64_t)extra_val; }
        }
        return s;
    }
    BinaricSum *s = binaric_sum_alloc(1, 1);
    if (s && s->fields) { s->fields[0] = (uint64_t)err_code; }
    return s;
}

static const BinaricBytes *binaric_bytes_alloc_copy(const void *data, size_t len) {
    if (len == 0u) { return &g_empty_bytes; }
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(len);
    if (!res || !buf) { return NULL; }
    memcpy(buf, data, len);
    res->len = (int64_t)len;
    res->data = buf;
    return res;
}

/* Buf (v0.8a): a linear mutable byte buffer. Same {len, data} layout as BinaricBytes so
 * buf_len / buf_get reuse the bytes helpers. Linearity means exactly one live handle, so
 * every op mutates in place and hands the same pointer back (the interpreter threads a
 * Vec<u8> by value; the two are observationally identical). The data lives in the arena
 * like every other value; nothing is freed before exit. Failures leave the buffer as is. */
static int binaric_buf_range(int64_t off, int64_t len, int64_t cap) {
    if (off < 0 || len < 0 || cap < 0) { return 0; }
    if ((uint64_t)off > (uint64_t)cap || (uint64_t)len > (uint64_t)cap - (uint64_t)off) { return 0; }
    return 1;
}

static BinaricBytes *binaric_buf_alloc(int64_t len) {
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    if (!res) { return NULL; }
    if (len <= 0) {
        res->len = 0;
        res->data = g_empty_bytes.data;
        return res;
    }
    uint8_t *buf = (uint8_t *)binaric_arena_alloc((size_t)len);
    if (!buf) { return NULL; }
    res->len = len;
    res->data = buf;
    return res;
}

int64_t binaric_buf_new(int64_t len, int64_t fill, const BinaricBytes **out_buf) {
    if (len < 0 || len > 65535) {
        BinaricBytes *e = binaric_buf_alloc(0);
        if (out_buf) { *out_buf = e ? e : &g_empty_bytes; }
        return 0;
    }
    BinaricBytes *b = binaric_buf_alloc(len);
    if (!b) {
        fprintf(stderr, "binaric: out of memory in buf_new\n");
        exit(1);
    }
    if (len > 0) { memset((uint8_t *)b->data, (int)(fill & 0xff), (size_t)len); }
    if (out_buf) { *out_buf = b; }
    return 1;
}

const BinaricBytes *binaric_buf_of_bytes(const BinaricBytes *src) {
    const BinaricBytes *s = src ? src : &g_empty_bytes;
    int64_t n = s->len > 0 ? s->len : 0;
    BinaricBytes *b = binaric_buf_alloc(n);
    if (!b) {
        fprintf(stderr, "binaric: out of memory in buf_of_bytes\n");
        exit(1);
    }
    if (n > 0) { memcpy((uint8_t *)b->data, s->data, (size_t)n); }
    return b;
}

int64_t binaric_buf_set(const BinaricBytes *buf, int64_t idx, int64_t byte) {
    const BinaricBytes *b = buf ? buf : &g_empty_bytes;
    if (!binaric_buf_range(idx, 1, b->len) || byte < 0 || byte > 255) { return 0; }
    ((uint8_t *)b->data)[(size_t)idx] = (uint8_t)byte;
    return 1;
}

static int64_t binaric_buf_set_le(const BinaricBytes *buf, int64_t off, int64_t val, size_t width) {
    const BinaricBytes *b = buf ? buf : &g_empty_bytes;
    if (!binaric_buf_range(off, (int64_t)width, b->len)) { return 0; }
    uint64_t u = (uint64_t)val;
    uint8_t *dst = (uint8_t *)b->data + (size_t)off;
    for (size_t i = 0; i < width; i++) {
        dst[i] = (uint8_t)((u >> (8u * i)) & 0xffu);
    }
    return 1;
}

int64_t binaric_buf_set_u16_le(const BinaricBytes *buf, int64_t off, int64_t val) {
    return binaric_buf_set_le(buf, off, val, 2);
}

int64_t binaric_buf_set_u32_le(const BinaricBytes *buf, int64_t off, int64_t val) {
    return binaric_buf_set_le(buf, off, val, 4);
}

int64_t binaric_buf_set_u64_le(const BinaricBytes *buf, int64_t off, int64_t val) {
    return binaric_buf_set_le(buf, off, val, 8);
}

static int64_t binaric_bytes_u_le(const BinaricBytes *b, int64_t off, size_t width, int64_t *out_val) {
    const BinaricBytes *src = b ? b : &g_empty_bytes;
    if (off < 0 || src->len < 0) {
        if (out_val) { *out_val = 0; }
        return 0;
    }
    uint64_t uoff = (uint64_t)off;
    uint64_t slen = (uint64_t)src->len;
    if (uoff > slen || (uint64_t)width > slen - uoff || !src->data) {
        if (out_val) { *out_val = 0; }
        return 0;
    }
    uint64_t acc = 0;
    const uint8_t *p = src->data + (size_t)uoff;
    for (size_t i = 0; i < width; i++) {
        acc |= ((uint64_t)p[i]) << (8u * i);
    }
    if (out_val) { *out_val = (int64_t)acc; }
    return 1;
}

int64_t binaric_bytes_u16_le(const BinaricBytes *b, int64_t off, int64_t *out_val) {
    return binaric_bytes_u_le(b, off, 2, out_val);
}

int64_t binaric_bytes_u32_le(const BinaricBytes *b, int64_t off, int64_t *out_val) {
    return binaric_bytes_u_le(b, off, 4, out_val);
}

int64_t binaric_bytes_u64_le(const BinaricBytes *b, int64_t off, int64_t *out_val) {
    return binaric_bytes_u_le(b, off, 8, out_val);
}

static const BinaricBytes *binaric_bytes_of_u_le(int64_t val, size_t width) {
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(width);
    if (!res || !buf) { return &g_empty_bytes; }
    uint64_t u = (uint64_t)val;
    for (size_t i = 0; i < width; i++) {
        buf[i] = (uint8_t)((u >> (8u * i)) & 0xffu);
    }
    res->len = (int64_t)width;
    res->data = buf;
    return res;
}

const BinaricBytes *binaric_bytes_of_u16_le(int64_t val) { return binaric_bytes_of_u_le(val, 2); }
const BinaricBytes *binaric_bytes_of_u32_le(int64_t val) { return binaric_bytes_of_u_le(val, 4); }
const BinaricBytes *binaric_bytes_of_u64_le(int64_t val) { return binaric_bytes_of_u_le(val, 8); }

static void binaric_two_way_max_suffix(const uint8_t *needle, size_t n, int rev, size_t *out_ms, size_t *out_p) {
    size_t ms = 0, j = 1, k = 0, p = 1;
    while (j + k < n) {
        uint8_t a = needle[j + k];
        uint8_t b = needle[ms + k];
        if (a == b) {
            if (k + 1 == p) {
                j += p;
                k = 0;
            } else {
                k++;
            }
        } else if ((a > b) ^ (rev != 0)) {
            ms = j;
            j = ms + 1;
            k = 0;
            p = 1;
        } else {
            j += k + 1;
            k = 0;
            p = j - ms;
        }
    }
    *out_ms = ms;
    *out_p = p;
}

int64_t binaric_bytes_find(const BinaricBytes *data, int64_t start, const BinaricBytes *pat, int64_t *out_idx) {
    const BinaricBytes *d = data ? data : &g_empty_bytes;
    const BinaricBytes *pt = pat ? pat : &g_empty_bytes;
    if (out_idx) { *out_idx = 0; }
    if (start < 0 || d->len < 0 || pt->len < 0) { return 0; }
    size_t s = (size_t)start;
    size_t dlen = (size_t)d->len;
    size_t n = (size_t)pt->len;
    if (s > dlen) { return 0; }
    if (n == 0) {
        if (out_idx) { *out_idx = start; }
        return 1;
    }
    if (n > dlen - s || !d->data || !pt->data) { return 0; }
    const uint8_t *hay = d->data + s;
    size_t hlen = dlen - s;
    const uint8_t *needle = pt->data;
    if (n == 1) {
        const void *hit = memchr(hay, needle[0], hlen);
        if (!hit) { return 0; }
        if (out_idx) { *out_idx = (int64_t)(s + (size_t)((const uint8_t *)hit - hay)); }
        return 1;
    }
    size_t ms1 = 0, p1 = 0, ms2 = 0, p2 = 0;
    binaric_two_way_max_suffix(needle, n, 0, &ms1, &p1);
    binaric_two_way_max_suffix(needle, n, 1, &ms2, &p2);
    size_t ell = (ms1 >= ms2) ? ms1 : ms2;
    size_t p = (ms1 >= ms2) ? p1 : p2;
    int periodic = (ell <= p) && (p + ell <= n) && (memcmp(needle, needle + p, ell) == 0);
    if (!periodic) {
        size_t right = n - ell;
        p = ((ell > right) ? ell : right) + 1;
    }
    size_t pos = 0, memory = 0, limit = hlen - n;
    while (pos <= limit) {
        size_t i = (ell > memory) ? ell : memory;
        while (i < n && needle[i] == hay[pos + i]) { i++; }
        if (i < n) {
            pos += i - ell + 1;
            memory = 0;
            continue;
        }
        size_t j = ell;
        while (j > memory && needle[j - 1] == hay[pos + j - 1]) { j--; }
        if (j <= memory) {
            if (out_idx) { *out_idx = (int64_t)(s + pos); }
            return 1;
        }
        pos += p;
        memory = periodic ? (n - p) : 0;
    }
    return 0;
}

int64_t binaric_bytes_find_any(const BinaricBytes *data, int64_t start, const BinaricBytes *needles, int64_t *out_idx) {
    const BinaricBytes *d = data ? data : &g_empty_bytes;
    const BinaricBytes *nd = needles ? needles : &g_empty_bytes;
    if (out_idx) { *out_idx = 0; }
    if (start < 0 || d->len < 0 || nd->len <= 0) { return 0; }
    size_t s = (size_t)start;
    size_t dlen = (size_t)d->len;
    if (s >= dlen || !d->data || !nd->data) { return 0; }
    uint64_t table[4] = {0, 0, 0, 0};
    for (size_t i = 0; i < (size_t)nd->len; i++) {
        uint8_t b = nd->data[i];
        table[b >> 6] |= ((uint64_t)1u) << (b & 63u);
    }
    for (size_t pos = s; pos < dlen; pos++) {
        uint8_t b = d->data[pos];
        if ((table[b >> 6] & (((uint64_t)1u) << (b & 63u))) != 0) {
            if (out_idx) { *out_idx = (int64_t)pos; }
            return 1;
        }
    }
    return 0;
}

static const uint32_t g_crc32_table[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du,
};

int64_t binaric_crc32(const BinaricBytes *data) {
    const BinaricBytes *src = data ? data : &g_empty_bytes;
    uint32_t crc = 0xffffffffu;
    if (src->len > 0 && src->data) {
        size_t n = (size_t)src->len;
        for (size_t i = 0; i < n; i++) {
            crc = g_crc32_table[(crc ^ src->data[i]) & 0xffu] ^ (crc >> 8);
        }
    }
    return (int64_t)(uint64_t)(~crc);
}

int64_t binaric_buf_write(const BinaricBytes *buf, int64_t off, const BinaricBytes *data) {
    const BinaricBytes *b = buf ? buf : &g_empty_bytes;
    const BinaricBytes *d = data ? data : &g_empty_bytes;
    if (!binaric_buf_range(off, d->len, b->len)) { return 0; }
    if (d->len > 0) { memmove((uint8_t *)b->data + (size_t)off, d->data, (size_t)d->len); }
    return 1;
}

int64_t binaric_buf_read(const BinaricBytes *buf, int64_t off, int64_t len, const BinaricBytes **out_bytes) {
    const BinaricBytes *b = buf ? buf : &g_empty_bytes;
    if (!binaric_buf_range(off, len, b->len)) {
        if (out_bytes) { *out_bytes = &g_empty_bytes; }
        return 0;
    }
    /* A copy: the buffer may be mutated later. */
    const BinaricBytes *res = binaric_bytes_alloc_copy(b->data + (size_t)off, (size_t)len);
    if (!res) {
        fprintf(stderr, "binaric: out of memory in buf_read\n");
        exit(1);
    }
    if (out_bytes) { *out_bytes = res; }
    return 1;
}

const BinaricBytes *binaric_buf_freeze(const BinaricBytes *buf) {
    const BinaricBytes *b = buf ? buf : &g_empty_bytes;
    const BinaricBytes *res = binaric_bytes_alloc_copy(b->data, b->len > 0 ? (size_t)b->len : 0u);
    if (!res) {
        fprintf(stderr, "binaric: out of memory in buf_freeze\n");
        exit(1);
    }
    return res;
}

static char *binaric_cstr_from_bytes(const BinaricBytes *b, size_t *out_len, int *out_err) {
    const BinaricBytes *src = b ? b : &g_empty_bytes;
    if (src->len < 0) { *out_err = 22; return NULL; }
    size_t n = (size_t)src->len;
    if (n > 0u) {
        if (!src->data || memchr(src->data, 0, n) != NULL || !binaric_is_valid_utf8(src->data, n)) {
            *out_err = 22;
            return NULL;
        }
    }
    char *s = (char *)malloc(n + 1u);
    if (!s) { *out_err = 12; return NULL; }
    if (n > 0u) { memcpy(s, src->data, n); }
    s[n] = '\0';
    if (out_len) { *out_len = n; }
    return s;
}

static int binaric_open_beneath_cstr(int dirfd, const char *cpath, uint64_t flags, uint64_t mode, int *out_err) {
#ifdef _WIN32
    (void)mode;
    errno = 0;
    int fd = bw_open_beneath(dirfd, cpath, flags | (uint64_t)O_CLOEXEC);
    if (fd < 0) { *out_err = errno ? errno : 5; }
    return fd;
#else
    struct binaric_open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = flags | (uint64_t)O_CLOEXEC;
    how.mode = (flags & (uint64_t)O_CREAT) ? mode : 0ULL;
    how.resolve = BINARIC_RESOLVE_BENEATH | BINARIC_RESOLVE_NO_SYMLINKS;
    errno = 0;
    long rc = syscall(SYS_openat2, (long)dirfd, cpath, &how, (long)sizeof(how));
    if (rc < 0) {
        *out_err = errno ? errno : 5;
        return -1;
    }
    return (int)rc;
#endif
}

static int binaric_split_rel(const BinaricBytes *b, char **out_parent, char **out_base, int *out_err) {
    size_t len = 0u;
    char *s = binaric_cstr_from_bytes(b, &len, out_err);
    if (!s) { return 0; }
    if (len == 0u) { free(s); *out_err = 22; return 0; }
    if (s[0] == '/') { free(s); *out_err = 18; return 0; }
    size_t tlen = len;
    while (tlen > 0u && s[tlen - 1u] == '/') { tlen--; }
    s[tlen] = '\0';
    if (tlen == 0u || (tlen == 1u && s[0] == '.') || (tlen == 2u && s[0] == '.' && s[1] == '.')) {
        free(s); *out_err = 22; return 0;
    }
    size_t last_slash = SIZE_MAX;
    size_t start = 0u;
    for (size_t i = 0u; i <= tlen; i++) {
        if (i == tlen || s[i] == '/') {
            size_t clen = i - start;
            if (clen == 0u) { free(s); *out_err = 22; return 0; }
            if (clen == 2u && s[start] == '.' && s[start + 1u] == '.') { free(s); *out_err = 18; return 0; }
            if (i < tlen) { last_slash = i; }
            start = i + 1u;
        }
    }
    char *parent = NULL;
    char *base = NULL;
    if (last_slash == SIZE_MAX) {
        parent = (char *)malloc(2u);
        base = (char *)malloc(tlen + 1u);
        if (!parent || !base) { free(parent); free(base); free(s); *out_err = 12; return 0; }
        parent[0] = '.'; parent[1] = '\0';
        memcpy(base, s, tlen + 1u);
    } else {
        size_t blen = tlen - (last_slash + 1u);
        if (blen == 0u || (blen == 1u && s[last_slash + 1u] == '.') || (blen == 2u && s[last_slash + 1u] == '.' && s[last_slash + 2u] == '.')) {
            free(s); *out_err = 22; return 0;
        }
        parent = (char *)malloc(last_slash + 1u);
        base = (char *)malloc(blen + 1u);
        if (!parent || !base) { free(parent); free(base); free(s); *out_err = 12; return 0; }
        memcpy(parent, s, last_slash); parent[last_slash] = '\0';
        memcpy(base, s + last_slash + 1u, blen + 1u);
    }
    free(s);
    *out_parent = parent;
    *out_base = base;
    return 1;
}

typedef struct {
    char *ptr;
    size_t len;
} BinaricStrEntry;

static int binaric_cmp_str_entry(const void *pa, const void *pb) {
    const BinaricStrEntry *a = (const BinaricStrEntry *)pa;
    const BinaricStrEntry *b = (const BinaricStrEntry *)pb;
    size_t min_len = a->len < b->len ? a->len : b->len;
    if (min_len > 0u) {
        int cmp = memcmp(a->ptr, b->ptr, min_len);
        if (cmp != 0) { return cmp; }
    }
    if (a->len < b->len) { return -1; }
    if (a->len > b->len) { return 1; }
    return 0;
}

static const BinaricBytes *binaric_encode_framed_entries(BinaricStrEntry *entries, size_t count, int *out_err) {
    if (count == 0u) { return &g_empty_bytes; }
    qsort(entries, count, sizeof(BinaricStrEntry), binaric_cmp_str_entry);
    size_t total = 0u;
    for (size_t i = 0u; i < count; i++) {
        if (4u + entries[i].len > SIZE_MAX - total) { *out_err = 12; return NULL; }
        total += 4u + entries[i].len;
    }
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = (uint8_t *)binaric_arena_alloc(total);
    if (!res || !buf) { *out_err = 12; return NULL; }
    size_t off = 0u;
    for (size_t i = 0u; i < count; i++) {
        uint32_t le = (uint32_t)entries[i].len;
        buf[off + 0u] = (uint8_t)(le & 0xffu);
        buf[off + 1u] = (uint8_t)((le >> 8) & 0xffu);
        buf[off + 2u] = (uint8_t)((le >> 16) & 0xffu);
        buf[off + 3u] = (uint8_t)((le >> 24) & 0xffu);
        off += 4u;
        if (entries[i].len > 0u) {
            memcpy(buf + off, entries[i].ptr, entries[i].len);
            off += entries[i].len;
        }
    }
    res->len = (int64_t)total;
    res->data = buf;
    return res;
}

int64_t binaric_fs_open(int64_t rtok, const BinaricBytes *path, int64_t flags, const BinaricSum **out_sum) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, cap_err ? cap_err : 2);
        return rtok;
    }
    int excl = (flags & 32LL) != 0;
    if ((flags & ~63LL) != 0 || (flags & 3LL) == 0 || (excl && (flags & 6LL) != 6LL)) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22);
        return rtok;
    }
    int err = 22;
    size_t plen = 0u;
    char *cpath = binaric_cstr_from_bytes(path, &plen, &err);
    if (!cpath) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err);
        return rtok;
    }
    if (plen == 0u || (plen == 1u && cpath[0] == '.')) {
        free(cpath);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22);
        return rtok;
    }
    int can_read = (flags & 1LL) != 0;
    int can_write = (flags & 2LL) != 0;
    uint64_t oflags = (can_read && can_write) ? (uint64_t)O_RDWR : (can_write ? (uint64_t)O_WRONLY : (uint64_t)O_RDONLY);
    if ((flags & 4LL) != 0) { oflags |= (uint64_t)O_CREAT; }
    if ((flags & 8LL) != 0) { oflags |= (uint64_t)O_TRUNC; }
    if ((flags & 16LL) != 0) { oflags |= (uint64_t)O_APPEND; }
    if (excl) { oflags |= (uint64_t)O_EXCL; }
    oflags |= (uint64_t)O_NOFOLLOW;
    int fd = binaric_open_beneath_cstr(dirfd, cpath, oflags, 0644ULL, &err);
    if (fd < 0 && err == EEXIST && excl) {
        /* O_EXCL reports a symlink as existing; the sandbox's answer for one is ELOOP. */
        int perr = 0;
        int pfd = binaric_open_beneath_cstr(dirfd, cpath, (uint64_t)O_PATH, 0ULL, &perr);
        if (pfd >= 0) { close(pfd); }
        else if (perr == 40) { err = perr; }
    }
    free(cpath);
    if (fd < 0) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err);
        return rtok;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        close(fd);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 21);
        return rtok;
    }
    int64_t ftok = binaric_cap_mint_derived(BINARIC_RES_FILE, fd, NULL);
    if (ftok < 0) {
        close(fd);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return rtok;
    }
    *out_sum = binaric_make_mint_sum(1, ftok, 0, 0, 0);
    return rtok;
}

int64_t binaric_fs_subdir(int64_t rtok, const BinaricBytes *path, const BinaricSum **out_sum) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, cap_err ? cap_err : 2);
        return rtok;
    }
    int err = 22;
    size_t plen = 0u;
    char *cpath = binaric_cstr_from_bytes(path, &plen, &err);
    if (!cpath) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err);
        return rtok;
    }
    const char *rel = plen == 0u ? "." : cpath;
    int fd = binaric_open_beneath_cstr(dirfd, rel, (uint64_t)(O_RDONLY | O_DIRECTORY | O_NOFOLLOW), 0ULL, &err);
    free(cpath);
    if (fd < 0) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err);
        return rtok;
    }
    int64_t ntok = binaric_cap_mint_derived(BINARIC_RES_FS_ROOT, fd, NULL);
    if (ntok < 0) {
        close(fd);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return rtok;
    }
    *out_sum = binaric_make_mint_sum(1, ntok, 0, 0, 0);
    return rtok;
}

int64_t binaric_fs_read(int64_t ftok, int64_t max_len, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    int fd = binaric_cap_get_fd(BINARIC_RES_FILE, ftok, NULL);
    if (max_len < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 22; return ftok; }
    if (fd < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 9; return ftok; }
    size_t cap = (uint64_t)max_len > (uint64_t)(16u * 1024u * 1024u) ? (16u * 1024u * 1024u) : (size_t)max_len;
    if (cap == 0u) { *out_ok = 1; *out_data = &g_empty_bytes; *out_err = 0; return ftok; }
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 12; return ftok; }
    errno = 0;
    ssize_t n = read(fd, buf, cap);
    if (n < 0) {
        int err = errno ? errno : 5;
        free(buf);
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = (int64_t)err;
        return ftok;
    }
    const BinaricBytes *res = binaric_bytes_alloc_copy(buf, (size_t)n);
    free(buf);
    if (!res) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 12; return ftok; }
    *out_ok = 1; *out_data = res; *out_err = 0;
    return ftok;
}

int64_t binaric_fs_write(int64_t ftok, const BinaricBytes *data, int64_t *out_ok, int64_t *out_val) {
    int fd = binaric_cap_get_fd(BINARIC_RES_FILE, ftok, NULL);
    const BinaricBytes *b = data ? data : &g_empty_bytes;
    if (b->len < 0) { *out_ok = 0; *out_val = 22; return ftok; }
    if (fd < 0) { *out_ok = 0; *out_val = 9; return ftok; }
    errno = 0;
    const void *ptr = (b->len > 0 && b->data) ? (const void *)b->data : (const void *)g_empty_byte;
    ssize_t n = write(fd, ptr, (size_t)b->len);
    if (n < 0) { *out_ok = 0; *out_val = (int64_t)(errno ? errno : 5); return ftok; }
    *out_ok = 1; *out_val = (int64_t)n;
    return ftok;
}

int64_t binaric_fs_sync(int64_t ftok, int64_t *out_ok, int64_t *out_err) {
    int fd = binaric_cap_get_fd(BINARIC_RES_FILE, ftok, NULL);
    if (fd < 0) { *out_ok = 0; *out_err = 9; return ftok; }
    errno = 0;
    if (fsync(fd) != 0) { *out_ok = 0; *out_err = (int64_t)(errno ? errno : 5); return ftok; }
    *out_ok = 1; *out_err = 0;
    return ftok;
}

int64_t binaric_fs_stat(int64_t rtok, const BinaricBytes *path, int64_t *out_ok, int64_t *out_sz, int64_t *out_kind, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) { *out_ok = 0; *out_sz = 0; *out_kind = 0; *out_err = cap_err ? cap_err : 2; return rtok; }
    int err = 22;
    size_t plen = 0u;
    char *cpath = binaric_cstr_from_bytes(path, &plen, &err);
    if (!cpath) { *out_ok = 0; *out_sz = 0; *out_kind = 0; *out_err = err; return rtok; }
    const char *rel = plen == 0u ? "." : cpath;
    int fd = binaric_open_beneath_cstr(dirfd, rel, (uint64_t)(O_PATH | O_NOFOLLOW), 0ULL, &err);
    free(cpath);
    if (fd < 0) { *out_ok = 0; *out_sz = 0; *out_kind = 0; *out_err = err; return rtok; }
    struct stat st;
    errno = 0;
    int rc = fstat(fd, &st);
    int ferr = errno ? errno : 5;
    close(fd);
    if (rc != 0) { *out_ok = 0; *out_sz = 0; *out_kind = 0; *out_err = ferr; return rtok; }
    *out_ok = 1;
    if (S_ISREG(st.st_mode)) { *out_sz = (int64_t)st.st_size; *out_kind = 1; }
    else if (S_ISDIR(st.st_mode)) { *out_sz = 0; *out_kind = 2; }
    else { *out_sz = 0; *out_kind = 3; }
    *out_err = 0;
    return rtok;
}

int64_t binaric_fs_stat2(int64_t rtok, const BinaricBytes *path, int64_t *out_ok, int64_t *out_sz, int64_t *out_kind, int64_t *out_mtime, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    *out_ok = 0; *out_sz = 0; *out_kind = 0; *out_mtime = 0;
    if (dirfd < 0) { *out_err = cap_err ? cap_err : 2; return rtok; }
    int err = 22;
    size_t plen = 0u;
    char *cpath = binaric_cstr_from_bytes(path, &plen, &err);
    if (!cpath) { *out_err = err; return rtok; }
    const char *rel = plen == 0u ? "." : cpath;
    int fd = binaric_open_beneath_cstr(dirfd, rel, (uint64_t)(O_PATH | O_NOFOLLOW), 0ULL, &err);
    free(cpath);
    if (fd < 0) { *out_err = err; return rtok; }
    struct stat st;
    errno = 0;
    int rc = fstat(fd, &st);
    int ferr = errno ? errno : 5;
    close(fd);
    if (rc != 0) { *out_err = ferr; return rtok; }
    *out_ok = 1;
    if (S_ISREG(st.st_mode)) { *out_sz = (int64_t)st.st_size; *out_kind = 1; }
    else if (S_ISDIR(st.st_mode)) { *out_sz = 0; *out_kind = 2; }
    else { *out_sz = 0; *out_kind = 3; }
    *out_mtime = (int64_t)st.st_mtim.tv_sec * 1000 + (int64_t)(st.st_mtim.tv_nsec / 1000000);
    *out_err = 0;
    return rtok;
}

int64_t binaric_conn_peer_addr(int64_t ctok, int64_t *out_ok, const BinaricBytes **out_ip, int64_t *out_port, int64_t *out_err) {
    int fd = binaric_cap_get_conn_fd(ctok, NULL);
    *out_ok = 0; *out_ip = &g_empty_bytes; *out_port = 0; *out_err = 9;
    if (fd < 0) { return ctok; }
    struct sockaddr_storage ss;
    socklen_t sl = (socklen_t)sizeof(ss);
    errno = 0;
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) { *out_err = (int64_t)(errno ? errno : 5); return ctok; }
    char buf[INET6_ADDRSTRLEN + 1];
    const char *txt = NULL;
    int64_t port = 0;
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&ss;
        txt = inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
        port = (int64_t)ntohs(a->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&ss;
        txt = inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf));
        port = (int64_t)ntohs(a->sin6_port);
    } else { *out_err = 97; return ctok; }
    if (!txt) { *out_err = (int64_t)(errno ? errno : 5); return ctok; }
    const BinaricBytes *res = binaric_bytes_alloc_copy((const uint8_t *)txt, strlen(txt));
    if (!res) { *out_err = 12; return ctok; }
    *out_ok = 1; *out_ip = res; *out_port = port; *out_err = 0;
    return ctok;
}

static int binaric_conn_io_errno(int err) {
    if (err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT) {
        return 110;
    }
    return err ? err : 5;
}

int64_t binaric_conn_set_timeouts(int64_t ctok, int64_t read_ms, int64_t write_ms, int64_t *out_ok, int64_t *out_err) {
    int fd = binaric_cap_get_conn_fd(ctok, NULL);
    if (read_ms < 0 || read_ms > 86400000 || write_ms < 0 || write_ms > 86400000) {
        *out_ok = 0; *out_err = 22; return ctok;
    }
    if (fd < 0) {
        *out_ok = 0; *out_err = 9; return ctok;
    }
    struct timeval prev_rt;
    socklen_t prev_rt_len = (socklen_t)sizeof(prev_rt);
    int have_prev = (getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &prev_rt, &prev_rt_len) == 0);
    struct timeval rt;
    rt.tv_sec = (time_t)(read_ms / 1000);
    rt.tv_usec = (suseconds_t)((read_ms % 1000) * 1000);
    errno = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rt, (socklen_t)sizeof(rt)) != 0) {
        *out_ok = 0; *out_err = (int64_t)(errno ? errno : 5); return ctok;
    }
    struct timeval wt;
    wt.tv_sec = (time_t)(write_ms / 1000);
    wt.tv_usec = (suseconds_t)((write_ms % 1000) * 1000);
    errno = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wt, (socklen_t)sizeof(wt)) != 0) {
        int err = errno ? errno : 5;
        if (have_prev) {
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &prev_rt, prev_rt_len);
        }
        *out_ok = 0; *out_err = (int64_t)err; return ctok;
    }
    *out_ok = 1; *out_err = 0;
    return ctok;
}

int64_t binaric_conn_set_deadline(int64_t ctok, int64_t ms, int64_t *out_ok, int64_t *out_err) {
    int fd = binaric_cap_get_conn_fd(ctok, NULL);
    if (ms < 0 || ms > 86400000) { *out_ok = 0; *out_err = 22; return ctok; }
    if (fd < 0) { *out_ok = 0; *out_err = 9; return ctok; }
    int64_t deadline_ns = ms ? binaric_deadline_now() + ms * 1000000 : 0;
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(BINARIC_RES_CONN, ctok);
    if (idx >= 0) { g_caps[idx].deadline_ns = deadline_ns; }
    pthread_mutex_unlock(&g_cap_mu);
    *out_ok = 1; *out_err = 0;
    return ctok;
}

int64_t binaric_conn_shutdown(int64_t ctok, int64_t how, int64_t *out_ok, int64_t *out_err) {
    int busy = 0;
    int fd = binaric_cap_get_conn_fd(ctok, &busy);
    *out_ok = 0;
    if (how < 0 || how > 2) { *out_err = 22; return ctok; }
    if (busy) { *out_err = 16; return ctok; }
    if (fd < 0) { *out_err = 9; return ctok; }
    errno = 0;
    if (shutdown(fd, how == 0 ? SHUT_RD : (how == 1 ? SHUT_WR : SHUT_RDWR)) != 0) {
        *out_err = errno ? errno : 5;
        return ctok;
    }
    *out_ok = 1; *out_err = 0;
    return ctok;
}

/* One read(2) or write(2) on a conn, held to its deadline by shortening the socket timeout for
 * the call; the conn_set_timeouts value applies if shorter and is put back afterwards. The
 * caller holds the only cap that can use the fd meanwhile. */
static ssize_t binaric_conn_io(int64_t ctok, int fd, void *rbuf, const void *wbuf, size_t len) {
    int64_t deadline_ns = binaric_conn_deadline(ctok);
    errno = 0;
    if (deadline_ns == 0) { return rbuf ? read(fd, rbuf, len) : write(fd, wbuf, len); }
    int opt = rbuf ? SO_RCVTIMEO : SO_SNDTIMEO;
    struct timeval prev;
    socklen_t prev_len = (socklen_t)sizeof(prev);
    memset(&prev, 0, sizeof(prev));
    if (getsockopt(fd, SOL_SOCKET, opt, &prev, &prev_len) != 0) { return -1; }
    int64_t prev_ms = (int64_t)prev.tv_sec * 1000 + ((int64_t)prev.tv_usec + 999) / 1000;
    ssize_t n = -1;
    int err = 0;
    do {
        int64_t left_ms = (binaric_deadline_left(deadline_ns) + 999999) / 1000000;
        if (left_ms == 0) { n = -1; err = ETIMEDOUT; break; }
        int64_t ms = prev_ms > 0 && prev_ms < left_ms ? prev_ms : left_ms;
        struct timeval tv;
        tv.tv_sec = (time_t)(ms / 1000);
        tv.tv_usec = (suseconds_t)((ms % 1000) * 1000);
        if (setsockopt(fd, SOL_SOCKET, opt, &tv, (socklen_t)sizeof(tv)) != 0) { n = -1; err = errno; break; }
        errno = 0;
        n = rbuf ? read(fd, rbuf, len) : write(fd, wbuf, len);
        err = errno;
    } while (n < 0 && err == EINTR);
    (void)setsockopt(fd, SOL_SOCKET, opt, &prev, prev_len);
    if (wbuf && n >= 0 && (size_t)n < len && binaric_deadline_left(deadline_ns) == 0) { n = -1; err = ETIMEDOUT; }
    errno = err;
    return n;
}

int64_t binaric_fs_list(int64_t rtok, const BinaricBytes *path, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = cap_err ? cap_err : 2; return rtok; }
    int err = 22;
    size_t plen = 0u;
    char *cpath = binaric_cstr_from_bytes(path, &plen, &err);
    if (!cpath) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = err; return rtok; }
    const char *rel = plen == 0u ? "." : cpath;
    int fd = binaric_open_beneath_cstr(dirfd, rel, (uint64_t)(O_RDONLY | O_DIRECTORY | O_NOFOLLOW), 0ULL, &err);
    free(cpath);
    if (fd < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = err; return rtok; }
    DIR *dir = fdopendir(fd);
    if (!dir) {
        int derr = errno ? errno : 5;
        close(fd);
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = derr;
        return rtok;
    }
    size_t count = 0u, cap = 0u;
    BinaricStrEntry *entries = NULL;
    int fail_err = 0;
    struct dirent *ent = NULL;
    while (errno = 0, (ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) { continue; }
        size_t nlen = strlen(ent->d_name);
        if (count == cap) {
            size_t ncap = cap == 0u ? 16u : cap * 2u;
            BinaricStrEntry *tmp = (BinaricStrEntry *)realloc(entries, ncap * sizeof(BinaricStrEntry));
            if (!tmp) { fail_err = 12; break; }
            entries = tmp; cap = ncap;
        }
        char *copy = (char *)malloc(nlen + 1u);
        if (!copy) { fail_err = 12; break; }
        memcpy(copy, ent->d_name, nlen + 1u);
        entries[count].ptr = copy;
        entries[count].len = nlen;
        count++;
    }
    if (fail_err == 0 && errno != 0) { fail_err = errno; }
    closedir(dir);
    const BinaricBytes *framed = NULL;
    if (fail_err == 0) {
        framed = binaric_encode_framed_entries(entries, count, &fail_err);
    }
    for (size_t i = 0u; i < count; i++) { free(entries[i].ptr); }
    free(entries);
    if (fail_err != 0 || !framed) {
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = fail_err ? fail_err : 5;
    } else {
        *out_ok = 1; *out_data = framed; *out_err = 0;
    }
    return rtok;
}

int64_t binaric_fs_remove(int64_t rtok, const BinaricBytes *path, int64_t *out_ok, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) { *out_ok = 0; *out_err = cap_err ? cap_err : 2; return rtok; }
    char *parent = NULL, *base = NULL;
    int err = 22;
    if (!binaric_split_rel(path, &parent, &base, &err)) { *out_ok = 0; *out_err = err; return rtok; }
    int pfd = binaric_open_beneath_cstr(dirfd, parent, (uint64_t)(O_PATH | O_DIRECTORY | O_NOFOLLOW), 0ULL, &err);
    free(parent);
    if (pfd < 0) { free(base); *out_ok = 0; *out_err = err; return rtok; }
    int tfd = binaric_open_beneath_cstr(pfd, base, (uint64_t)(O_PATH | O_NOFOLLOW), 0ULL, &err);
    if (tfd < 0) { close(pfd); free(base); *out_ok = 0; *out_err = err; return rtok; }
    struct stat st;
    int is_dir = (fstat(tfd, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
    close(tfd);
    errno = 0;
    int rc = unlinkat(pfd, base, is_dir ? AT_REMOVEDIR : 0);
    int uerr = errno ? errno : 5;
    close(pfd);
    free(base);
    if (rc == 0) { *out_ok = 1; *out_err = 0; } else { *out_ok = 0; *out_err = uerr; }
    return rtok;
}

int64_t binaric_fs_lock(int64_t ftok, int64_t mode, int64_t *out_ok, int64_t *out_err) {
    int fd = binaric_cap_get_fd(BINARIC_RES_FILE, ftok, NULL);
    *out_ok = 0;
    int op;
    switch (mode) {
        case 0: op = LOCK_UN; break;
        case 1: op = LOCK_SH; break;
        case 2: op = LOCK_EX; break;
        case 5: op = LOCK_SH | LOCK_NB; break;
        case 6: op = LOCK_EX | LOCK_NB; break;
        default: *out_err = 22; return ftok;
    }
    if (fd < 0) { *out_err = 9; return ftok; }
    int rc;
    do {
        errno = 0;
        rc = flock(fd, op);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0) {
        int err = errno ? errno : 5;
        *out_err = err == EWOULDBLOCK || err == EAGAIN ? 11 : (int64_t)err;
        return ftok;
    }
    *out_ok = 1; *out_err = 0;
    return ftok;
}

int64_t binaric_fs_sync_dir(int64_t rtok, const BinaricBytes *path, int64_t *out_ok, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    *out_ok = 0;
    if (dirfd < 0) { *out_err = cap_err ? cap_err : 2; return rtok; }
    int err = 22;
    size_t plen = 0u;
    char *cpath = binaric_cstr_from_bytes(path, &plen, &err);
    if (!cpath) { *out_err = err; return rtok; }
    /* No O_NOFOLLOW: with it a symlink would be ENOTDIR. The resolve flags refuse symlinks. */
    int fd = binaric_open_beneath_cstr(dirfd, plen == 0u ? "." : cpath, (uint64_t)(O_RDONLY | O_DIRECTORY), 0ULL, &err);
    free(cpath);
    if (fd < 0) { *out_err = err; return rtok; }
    errno = 0;
#ifdef _WIN32
    int rc = bw_fsync_dir(fd);
#else
    int rc = fsync(fd);
#endif
    err = rc == 0 ? 0 : (errno ? errno : 5);
    close(fd);
    *out_ok = rc == 0; *out_err = err;
    return rtok;
}

int64_t binaric_fs_rename(int64_t rtok, const BinaricBytes *from, const BinaricBytes *to, int64_t *out_ok, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) { *out_ok = 0; *out_err = cap_err ? cap_err : 2; return rtok; }
    char *pf = NULL, *bf = NULL, *pt = NULL, *bt = NULL;
    int err = 22;
    if (!binaric_split_rel(from, &pf, &bf, &err)) { *out_ok = 0; *out_err = err; return rtok; }
    if (!binaric_split_rel(to, &pt, &bt, &err)) { free(pf); free(bf); *out_ok = 0; *out_err = err; return rtok; }
    int from_pfd = binaric_open_beneath_cstr(dirfd, pf, (uint64_t)(O_PATH | O_DIRECTORY | O_NOFOLLOW), 0ULL, &err);
    free(pf);
    if (from_pfd < 0) { free(bf); free(pt); free(bt); *out_ok = 0; *out_err = err; return rtok; }
    int to_pfd = binaric_open_beneath_cstr(dirfd, pt, (uint64_t)(O_PATH | O_DIRECTORY | O_NOFOLLOW), 0ULL, &err);
    free(pt);
    if (to_pfd < 0) { close(from_pfd); free(bf); free(bt); *out_ok = 0; *out_err = err; return rtok; }
    int ffd = binaric_open_beneath_cstr(from_pfd, bf, (uint64_t)(O_PATH | O_NOFOLLOW), 0ULL, &err);
    if (ffd < 0) { close(from_pfd); close(to_pfd); free(bf); free(bt); *out_ok = 0; *out_err = err; return rtok; }
    close(ffd);
    int tfd = binaric_open_beneath_cstr(to_pfd, bt, (uint64_t)(O_PATH | O_NOFOLLOW), 0ULL, &err);
    if (tfd >= 0) { close(tfd); } else if (err != 2) { close(from_pfd); close(to_pfd); free(bf); free(bt); *out_ok = 0; *out_err = err; return rtok; }
    errno = 0;
    int rc = renameat(from_pfd, bf, to_pfd, bt);
    int rerr = errno ? errno : 5;
    close(from_pfd); close(to_pfd); free(bf); free(bt);
    if (rc == 0) { *out_ok = 1; *out_err = 0; } else { *out_ok = 0; *out_err = rerr; }
    return rtok;
}

int64_t binaric_fs_mkdir(int64_t rtok, const BinaricBytes *path, int64_t *out_ok, int64_t *out_err) {
    int cap_err = 0;
    int dirfd = binaric_cap_get_fd(BINARIC_RES_FS_ROOT, rtok, &cap_err);
    if (dirfd < 0) { *out_ok = 0; *out_err = cap_err ? cap_err : 2; return rtok; }
    char *parent = NULL, *base = NULL;
    int err = 22;
    if (!binaric_split_rel(path, &parent, &base, &err)) { *out_ok = 0; *out_err = err; return rtok; }
    int pfd = binaric_open_beneath_cstr(dirfd, parent, (uint64_t)(O_PATH | O_DIRECTORY | O_NOFOLLOW), 0ULL, &err);
    free(parent);
    if (pfd < 0) { free(base); *out_ok = 0; *out_err = err; return rtok; }
    errno = 0;
    int rc = mkdirat(pfd, base, 0755);
    int merr = errno ? errno : 5;
    close(pfd); free(base);
    if (rc == 0) { *out_ok = 1; *out_err = 0; } else { *out_ok = 0; *out_err = merr; }
    return rtok;
}

#define BINARIC_NET_HOST 0
#define BINARIC_NET_CIDR 1
#define BINARIC_NET_LAN 2

typedef struct {
    int kind; /* BINARIC_NET_* */
    int family;       /* cidr */
    uint8_t addr[16]; /* cidr, network order */
    int prefix;       /* cidr */
    char host[256];
    uint16_t port_lo;
    uint16_t port_hi;
} BinaricNetPolicy;

static int binaric_is_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static int binaric_parse_u16_strict(const char *s, size_t len, uint16_t *out) {
    while (len > 0u && binaric_is_space(*s)) { s++; len--; }
    while (len > 0u && binaric_is_space(s[len - 1u])) { len--; }
    if (len == 0u) { return 0; }
    uint32_t acc = 0u;
    for (size_t i = 0u; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') { return 0; }
        acc = acc * 10u + (uint32_t)(s[i] - '0');
        if (acc > 65535u) { return 0; }
    }
    *out = (uint16_t)acc;
    return 1;
}

static int binaric_prefix_eq(const uint8_t *a, const uint8_t *b, int prefix) {
    size_t whole = (size_t)(prefix / 8);
    int rest = prefix % 8;
    if (memcmp(a, b, whole) != 0) { return 0; }
    return rest == 0 || ((a[whole] ^ b[whole]) >> (8 - rest)) == 0;
}

/* The address is in the policy's range; mirrors NetPolicy::allows_ip. An IPv4-mapped IPv6
 * address counts as the IPv4 address it reaches. */
static int binaric_policy_allows_ip(const BinaricNetPolicy *pol, int family, const uint8_t *ip) {
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const struct { uint8_t net[2]; int prefix; } lan4[5] = {
        {{10, 0}, 8}, {{172, 16}, 12}, {{192, 168}, 16}, {{127, 0}, 8}, {{169, 254}, 16}
    };
    static const uint8_t loop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t ula6[1] = {0xfc};
    static const uint8_t link6[2] = {0xfe, 0x80};
    if (pol->kind == BINARIC_NET_HOST) { return 1; }
    if (family == AF_INET6 && memcmp(ip, mapped, sizeof(mapped)) == 0) { family = AF_INET; ip += 12; }
    if (pol->kind == BINARIC_NET_CIDR) { return family == pol->family && binaric_prefix_eq(ip, pol->addr, pol->prefix); }
    if (family == AF_INET) {
        for (size_t i = 0u; i < 5u; i++) {
            if (binaric_prefix_eq(ip, lan4[i].net, lan4[i].prefix)) { return 1; }
        }
        return 0;
    }
    return family == AF_INET6 && (memcmp(ip, loop6, 16u) == 0 || binaric_prefix_eq(ip, ula6, 7) || binaric_prefix_eq(ip, link6, 10));
}

static int binaric_policy_allows_sockaddr(const BinaricNetPolicy *pol, const struct sockaddr *sa) {
    if (!pol || pol->kind == BINARIC_NET_HOST) { return 1; }
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in a;
        memcpy(&a, sa, sizeof(a));
        return binaric_policy_allows_ip(pol, AF_INET, (const uint8_t *)&a.sin_addr);
    }
    if (sa->sa_family == AF_INET6) {
        struct sockaddr_in6 a;
        memcpy(&a, sa, sizeof(a));
        return binaric_policy_allows_ip(pol, AF_INET6, (const uint8_t *)&a.sin6_addr);
    }
    return 0;
}

/* Mirrors NetPolicy::allows: an address range admits only an IP literal. */
static int binaric_policy_allows(const BinaricNetPolicy *pol, const char *host, int64_t port) {
    if (port < (int64_t)pol->port_lo || port > (int64_t)pol->port_hi) { return 0; }
    if (pol->kind == BINARIC_NET_HOST) { return strcmp(pol->host, host) == 0; }
    uint8_t ip[16];
    if (inet_pton(AF_INET, host, ip) == 1) { return binaric_policy_allows_ip(pol, AF_INET, ip); }
    if (inet_pton(AF_INET6, host, ip) == 1) { return binaric_policy_allows_ip(pol, AF_INET6, ip); }
    return 0;
}

static int binaric_parse_cidr(const char *s, size_t len, BinaricNetPolicy *pol) {
    const char *slash = (const char *)memchr(s, '/', len);
    char ip[64];
    if (!slash) { return 0; }
    size_t ip_len = (size_t)(slash - s);
    size_t digits = len - ip_len - 1u;
    if (ip_len == 0u || ip_len >= sizeof(ip) || digits == 0u) { return 0; }
    memcpy(ip, s, ip_len);
    ip[ip_len] = '\0';
    if (inet_pton(AF_INET, ip, pol->addr) == 1) { pol->family = AF_INET; }
    else if (inet_pton(AF_INET6, ip, pol->addr) == 1) { pol->family = AF_INET6; }
    else { return 0; }
    int prefix = 0;
    for (size_t i = 1u; i <= digits; i++) {
        if (slash[i] < '0' || slash[i] > '9') { return 0; }
        prefix = prefix * 10 + (slash[i] - '0');
        if (prefix > (pol->family == AF_INET ? 32 : 128)) { return 0; }
    }
    pol->prefix = prefix;
    pol->kind = BINARIC_NET_CIDR;
    return 1;
}

static BinaricNetPolicy *binaric_parse_net_policy(const BinaricBytes *raw, int *out_err) {
    size_t len = 0u;
    char *s = binaric_cstr_from_bytes(raw, &len, out_err);
    if (!s) { return NULL; }
    const char *p = s;
    while (len > 0u && binaric_is_space(*p)) { p++; len--; }
    while (len > 0u && binaric_is_space(p[len - 1u])) { len--; }
    if (len == 0u) { free(s); *out_err = 22; return NULL; }
    BinaricNetPolicy *pol = (BinaricNetPolicy *)calloc(1u, sizeof(BinaricNetPolicy));
    if (!pol) { free(s); *out_err = 12; return NULL; }
    int has_target = 0, has_ports = 0;
    size_t pos = 0u;
    while (pos <= len) {
        size_t semi = pos;
        while (semi < len && p[semi] != ';') { semi++; }
        const char *c = p + pos;
        size_t clen = semi - pos;
        while (clen > 0u && binaric_is_space(*c)) { c++; clen--; }
        while (clen > 0u && binaric_is_space(c[clen - 1u])) { clen--; }
        if (clen == 0u) { free(pol); free(s); *out_err = 22; return NULL; }
        if (clen >= 5u && memcmp(c, "host:", 5u) == 0) {
            const char *h = c + 5u; size_t hlen = clen - 5u;
            while (hlen > 0u && binaric_is_space(*h)) { h++; hlen--; }
            while (hlen > 0u && binaric_is_space(h[hlen - 1u])) { hlen--; }
            if (hlen == 0u || has_target || hlen >= sizeof(pol->host)) { free(pol); free(s); *out_err = 22; return NULL; }
            memcpy(pol->host, h, hlen); pol->host[hlen] = '\0'; has_target = 1;
        } else if (clen >= 5u && memcmp(c, "cidr:", 5u) == 0) {
            const char *n = c + 5u; size_t nlen = clen - 5u;
            while (nlen > 0u && binaric_is_space(*n)) { n++; nlen--; }
            if (has_target || !binaric_parse_cidr(n, nlen, pol)) { free(pol); free(s); *out_err = 22; return NULL; }
            has_target = 1;
        } else if (clen == 3u && memcmp(c, "lan", 3u) == 0) {
            if (has_target) { free(pol); free(s); *out_err = 22; return NULL; }
            pol->kind = BINARIC_NET_LAN; has_target = 1;
        } else if (clen >= 5u && memcmp(c, "port:", 5u) == 0) {
            if (has_ports) { free(pol); free(s); *out_err = 22; return NULL; }
            uint16_t port = 0u;
            if (!binaric_parse_u16_strict(c + 5u, clen - 5u, &port) || port == 0u) { free(pol); free(s); *out_err = 22; return NULL; }
            pol->port_lo = port; pol->port_hi = port; has_ports = 1;
        } else if (clen >= 6u && memcmp(c, "ports:", 6u) == 0) {
            if (has_ports) { free(pol); free(s); *out_err = 22; return NULL; }
            const char *r = c + 6u; size_t rlen = clen - 6u;
            while (rlen > 0u && binaric_is_space(*r)) { r++; rlen--; }
            while (rlen > 0u && binaric_is_space(r[rlen - 1u])) { rlen--; }
            const char *dash = (const char *)memchr(r, '-', rlen);
            if (!dash) { free(pol); free(s); *out_err = 22; return NULL; }
            size_t lo_len = (size_t)(dash - r);
            size_t hi_len = rlen - lo_len - 1u;
            uint16_t lo = 0u, hi = 0u;
            if (!binaric_parse_u16_strict(r, lo_len, &lo) || !binaric_parse_u16_strict(dash + 1u, hi_len, &hi) || lo == 0u || lo > hi) {
                free(pol); free(s); *out_err = 22; return NULL;
            }
            pol->port_lo = lo; pol->port_hi = hi; has_ports = 1;
        } else {
            free(pol); free(s); *out_err = 22; return NULL;
        }
        if (semi == len) { break; }
        pos = semi + 1u;
    }
    free(s);
    if (!has_target) { free(pol); *out_err = 22; return NULL; }
    if (!has_ports) { pol->port_lo = 1u; pol->port_hi = 65535u; }
    return pol;
}

#ifndef _WIN32 /* bw_connect_timeout in llvm_shim_win.h */
/* connect(2) that gives up after left_ns with ETIMEDOUT; the socket is blocking again after. */
static int binaric_connect_timeout(int s, const struct sockaddr *addr, socklen_t len, int64_t left_ns) {
    int64_t deadline_ns = binaric_deadline_now() + left_ns;
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0 || fcntl(s, F_SETFL, flags | O_NONBLOCK) != 0) { return -1; }
    if (connect(s, addr, len) != 0) {
        if (errno != EINPROGRESS && errno != EINTR) { return -1; }
        struct pollfd p;
        p.fd = s;
        p.events = POLLOUT;
        int ready;
        do {
            p.revents = 0;
            ready = poll(&p, 1, (int)((binaric_deadline_left(deadline_ns) + 999999) / 1000000));
        } while (ready < 0 && errno == EINTR);
        if (ready < 0) { return -1; }
        if (ready == 0) { errno = ETIMEDOUT; return -1; }
        int err = 0;
        socklen_t err_len = (socklen_t)sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &err_len) != 0) { return -1; }
        if (err != 0) { errno = err; return -1; }
    }
    return fcntl(s, F_SETFL, flags);
}
#endif

/* Tries each of host's addresses that `pol` (if any) covers. deadline_ns: 0 for no limit. */
static int binaric_tcp_connect_by(const char *host, int64_t port, const BinaricNetPolicy *pol, int64_t deadline_ns, int *out_err) {
    if (!host || host[0] == '\0' || port < 1 || port > 65535) { *out_err = 22; return -1; }
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%" PRId64, port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(host, port_buf, &hints, &res);
    if (gai != 0 || !res) { *out_err = (gai == EAI_SYSTEM && errno) ? errno : 2; return -1; }
    int last_err = 111;
    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        if (!binaric_policy_allows_sockaddr(pol, rp->ai_addr)) { last_err = 13; continue; }
        int64_t left_ns = binaric_deadline_left(deadline_ns);
        if (left_ns == 0) { last_err = 110; break; }
        int s = socket(rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
        if (s < 0) { last_err = errno ? errno : 5; continue; }
        errno = 0;
        int rc = left_ns < 0 ? connect(s, rp->ai_addr, rp->ai_addrlen)
                             : binaric_connect_timeout(s, rp->ai_addr, (socklen_t)rp->ai_addrlen, left_ns);
        if (rc == 0) {
            int one = 1;
            (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
            fd = s;
            break;
        }
        last_err = errno == ETIMEDOUT ? 110 : errno ? errno : 111;
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0) { *out_err = last_err; return -1; }
    return fd;
}

/* The argument checks of the timed connects: a C string, or NULL and *out_err. */
static char *binaric_timed_connect_host(const BinaricBytes *host, int64_t port, int64_t timeout_ms, int *out_err) {
    *out_err = 22;
    if (port < 1 || port > 65535 || timeout_ms < 1 || timeout_ms > 60000) { return NULL; }
    size_t len = 0u;
    char *chost = binaric_cstr_from_bytes(host, &len, out_err);
    if (chost && len == 0u) { free(chost); *out_err = 22; return NULL; }
    return chost;
}

int64_t binaric_net_resolve(int64_t dtok, const BinaricBytes *name, int64_t *out_ok, const BinaricBytes **out_addrs, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_DNS, dtok);
    int err = 22;
    size_t nlen = 0u;
    char *cname = binaric_cstr_from_bytes(name, &nlen, &err);
    if (!cname) { *out_ok = 0; *out_addrs = &g_empty_bytes; *out_err = err; return dtok; }
    if (nlen == 0u) { free(cname); *out_ok = 0; *out_addrs = &g_empty_bytes; *out_err = 22; return dtok; }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(cname, NULL, &hints, &res);
    free(cname);
    if (gai != 0) { *out_ok = 0; *out_addrs = &g_empty_bytes; *out_err = (gai == EAI_SYSTEM && errno) ? errno : 2; return dtok; }
    size_t count = 0u, cap = 0u;
    BinaricStrEntry *entries = NULL;
    int fail_err = 0;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        char ip[NI_MAXHOST];
        if (getnameinfo(rp->ai_addr, rp->ai_addrlen, ip, sizeof(ip), NULL, 0, NI_NUMERICHOST) != 0) { continue; }
        size_t iplen = strlen(ip);
        int dup = 0;
        for (size_t k = 0u; k < count; k++) {
            if (entries[k].len == iplen && memcmp(entries[k].ptr, ip, iplen) == 0) { dup = 1; break; }
        }
        if (dup) { continue; }
        if (count == cap) {
            size_t ncap = cap == 0u ? 8u : cap * 2u;
            BinaricStrEntry *tmp = (BinaricStrEntry *)realloc(entries, ncap * sizeof(BinaricStrEntry));
            if (!tmp) { fail_err = 12; break; }
            entries = tmp; cap = ncap;
        }
        char *copy = (char *)malloc(iplen + 1u);
        if (!copy) { fail_err = 12; break; }
        memcpy(copy, ip, iplen + 1u);
        entries[count].ptr = copy; entries[count].len = iplen; count++;
    }
    freeaddrinfo(res);
    const BinaricBytes *framed = NULL;
    if (fail_err == 0) { framed = binaric_encode_framed_entries(entries, count, &fail_err); }
    for (size_t i = 0u; i < count; i++) { free(entries[i].ptr); }
    free(entries);
    if (fail_err != 0 || !framed) { *out_ok = 0; *out_addrs = &g_empty_bytes; *out_err = fail_err ? fail_err : 5; }
    else { *out_ok = 1; *out_addrs = framed; *out_err = 0; }
    return dtok;
}

int64_t binaric_net_connect(int64_t ntok, const BinaricBytes *host, int64_t port, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_NET, ntok);
    int err = 22;
    char *chost = binaric_cstr_from_bytes(host, NULL, &err);
    if (!chost) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return ntok; }
    int fd = binaric_tcp_connect_by(chost, port, NULL, 0, &err);
    free(chost);
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return ntok; }
    int64_t ctok = binaric_cap_mint_derived(BINARIC_RES_CONN, fd, NULL);
    if (ctok < 0) { close(fd); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ntok; }
    *out_sum = binaric_make_mint_sum(1, ctok, 0, 0, 0);
    return ntok;
}

int64_t binaric_net_connect_timeout(int64_t ntok, const BinaricBytes *host, int64_t port, int64_t timeout_ms, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_NET, ntok);
    int err = 22;
    char *chost = binaric_timed_connect_host(host, port, timeout_ms, &err);
    int64_t deadline_ns = binaric_deadline_now() + timeout_ms * 1000000;
    if (!chost) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return ntok; }
    int fd = binaric_tcp_connect_by(chost, port, NULL, deadline_ns, &err);
    free(chost);
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return ntok; }
    int64_t ctok = binaric_cap_mint_derived(BINARIC_RES_CONN, fd, NULL);
    if (ctok < 0) { close(fd); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ntok; }
    *out_sum = binaric_make_mint_sum(1, ctok, 0, 0, 0);
    return ntok;
}

int64_t binaric_net_listen(int64_t ntok, const BinaricBytes *host, int64_t port, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_NET, ntok);
    if (port < 0 || port > 65535) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22); return ntok; }
    int err = 22;
    size_t hlen = 0u;
    char *chost = binaric_cstr_from_bytes(host, &hlen, &err);
    if (!chost) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return ntok; }
    if (hlen == 0u) { free(chost); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22); return ntok; }
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%" PRId64, port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(chost, port_buf, &hints, &res);
    free(chost);
    if (gai != 0 || !res) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (gai == EAI_SYSTEM && errno) ? errno : 22); return ntok; }
    int fd = -1, last_err = 98;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int s = socket(rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
        if (s < 0) { last_err = errno ? errno : 5; continue; }
        int yes = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, (socklen_t)sizeof(yes));
        if (bind(s, rp->ai_addr, rp->ai_addrlen) == 0 && listen(s, 128) == 0) { fd = s; break; }
        last_err = errno ? errno : 98;
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, last_err); return ntok; }
    int64_t bound_port = port;
    struct sockaddr_storage ss; socklen_t sslen = (socklen_t)sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sslen) == 0) {
        char pbuf[16];
        if (getnameinfo((struct sockaddr *)&ss, sslen, NULL, 0, pbuf, sizeof(pbuf), NI_NUMERICSERV) == 0) {
            bound_port = (int64_t)strtoll(pbuf, NULL, 10);
        }
    }
    int64_t ltok = binaric_cap_mint_derived(BINARIC_RES_LISTENER, fd, NULL);
    if (ltok < 0) { close(fd); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ntok; }
    *out_sum = binaric_make_mint_sum(1, ltok, 1, bound_port, 0);
    return ntok;
}

int64_t binaric_net_accept(int64_t ltok, const BinaricSum **out_sum) {
    int lfd = binaric_cap_get_fd(BINARIC_RES_LISTENER, ltok, NULL);
    if (lfd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9); return ltok; }
    errno = 0;
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)(errno ? errno : 5)); return ltok; }
    fcntl(cfd, F_SETFD, FD_CLOEXEC);
    {
        int one = 1;
        (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    }
    int64_t ctok = binaric_cap_mint_derived(BINARIC_RES_CONN, cfd, NULL);
    if (ctok < 0) { close(cfd); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ltok; }
    *out_sum = binaric_make_mint_sum(1, ctok, 0, 0, 0);
    return ltok;
}

int64_t binaric_net_restrict(int64_t ntok, const BinaricBytes *policy, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_NET, ntok);
    int err = 22;
    BinaricNetPolicy *pol = binaric_parse_net_policy(policy, &err);
    if (!pol) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return ntok; }
    int64_t stok = binaric_cap_mint_derived(BINARIC_RES_NET_SCOPED, -1, pol);
    if (stok < 0) { free(pol); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ntok; }
    *out_sum = binaric_make_mint_sum(1, stok, 0, 0, 0);
    return ntok;
}

static int64_t binaric_scoped_connect_by(int64_t stok, const BinaricBytes *host, int64_t port, int timed, int64_t timeout_ms, const BinaricSum **out_sum) {
    BinaricNetPolicy pol_copy;
    int has_pol = 0;
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(BINARIC_RES_NET_SCOPED, stok);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation(BINARIC_RES_NET_SCOPED, stok);
    }
    if (g_caps[idx].policy) {
        memcpy(&pol_copy, g_caps[idx].policy, sizeof(pol_copy));
        has_pol = 1;
    }
    pthread_mutex_unlock(&g_cap_mu);
    int err = 22;
    char *chost = timed ? binaric_timed_connect_host(host, port, timeout_ms, &err) : binaric_cstr_from_bytes(host, NULL, &err);
    int64_t deadline_ns = timed ? binaric_deadline_now() + timeout_ms * 1000000 : 0;
    if (!chost) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return stok; }
    if (!has_pol || !binaric_policy_allows(&pol_copy, chost, port)) {
        free(chost);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 13);
        return stok;
    }
    int fd = binaric_tcp_connect_by(chost, port, &pol_copy, deadline_ns, &err);
    free(chost);
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, err); return stok; }
    int64_t ctok = binaric_cap_mint_derived(BINARIC_RES_CONN, fd, NULL);
    if (ctok < 0) { close(fd); *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return stok; }
    *out_sum = binaric_make_mint_sum(1, ctok, 0, 0, 0);
    return stok;
}

int64_t binaric_net_scoped_connect(int64_t stok, const BinaricBytes *host, int64_t port, const BinaricSum **out_sum) {
    return binaric_scoped_connect_by(stok, host, port, 0, 0, out_sum);
}

int64_t binaric_net_scoped_connect_timeout(int64_t stok, const BinaricBytes *host, int64_t port, int64_t timeout_ms, const BinaricSum **out_sum) {
    return binaric_scoped_connect_by(stok, host, port, 1, timeout_ms, out_sum);
}

int64_t binaric_conn_read(int64_t ctok, int64_t max_len, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    int busy = 0;
    int fd = binaric_cap_get_conn_fd(ctok, &busy);
    if (max_len < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 22; return ctok; }
    if (busy) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 16; return ctok; }
    if (fd < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 9; return ctok; }
    size_t cap = (uint64_t)max_len > (uint64_t)(16u * 1024u * 1024u) ? (16u * 1024u * 1024u) : (size_t)max_len;
    if (cap == 0u && binaric_deadline_left(binaric_conn_deadline(ctok)) != 0) { *out_ok = 1; *out_data = &g_empty_bytes; *out_err = 0; return ctok; }
    uint8_t *buf = (uint8_t *)malloc(cap ? cap : 1u);
    if (!buf) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 12; return ctok; }
    ssize_t n = binaric_conn_io(ctok, fd, buf, NULL, cap);
    if (n < 0) { int err = binaric_conn_io_errno(errno); free(buf); *out_ok = 0; *out_data = &g_empty_bytes; *out_err = err; return ctok; }
    const BinaricBytes *res = binaric_bytes_alloc_copy(buf, (size_t)n);
    free(buf);
    if (!res) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 12; return ctok; }
    *out_ok = 1; *out_data = res; *out_err = 0;
    return ctok;
}

int64_t binaric_conn_write(int64_t ctok, const BinaricBytes *data, int64_t *out_ok, int64_t *out_val) {
    int busy = 0;
    int fd = binaric_cap_get_conn_fd(ctok, &busy);
    if (busy) { *out_ok = 0; *out_val = 16; return ctok; }
    const BinaricBytes *b = data ? data : &g_empty_bytes;
    if (b->len < 0) { *out_ok = 0; *out_val = 22; return ctok; }
    if (fd < 0) { *out_ok = 0; *out_val = 9; return ctok; }
    const void *ptr = (b->len > 0 && b->data) ? (const void *)b->data : (const void *)g_empty_byte;
    ssize_t n = binaric_conn_io(ctok, fd, NULL, ptr, (size_t)b->len);
    if (n < 0) { *out_ok = 0; *out_val = (int64_t)binaric_conn_io_errno(errno); return ctok; }
    *out_ok = 1; *out_val = (int64_t)n;
    return ctok;
}

static int binaric_bind_udp_socket(const char *host, int64_t port, int *out_err) {
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%" PRId64, port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    int gai = getaddrinfo(host, port_buf, &hints, &res);
    if (gai != 0 || !res) { *out_err = (gai == EAI_SYSTEM && errno) ? errno : 22; return -1; }
    int fd = -1, last_err = 98;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int s = socket(rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
        if (s < 0) { last_err = errno ? errno : 5; continue; }
        if (bind(s, rp->ai_addr, rp->ai_addrlen) == 0) { fd = s; break; }
        last_err = errno ? errno : 98;
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0) { *out_err = last_err; return -1; }
    return fd;
}

static int binaric_cap_get_or_set_udp_fd(int64_t ntok, int new_fd) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(BINARIC_RES_NET, ntok);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        if (new_fd >= 0) { close(new_fd); }
        binaric_cap_abort_violation(BINARIC_RES_NET, ntok);
    }
    if (g_caps[idx].udp_fd < 0 && new_fd >= 0) {
        g_caps[idx].udp_fd = new_fd;
    } else if (new_fd >= 0) {
        close(new_fd);
    }
    int fd = g_caps[idx].udp_fd;
    pthread_mutex_unlock(&g_cap_mu);
    return fd;
}

int64_t binaric_udp_send(int64_t ntok, const BinaricBytes *host, int64_t port, const BinaricBytes *data, int64_t *out_ok, int64_t *out_val) {
    binaric_cap_require(BINARIC_RES_NET, ntok);
    const BinaricBytes *d = data ? data : &g_empty_bytes;
    if (port < 1 || port > 65535 || d->len < 0) { *out_ok = 0; *out_val = 22; return ntok; }
    int err = 22;
    size_t hlen = 0u;
    char *chost = binaric_cstr_from_bytes(host, &hlen, &err);
    if (!chost) { *out_ok = 0; *out_val = err; return ntok; }
    if (hlen == 0u) { free(chost); *out_ok = 0; *out_val = 22; return ntok; }
    char port_buf[16]; snprintf(port_buf, sizeof(port_buf), "%" PRId64, port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    int gai = getaddrinfo(chost, port_buf, &hints, &res);
    int has_colon = strchr(chost, ':') != NULL;
    free(chost);
    if (gai != 0 || !res) { *out_ok = 0; *out_val = (gai == EAI_SYSTEM && errno) ? errno : 22; return ntok; }
    int ufd = binaric_cap_get_or_set_udp_fd(ntok, -1);
    if (ufd < 0) {
        const char *bind_ip = has_colon ? "::" : "0.0.0.0";
        int fresh = binaric_bind_udp_socket(bind_ip, 0, &err);
        if (fresh < 0) { freeaddrinfo(res); *out_ok = 0; *out_val = err; return ntok; }
        ufd = binaric_cap_get_or_set_udp_fd(ntok, fresh);
    }
    const void *ptr = (d->len > 0 && d->data) ? (const void *)d->data : (const void *)g_empty_byte;
    errno = 0;
    ssize_t sent = sendto(ufd, ptr, (size_t)d->len, 0, res->ai_addr, res->ai_addrlen);
    int serr = errno ? errno : 5;
    freeaddrinfo(res);
    if (sent < 0) { *out_ok = 0; *out_val = serr; } else { *out_ok = 1; *out_val = (int64_t)sent; }
    return ntok;
}

int64_t binaric_udp_recv(int64_t ntok, const BinaricBytes *bind_host, int64_t bind_port, int64_t max_len, int64_t timeout_ms, int64_t *out_ok, const BinaricBytes **out_data, const BinaricBytes **out_peer, int64_t *out_port, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_NET, ntok);
    if (bind_port < 0 || bind_port > 65535 || max_len < 0) {
        *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = 22; return ntok;
    }
    int err = 22;
    size_t hlen = 0u;
    char *chost = binaric_cstr_from_bytes(bind_host, &hlen, &err);
    if (!chost) { *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = err; return ntok; }
    int sock = -1, owned = 0;
    if (bind_port == 0) {
        int existing = binaric_cap_get_or_set_udp_fd(ntok, -1);
        if (existing >= 0) { sock = existing; free(chost); }
        else {
            if (hlen == 0u) { free(chost); *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = 22; return ntok; }
            int fresh = binaric_bind_udp_socket(chost, 0, &err);
            free(chost);
            if (fresh < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = err; return ntok; }
            sock = binaric_cap_get_or_set_udp_fd(ntok, fresh);
        }
    } else {
        if (hlen == 0u) { free(chost); *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = 22; return ntok; }
        sock = binaric_bind_udp_socket(chost, bind_port, &err);
        free(chost);
        if (sock < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = err; return ntok; }
        owned = 1;
    }
    int rflags = 0;
    if (timeout_ms == 0) { rflags = MSG_DONTWAIT; }
    else if (timeout_ms > 0) {
        struct timeval tv; tv.tv_sec = (time_t)(timeout_ms / 1000); tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    } else {
        struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    }
    size_t cap = (uint64_t)max_len > 65536u ? 65536u : (size_t)max_len;
    uint8_t *buf = (uint8_t *)malloc(cap > 0u ? cap : 1u);
    if (!buf) { if (owned) { close(sock); } *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = 12; return ntok; }
    struct sockaddr_storage ss; socklen_t sslen = (socklen_t)sizeof(ss);
    errno = 0;
    ssize_t n = recvfrom(sock, buf, cap, rflags, (struct sockaddr *)&ss, &sslen);
    int rerr = errno ? errno : 5;
    if (owned) { close(sock); }
    if (n < 0) {
        free(buf);
        *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = rerr;
        return ntok;
    }
    char pip[NI_MAXHOST]; char pport[16];
    if (getnameinfo((struct sockaddr *)&ss, sslen, pip, sizeof(pip), pport, sizeof(pport), NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        free(buf); *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = 5; return ntok;
    }
    const BinaricBytes *dres = binaric_bytes_alloc_copy(buf, (size_t)n);
    free(buf);
    const BinaricBytes *pres = binaric_bytes_alloc_copy(pip, strlen(pip));
    if (!dres || !pres) { *out_ok = 0; *out_data = &g_empty_bytes; *out_peer = &g_empty_bytes; *out_port = 0; *out_err = 12; return ntok; }
    *out_ok = 1; *out_data = dres; *out_peer = pres; *out_port = (int64_t)strtoll(pport, NULL, 10); *out_err = 0;
    return ntok;
}

int64_t binaric_chan_new(int64_t stok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_SCHED, stok);
    BinaricChan *ch = (BinaricChan *)calloc(1u, sizeof(BinaricChan));
    if (!ch) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return stok;
    }
    pthread_mutex_init(&ch->mu, NULL);
    pthread_cond_init(&ch->cv, NULL);
    pthread_cond_init(&ch->send_cv, NULL);
    ch->refs = 2;
    ch->live_tx = 1u;
    ch->live_rx = 1u;
    pthread_mutex_lock(&g_sched.mu);
    ch->id = g_sched.next_chan_id++;
    ch->max_msgs = g_sched.chan_max_msgs;
    ch->max_bytes = g_sched.chan_max_bytes;
    pthread_mutex_unlock(&g_sched.mu);
    int64_t tx_tok = binaric_cap_mint_derived_ext(BINARIC_RES_TX, -1, NULL, ch);
    if (tx_tok < 0) {
        binaric_chan_unref(ch);
        binaric_chan_unref(ch);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return stok;
    }
    int64_t rx_tok = binaric_cap_mint_derived_ext(BINARIC_RES_RX, -1, NULL, ch);
    if (rx_tok < 0) {
        binaric_cap_release_slot(BINARIC_RES_TX, tx_tok);
        binaric_chan_unref(ch);
        binaric_chan_unref(ch);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return stok;
    }
    *out_sum = binaric_make_mint_sum(1, tx_tok, 1, rx_tok, 0);
    return stok;
}

int64_t binaric_tx_dup(int64_t tx_tok, const BinaricSum **out_sum) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_TX, tx_tok);
    if (!ch) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9);
        return tx_tok;
    }
    pthread_mutex_lock(&ch->mu);
    ch->live_tx++;
    pthread_mutex_unlock(&ch->mu);
    int64_t new_tok = binaric_cap_mint_derived_ext(BINARIC_RES_TX, -1, NULL, ch);
    if (new_tok < 0) {
        binaric_chan_close_tx(ch);
        binaric_chan_unref(ch);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return tx_tok;
    }
    *out_sum = binaric_make_mint_sum(1, new_tok, 0, 0, 0);
    return tx_tok;
}

int64_t binaric_rx_dup(int64_t rx_tok, const BinaricSum **out_sum) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_RX, rx_tok);
    if (!ch) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9);
        return rx_tok;
    }
    pthread_mutex_lock(&ch->mu);
    ch->live_rx++;
    pthread_mutex_unlock(&ch->mu);
    int64_t new_tok = binaric_cap_mint_derived_ext(BINARIC_RES_RX, -1, NULL, ch);
    if (new_tok < 0) {
        binaric_chan_close_rx(ch);
        binaric_chan_unref(ch);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return rx_tok;
    }
    *out_sum = binaric_make_mint_sum(1, new_tok, 0, 0, 0);
    return rx_tok;
}

int64_t binaric_chan_send(int64_t tx_tok, const BinaricBytes *msg, int64_t *out_ok, int64_t *out_err) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_TX, tx_tok);
    if (!ch) { *out_ok = 0; *out_err = 9; return tx_tok; }
    if (msg && msg->len < 0) {
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 22; return tx_tok;
    }
    size_t len = (msg && msg->len > 0 && msg->data) ? (size_t)msg->len : 0u;
    pthread_mutex_lock(&ch->mu);
    if (ch->live_rx == 0u) {
        pthread_mutex_unlock(&ch->mu);
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 32; return tx_tok;
    }
    if (ch->q_len >= ch->max_msgs || len > ch->max_bytes || ch->q_bytes > ch->max_bytes - len) {
        pthread_mutex_unlock(&ch->mu);
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 105; return tx_tok;
    }
    BinaricChanMsg *node = (BinaricChanMsg *)malloc(sizeof(BinaricChanMsg));
    uint8_t *buf = len > 0u ? (uint8_t *)malloc(len) : NULL;
    if (!node || (len > 0u && !buf)) {
        free(buf); free(node);
        pthread_mutex_unlock(&ch->mu);
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 12; return tx_tok;
    }
    if (len > 0u) { memcpy(buf, msg->data, len); }
    node->next = NULL;
    node->data = buf;
    node->len = len;
    node->is_typed = 0;
    node->val = 0;
    node->msg_arena.head = NULL;
    node->msg_arena.min_cap = 0u;
    if (ch->tail) { ch->tail->next = node; } else { ch->head = node; }
    ch->tail = node;
    ch->q_len++;
    ch->q_bytes += len;
    binaric_chan_wake_one_locked(ch);
    pthread_mutex_unlock(&ch->mu);
    binaric_chan_unref(ch);
    *out_ok = 1; *out_err = 0;
    return tx_tok;
}

/* Takes the oldest message, leaving the caller to free it. Caller holds ch->mu. */
static BinaricChanMsg *binaric_chan_pop_locked(BinaricChan *ch) {
    BinaricChanMsg *node = ch->head;
    if (!node) { return NULL; }
    ch->head = node->next;
    if (!ch->head) { ch->tail = NULL; }
    ch->q_len--;
    ch->q_bytes -= node->len;
    return node;
}

/* Hands a popped message to the program and frees it. */
static void binaric_chan_give(BinaricChanMsg *node, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    const BinaricBytes *res = binaric_bytes_alloc_copy(node->data, node->len);
    free(node->data);
    free(node);
    if (!res) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 12; return; }
    *out_ok = 1; *out_data = res; *out_err = 0;
}

/* v0.27: never waits. The caller stays runnable, so the scheduler state is not involved. */
int64_t binaric_chan_try_recv(int64_t rx_tok, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_RX, rx_tok);
    if (!ch) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 9; return rx_tok; }
    pthread_mutex_lock(&ch->mu);
    BinaricChanMsg *node = binaric_chan_pop_locked(ch);
    size_t live_tx = ch->live_tx;
    if (node) { binaric_chan_wake_senders_locked(ch); }
    pthread_mutex_unlock(&ch->mu);
    binaric_chan_unref(ch);
    if (node) { binaric_chan_give(node, out_ok, out_data, out_err); return rx_tok; }
    *out_ok = 0; *out_data = &g_empty_bytes; *out_err = live_tx == 0u ? 32 : 11;
    return rx_tok;
}

int64_t binaric_chan_recv(int64_t rx_tok, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_RX, rx_tok);
    if (!ch) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 9; return rx_tok; }
    pthread_mutex_lock(&ch->mu);
    for (;;) {
        BinaricChanMsg *node = binaric_chan_pop_locked(ch);
        if (node) {
            binaric_chan_wake_senders_locked(ch);
            pthread_mutex_unlock(&ch->mu);
            binaric_chan_unref(ch);
            binaric_chan_give(node, out_ok, out_data, out_err);
            return rx_tok;
        }
        if (ch->live_tx == 0u) {
            pthread_mutex_unlock(&ch->mu);
            binaric_chan_unref(ch);
            *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 32;
            return rx_tok;
        }
        pthread_mutex_lock(&g_sched.mu);
        if (g_sched.runnable > 0u) { g_sched.runnable--; }
        binaric_sched_vec_add(&g_sched.blocked, BINARIC_RECV_KEY(ch->id), ch, 1u);
        BinaricChan **rel = NULL;
        size_t rel_n = binaric_sched_declare_locked(&rel);
        if (rel_n > 0u) {
            (void)binaric_sched_vec_consume(&g_sched.released, BINARIC_RECV_KEY(ch->id));
            pthread_mutex_unlock(&g_sched.mu);
            pthread_mutex_unlock(&ch->mu);
            binaric_sched_notify_released(rel, rel_n);
            binaric_chan_unref(ch);
            *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 35;
            return rx_tok;
        }
        pthread_mutex_unlock(&g_sched.mu);
        ch->waiting++;
        for (;;) {
            pthread_cond_wait(&ch->cv, &ch->mu);
            ch->waiting--;
            pthread_mutex_lock(&g_sched.mu);
            if (binaric_sched_vec_consume(&g_sched.released, BINARIC_RECV_KEY(ch->id))) {
                pthread_mutex_unlock(&g_sched.mu);
                pthread_mutex_unlock(&ch->mu);
                binaric_chan_unref(ch);
                *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 35;
                return rx_tok;
            }
            if (binaric_sched_vec_consume(&g_sched.woken, BINARIC_RECV_KEY(ch->id))) {
                pthread_mutex_unlock(&g_sched.mu);
                break;
            }
            pthread_mutex_unlock(&g_sched.mu);
            ch->waiting++;
        }
    }
}

typedef struct {
    int64_t res;
    int64_t tok;
} BinaricReclaimItem;

struct BinaricReclaimList {
    BinaricReclaimItem *items;
    size_t len;
    size_t cap;
};

void binaric_reclaim_push(BinaricReclaimList *list, int64_t res, int64_t tok) {
    if (!list) { return; }
    if (list->len == list->cap) {
        size_t ncap = list->cap == 0u ? 8u : list->cap * 2u;
        BinaricReclaimItem *ni = (BinaricReclaimItem *)realloc(list->items, ncap * sizeof(BinaricReclaimItem));
        if (!ni) { return; }
        list->items = ni;
        list->cap = ncap;
    }
    list->items[list->len].res = res;
    list->items[list->len].tok = tok;
    list->len++;
}

static void binaric_chan_drop_val(BinaricChan *ch, uint64_t val) {
    if (!ch || !ch->drop_fn) { return; }
    BinaricReclaimList reclaim;
    memset(&reclaim, 0, sizeof(reclaim));
    ch->drop_fn(val, &reclaim);
    binaric_reclaim_drain(&reclaim);
}

static void binaric_reclaim_drain(BinaricReclaimList *list) {
    if (!list) { return; }
    for (size_t i = 0u; i < list->len; i++) {
        if (list->items[i].res == BINARIC_RES_TLS) {
            (void)binaric_cap_close_total(list->items[i].res, list->items[i].tok);
        }
    }
    for (size_t i = 0u; i < list->len; i++) {
        if (list->items[i].res != BINARIC_RES_TLS) {
            (void)binaric_cap_close_total(list->items[i].res, list->items[i].tok);
        }
    }
    free(list->items);
    list->items = NULL;
    list->len = 0u;
    list->cap = 0u;
}

typedef void (*BinaricSpawnFn)(uint64_t *args, BinaricReclaimList *reclaim);
typedef void (*BinaricCloneFn)(uint64_t *args);

typedef struct {
    BinaricSpawnFn fn;
    uint64_t *args;
    BinaricArena *arena;
} BinaricSpawnTask;

static void binaric_sched_finish_task(int decrement_live) {
    BinaricChan **rel = NULL;
    pthread_mutex_lock(&g_sched.mu);
    if (g_sched.runnable > 0u) { g_sched.runnable--; }
    size_t rel_n = binaric_sched_declare_locked(&rel);
    pthread_mutex_unlock(&g_sched.mu);
    if (rel_n > 0u) { binaric_sched_notify_released(rel, rel_n); }

    if (decrement_live) {
        pthread_mutex_lock(&g_sched.mu);
        if (g_sched.live_tasks > 0u) { g_sched.live_tasks--; }
        if (g_sched.live_tasks == 0u) {
            pthread_cond_broadcast(&g_sched.all_done_cv);
        }
        pthread_mutex_unlock(&g_sched.mu);
    }
}

static void *binaric_spawn_worker(void *raw) {
    BinaricSpawnTask *t = (BinaricSpawnTask *)raw;
    pthread_setspecific(g_arena_key, (void *)t->arena);
    BinaricReclaimList reclaim = { NULL, 0u, 0u };
    t->fn(t->args, &reclaim);
    binaric_reclaim_drain(&reclaim);
    pthread_setspecific(g_arena_key, NULL);
    free(t->args);
    binaric_arena_release_chunks(t->arena);
    free(t->arena);
    free(t);
    binaric_sched_finish_task(1);
    return NULL;
}

static const BinaricSum *binaric_make_spawn_fail_sum(const uint64_t *args, int64_t n_args, int64_t err) {
    BinaricSum *s = binaric_sum_alloc(1, n_args + 1);
    if (s && s->fields) {
        for (int64_t i = 0; i < n_args; i++) {
            s->fields[i] = args[i];
        }
        s->fields[n_args] = (uint64_t)err;
    }
    return s;
}

int64_t binaric_spawn(
    int64_t sched_tok,
    BinaricSpawnFn fn,
    BinaricCloneFn clone_fn,
    const uint64_t *args,
    int64_t n_args,
    const BinaricSum **out_sum
) {
    binaric_cap_require(BINARIC_RES_SCHED, sched_tok);
    pthread_mutex_lock(&g_sched.mu);
    if (g_sched.live_tasks >= g_sched.task_limit) {
        pthread_mutex_unlock(&g_sched.mu);
        *out_sum = binaric_make_spawn_fail_sum(args, n_args, 11);
        return sched_tok;
    }
    g_sched.live_tasks++;
    g_sched.runnable++;
    pthread_mutex_unlock(&g_sched.mu);

    BinaricSpawnTask *task = (BinaricSpawnTask *)malloc(sizeof(BinaricSpawnTask));
    BinaricArena *child_arena = (BinaricArena *)calloc(1u, sizeof(BinaricArena));
    uint64_t *args_copy = n_args > 0 ? (uint64_t *)malloc((size_t)n_args * sizeof(uint64_t)) : NULL;
    if (!task || !child_arena || (n_args > 0 && !args_copy)) {
        free(args_copy);
        free(child_arena);
        free(task);
        binaric_sched_finish_task(1);
        *out_sum = binaric_make_spawn_fail_sum(args, n_args, 12);
        return sched_tok;
    }
    if (n_args > 0) {
        memcpy(args_copy, args, (size_t)n_args * sizeof(uint64_t));
        if (clone_fn) {
            BinaricArena *prev = binaric_arena_swap(child_arena);
            clone_fn(args_copy);
            (void)binaric_arena_swap(prev);
        }
    }
    task->fn = fn;
    task->args = args_copy;
    task->arena = child_arena;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &attr, binaric_spawn_worker, (void *)task);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(args_copy);
        binaric_arena_release_chunks(child_arena);
        free(child_arena);
        free(task);
        binaric_sched_finish_task(1);
        *out_sum = binaric_make_spawn_fail_sum(args, n_args, (int64_t)rc);
        return sched_tok;
    }
    *out_sum = binaric_sum_alloc(0, 0);
    return sched_tok;
}

static void binaric_sched_root_done_and_wait(void) {
    binaric_sched_finish_task(0);
    pthread_mutex_lock(&g_sched.mu);
    while (g_sched.live_tasks > 0u) {
        pthread_cond_wait(&g_sched.all_done_cv, &g_sched.mu);
    }
    pthread_mutex_unlock(&g_sched.mu);
}

#ifdef BINARIC_ENABLE_CRYPTO_RT
static const uint8_t *binaric_crypto_bytes_ptr(const BinaricBytes *b, size_t *out_len) {
    if (!b || b->len <= 0 || !b->data) {
        *out_len = 0u;
        return g_empty_byte;
    }
    *out_len = (size_t)b->len;
    return b->data;
}

static const BinaricBytes *binaric_bytes_from_rt_buf(uint8_t *raw, size_t len, int *out_err) {
    if (len == 0u) {
        if (raw) { binaric_rt_free(raw, len); }
        *out_err = 0;
        return &g_empty_bytes;
    }
    const BinaricBytes *copied = binaric_bytes_alloc_copy(raw, len);
    binaric_rt_free(raw, len);
    if (!copied) {
        *out_err = 12;
        return &g_empty_bytes;
    }
    *out_err = 0;
    return copied;
}

static const BinaricSum *binaric_make_mint_pk_sum(int ok, int64_t child_tok, const BinaricBytes *pk, int64_t err_code) {
    if (ok) {
        BinaricSum *s = binaric_sum_alloc(0, 2);
        if (s && s->fields) {
            s->fields[0] = (uint64_t)child_tok;
            s->fields[1] = (uint64_t)(uintptr_t)(pk ? pk : &g_empty_bytes);
        }
        return s;
    }
    BinaricSum *s = binaric_sum_alloc(1, 1);
    if (s && s->fields) { s->fields[0] = (uint64_t)err_code; }
    return s;
}

int64_t binaric_crypto_random_bytes(int64_t rtok, int64_t len, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_PUBLIC_RNG, rtok);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_random_bytes(len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = (int64_t)rc;
        return rtok;
    }
    int copy_err = 0;
    const BinaricBytes *res = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return rtok;
    }
    *out_ok = 1; *out_data = res; *out_err = 0;
    return rtok;
}

const BinaricBytes *binaric_crypto_sha256(const BinaricBytes *data) {
    if (data && data->len < 0) { return &g_empty_bytes; }
    size_t in_len = 0u;
    const uint8_t *in_ptr = binaric_crypto_bytes_ptr(data, &in_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_sha256(in_ptr, in_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        return &g_empty_bytes;
    }
    int copy_err = 0;
    const BinaricBytes *res = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    return copy_err == 0 ? res : &g_empty_bytes;
}

typedef int32_t (*binaric_flate_fn)(const uint8_t *, size_t, int64_t, uint8_t **, size_t *);

static void binaric_flate_run(binaric_flate_fn run, const BinaricBytes *data, int64_t param, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 22;
    if (data && data->len < 0) { return; }
    size_t in_len = 0u;
    const uint8_t *in_ptr = binaric_crypto_bytes_ptr(data, &in_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = run(in_ptr, in_len, param, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_err = (int64_t)rc;
        return;
    }
    int copy_err = 0;
    const BinaricBytes *res = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) { *out_err = (int64_t)copy_err; return; }
    *out_ok = 1; *out_data = res; *out_err = 0;
}

void binaric_gzip_compress(const BinaricBytes *data, int64_t level, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    binaric_flate_run(binaric_rt_gzip_compress, data, level, out_ok, out_data, out_err);
}

void binaric_gzip_decompress(const BinaricBytes *data, int64_t max_out, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    binaric_flate_run(binaric_rt_gzip_decompress, data, max_out, out_ok, out_data, out_err);
}

void binaric_inflate_raw(const BinaricBytes *data, int64_t max_out, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    binaric_flate_run(binaric_rt_inflate_raw, data, max_out, out_ok, out_data, out_err);
}

int64_t binaric_crypto_keygen_mldsa87(int64_t rtok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_MLDSA87, -1, NULL);
    if (ktok < 0) {
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, 12);
        return rtok;
    }
    uint8_t *pk_raw = NULL;
    size_t pk_len = 0u;
    int32_t rc = binaric_rt_keygen_mldsa87((uint64_t)ktok, &pk_raw, &pk_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_MLDSA87, ktok);
        if (pk_raw) { binaric_rt_free(pk_raw, pk_len); }
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)rc);
        return rtok;
    }
    int copy_err = 0;
    const BinaricBytes *pk = binaric_bytes_from_rt_buf(pk_raw, pk_len, &copy_err);
    if (copy_err != 0) {
        binaric_rt_key_destroy((uint64_t)ktok, 0u);
        binaric_cap_release_slot(BINARIC_RES_KEY_MLDSA87, ktok);
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)copy_err);
        return rtok;
    }
    *out_sum = binaric_make_mint_pk_sum(1, ktok, pk, 0);
    return rtok;
}

int64_t binaric_crypto_sign_mldsa87(int64_t ktok, const BinaricBytes *msg, int64_t *out_ok, const BinaricBytes **out_sig, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_MLDSA87, ktok);
    if (msg && msg->len < 0) { *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = 22; return ktok; }
    size_t msg_len = 0u;
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_sign_mldsa87((uint64_t)ktok, msg_ptr, msg_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *sig = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_sig = sig; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_sign_mldsa87_ctx(int64_t ktok, const BinaricBytes *msg, const BinaricBytes *ctx, int64_t *out_ok, const BinaricBytes **out_sig, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_MLDSA87, ktok);
    if ((msg && msg->len < 0) || (ctx && ctx->len < 0)) { *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = 22; return ktok; }
    size_t msg_len = 0u, ctx_len = 0u;
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    const uint8_t *ctx_ptr = binaric_crypto_bytes_ptr(ctx, &ctx_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_sign_mldsa87_ctx((uint64_t)ktok, msg_ptr, msg_len, ctx_ptr, ctx_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *sig = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_sig = sig; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_verify_mldsa87(const BinaricBytes *pk, const BinaricBytes *msg, const BinaricBytes *sig) {
    if ((pk && pk->len < 0) || (msg && msg->len < 0) || (sig && sig->len < 0)) { return 0; }
    size_t pk_len = 0u, msg_len = 0u, sig_len = 0u;
    const uint8_t *pk_ptr = binaric_crypto_bytes_ptr(pk, &pk_len);
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    const uint8_t *sig_ptr = binaric_crypto_bytes_ptr(sig, &sig_len);
    return binaric_rt_verify_mldsa87(pk_ptr, pk_len, msg_ptr, msg_len, sig_ptr, sig_len);
}

int64_t binaric_crypto_verify_mldsa87_ctx(const BinaricBytes *pk, const BinaricBytes *msg, const BinaricBytes *ctx, const BinaricBytes *sig) {
    if ((pk && pk->len < 0) || (msg && msg->len < 0) || (ctx && ctx->len < 0) || (sig && sig->len < 0)) { return 0; }
    size_t pk_len = 0u, msg_len = 0u, ctx_len = 0u, sig_len = 0u;
    const uint8_t *pk_ptr = binaric_crypto_bytes_ptr(pk, &pk_len);
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    const uint8_t *ctx_ptr = binaric_crypto_bytes_ptr(ctx, &ctx_len);
    const uint8_t *sig_ptr = binaric_crypto_bytes_ptr(sig, &sig_len);
    return (int64_t)binaric_rt_verify_mldsa87_ctx(pk_ptr, pk_len, msg_ptr, msg_len, ctx_ptr, ctx_len, sig_ptr, sig_len);
}

int64_t binaric_crypto_keygen_ed25519(int64_t rtok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_ED25519, -1, NULL);
    if (ktok < 0) {
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, 12);
        return rtok;
    }
    uint8_t *pk_raw = NULL;
    size_t pk_len = 0u;
    int32_t rc = binaric_rt_keygen_ed25519((uint64_t)ktok, &pk_raw, &pk_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_ED25519, ktok);
        if (pk_raw) { binaric_rt_free(pk_raw, pk_len); }
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)rc);
        return rtok;
    }
    int copy_err = 0;
    const BinaricBytes *pk = binaric_bytes_from_rt_buf(pk_raw, pk_len, &copy_err);
    if (copy_err != 0) {
        binaric_rt_key_destroy((uint64_t)ktok, 1u);
        binaric_cap_release_slot(BINARIC_RES_KEY_ED25519, ktok);
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)copy_err);
        return rtok;
    }
    *out_sum = binaric_make_mint_pk_sum(1, ktok, pk, 0);
    return rtok;
}

int64_t binaric_crypto_sign_ed25519(int64_t ktok, const BinaricBytes *msg, int64_t *out_ok, const BinaricBytes **out_sig, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_ED25519, ktok);
    if (msg && msg->len < 0) { *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = 22; return ktok; }
    size_t msg_len = 0u;
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_sign_ed25519((uint64_t)ktok, msg_ptr, msg_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *sig = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_sig = sig; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_verify_ed25519(const BinaricBytes *pk, const BinaricBytes *msg, const BinaricBytes *sig) {
    if ((pk && pk->len < 0) || (msg && msg->len < 0) || (sig && sig->len < 0)) { return 0; }
    size_t pk_len = 0u, msg_len = 0u, sig_len = 0u;
    const uint8_t *pk_ptr = binaric_crypto_bytes_ptr(pk, &pk_len);
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    const uint8_t *sig_ptr = binaric_crypto_bytes_ptr(sig, &sig_len);
    return binaric_rt_verify_ed25519(pk_ptr, pk_len, msg_ptr, msg_len, sig_ptr, sig_len);
}

/* ---- v0.20a ECDSA P-384 (ES384): 97 B SEC1 public keys, 96 B raw r||s signatures ------------ */

int64_t binaric_crypto_keygen_ecdsa_p384(int64_t rtok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_ECDSA_P384, -1, NULL);
    if (ktok < 0) {
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, 12);
        return rtok;
    }
    uint8_t *pk_raw = NULL;
    size_t pk_len = 0u;
    int32_t rc = binaric_rt_keygen_ecdsa_p384((uint64_t)ktok, &pk_raw, &pk_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_ECDSA_P384, ktok);
        if (pk_raw) { binaric_rt_free(pk_raw, pk_len); }
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)rc);
        return rtok;
    }
    int copy_err = 0;
    const BinaricBytes *pk = binaric_bytes_from_rt_buf(pk_raw, pk_len, &copy_err);
    if (copy_err != 0) {
        binaric_rt_key_destroy((uint64_t)ktok, 8u);
        binaric_cap_release_slot(BINARIC_RES_KEY_ECDSA_P384, ktok);
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)copy_err);
        return rtok;
    }
    *out_sum = binaric_make_mint_pk_sum(1, ktok, pk, 0);
    return rtok;
}

int64_t binaric_crypto_sign_ecdsa_p384(int64_t ktok, const BinaricBytes *msg, int64_t *out_ok, const BinaricBytes **out_sig, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_ECDSA_P384, ktok);
    if (msg && msg->len < 0) { *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = 22; return ktok; }
    size_t msg_len = 0u;
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_sign_ecdsa_p384((uint64_t)ktok, msg_ptr, msg_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *sig = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_sig = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_sig = sig; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_verify_ecdsa_p384(const BinaricBytes *pk, const BinaricBytes *msg, const BinaricBytes *sig) {
    if ((pk && pk->len < 0) || (msg && msg->len < 0) || (sig && sig->len < 0)) { return 0; }
    size_t pk_len = 0u, msg_len = 0u, sig_len = 0u;
    const uint8_t *pk_ptr = binaric_crypto_bytes_ptr(pk, &pk_len);
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    const uint8_t *sig_ptr = binaric_crypto_bytes_ptr(sig, &sig_len);
    return binaric_rt_verify_ecdsa_p384(pk_ptr, pk_len, msg_ptr, msg_len, sig_ptr, sig_len);
}

int64_t binaric_crypto_keygen_aes256gcm(int64_t rtok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_AES256GCM, -1, NULL);
    if (ktok < 0) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return rtok;
    }
    int32_t rc = binaric_rt_keygen_aes256gcm((uint64_t)ktok);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_AES256GCM, ktok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return rtok;
    }
    *out_sum = binaric_make_mint_sum(1, ktok, 0, 0, 0);
    return rtok;
}

int64_t binaric_crypto_aead_seal(int64_t ktok, int64_t ntok, const BinaricBytes *aad, const BinaricBytes *pt, int64_t *out_ntok, int64_t *out_ok, const BinaricBytes **out_ct, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_AES256GCM, ktok);
    binaric_cap_require(BINARIC_RES_NONCE_COUNTER, ntok);
    *out_ntok = ntok;
    if ((aad && aad->len < 0) || (pt && pt->len < 0)) {
        *out_ok = 0; *out_ct = &g_empty_bytes; *out_err = 22;
        return ktok;
    }
    size_t aad_len = 0u, pt_len = 0u;
    const uint8_t *aad_ptr = binaric_crypto_bytes_ptr(aad, &aad_len);
    const uint8_t *pt_ptr = binaric_crypto_bytes_ptr(pt, &pt_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_aead_seal((uint64_t)ktok, (uint64_t)ntok, aad_ptr, aad_len, pt_ptr, pt_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_ct = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *ct = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_ct = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_ct = ct; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_aead_open(int64_t ktok, const BinaricBytes *aad, const BinaricBytes *sealed, int64_t *out_ok, const BinaricBytes **out_pt, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_AES256GCM, ktok);
    if ((aad && aad->len < 0) || (sealed && sealed->len < 0)) {
        *out_ok = 0; *out_pt = &g_empty_bytes; *out_err = 22;
        return ktok;
    }
    size_t aad_len = 0u, sealed_len = 0u;
    const uint8_t *aad_ptr = binaric_crypto_bytes_ptr(aad, &aad_len);
    const uint8_t *sealed_ptr = binaric_crypto_bytes_ptr(sealed, &sealed_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_aead_open((uint64_t)ktok, aad_ptr, aad_len, sealed_ptr, sealed_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_pt = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *pt = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_pt = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_pt = pt; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_keygen_hmac_sha256(int64_t rtok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_HMAC_SHA256, -1, NULL);
    if (ktok < 0) {
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12);
        return rtok;
    }
    int32_t rc = binaric_rt_keygen_hmac_sha256((uint64_t)ktok);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_HMAC_SHA256, ktok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return rtok;
    }
    *out_sum = binaric_make_mint_sum(1, ktok, 0, 0, 0);
    return rtok;
}

int64_t binaric_crypto_hmac_sha256_sign(int64_t ktok, const BinaricBytes *msg, int64_t *out_ok, const BinaricBytes **out_tag, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_KEY_HMAC_SHA256, ktok);
    if (msg && msg->len < 0) { *out_ok = 0; *out_tag = &g_empty_bytes; *out_err = 22; return ktok; }
    size_t msg_len = 0u;
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_hmac_sha256_sign((uint64_t)ktok, msg_ptr, msg_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_tag = &g_empty_bytes; *out_err = (int64_t)rc;
        return ktok;
    }
    int copy_err = 0;
    const BinaricBytes *tag = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_tag = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ktok;
    }
    *out_ok = 1; *out_tag = tag; *out_err = 0;
    return ktok;
}

int64_t binaric_crypto_hmac_sha256_verify(int64_t ktok, const BinaricBytes *msg, const BinaricBytes *tag, int64_t *out_ok) {
    binaric_cap_require(BINARIC_RES_KEY_HMAC_SHA256, ktok);
    if ((msg && msg->len < 0) || (tag && tag->len < 0)) { *out_ok = 0; return ktok; }
    size_t msg_len = 0u, tag_len = 0u;
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len);
    const uint8_t *tag_ptr = binaric_crypto_bytes_ptr(tag, &tag_len);
    *out_ok = binaric_rt_hmac_sha256_verify((uint64_t)ktok, msg_ptr, msg_len, tag_ptr, tag_len);
    return ktok;
}

/* ---- v0.19a CNSA 2.0 primitives ------------------------------------------------------ */

static const BinaricBytes *binaric_crypto_hash_run(int is512, const BinaricBytes *data) {
    if (data && data->len < 0) { return &g_empty_bytes; }
    size_t in_len = 0u;
    const uint8_t *in_ptr = binaric_crypto_bytes_ptr(data, &in_len);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = is512 ? binaric_rt_sha512(in_ptr, in_len, &raw, &raw_len)
                       : binaric_rt_sha384(in_ptr, in_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        return &g_empty_bytes;
    }
    int copy_err = 0;
    const BinaricBytes *res = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    return copy_err == 0 ? res : &g_empty_bytes;
}

const BinaricBytes *binaric_crypto_sha384(const BinaricBytes *data) { return binaric_crypto_hash_run(0, data); }
const BinaricBytes *binaric_crypto_sha512(const BinaricBytes *data) { return binaric_crypto_hash_run(1, data); }

#define BINARIC_DEFINE_HMAC_FUNCS(NAME, RES) \
int64_t binaric_crypto_keygen_##NAME(int64_t rtok, const BinaricSum **out_sum) { \
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok); \
    int64_t ktok = binaric_cap_mint_derived(RES, -1, NULL); \
    if (ktok < 0) { \
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); \
        return rtok; \
    } \
    int32_t rc = binaric_rt_keygen_##NAME((uint64_t)ktok); \
    if (rc != 0) { \
        binaric_cap_release_slot(RES, ktok); \
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc); \
        return rtok; \
    } \
    *out_sum = binaric_make_mint_sum(1, ktok, 0, 0, 0); \
    return rtok; \
} \
int64_t binaric_crypto_##NAME##_sign(int64_t ktok, const BinaricBytes *msg, int64_t *out_ok, const BinaricBytes **out_tag, int64_t *out_err) { \
    binaric_cap_require(RES, ktok); \
    if (msg && msg->len < 0) { *out_ok = 0; *out_tag = &g_empty_bytes; *out_err = 22; return ktok; } \
    size_t msg_len = 0u; \
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len); \
    uint8_t *raw = NULL; \
    size_t raw_len = 0u; \
    int32_t rc = binaric_rt_##NAME##_sign((uint64_t)ktok, msg_ptr, msg_len, &raw, &raw_len); \
    if (rc != 0) { \
        if (raw) { binaric_rt_free(raw, raw_len); } \
        *out_ok = 0; *out_tag = &g_empty_bytes; *out_err = (int64_t)rc; \
        return ktok; \
    } \
    int copy_err = 0; \
    const BinaricBytes *tag = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err); \
    if (copy_err != 0) { \
        *out_ok = 0; *out_tag = &g_empty_bytes; *out_err = (int64_t)copy_err; \
        return ktok; \
    } \
    *out_ok = 1; *out_tag = tag; *out_err = 0; \
    return ktok; \
} \
int64_t binaric_crypto_##NAME##_verify(int64_t ktok, const BinaricBytes *msg, const BinaricBytes *tag, int64_t *out_ok) { \
    binaric_cap_require(RES, ktok); \
    if ((msg && msg->len < 0) || (tag && tag->len < 0)) { *out_ok = 0; return ktok; } \
    size_t msg_len = 0u, tag_len = 0u; \
    const uint8_t *msg_ptr = binaric_crypto_bytes_ptr(msg, &msg_len); \
    const uint8_t *tag_ptr = binaric_crypto_bytes_ptr(tag, &tag_len); \
    *out_ok = binaric_rt_##NAME##_verify((uint64_t)ktok, msg_ptr, msg_len, tag_ptr, tag_len); \
    return ktok; \
}

BINARIC_DEFINE_HMAC_FUNCS(hmac_sha384, BINARIC_RES_KEY_HMAC_SHA384)
BINARIC_DEFINE_HMAC_FUNCS(hmac_sha512, BINARIC_RES_KEY_HMAC_SHA512)

int64_t binaric_crypto_keygen_ml_kem_1024(int64_t rtok, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_MLKEM1024, -1, NULL);
    if (ktok < 0) {
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, 12);
        return rtok;
    }
    uint8_t *ek_raw = NULL;
    size_t ek_len = 0u;
    int32_t rc = binaric_rt_keygen_mlkem1024((uint64_t)ktok, &ek_raw, &ek_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_MLKEM1024, ktok);
        if (ek_raw) { binaric_rt_free(ek_raw, ek_len); }
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)rc);
        return rtok;
    }
    int copy_err = 0;
    const BinaricBytes *ek = binaric_bytes_from_rt_buf(ek_raw, ek_len, &copy_err);
    if (copy_err != 0) {
        binaric_rt_key_destroy((uint64_t)ktok, 6u);
        binaric_cap_release_slot(BINARIC_RES_KEY_MLKEM1024, ktok);
        *out_sum = binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)copy_err);
        return rtok;
    }
    *out_sum = binaric_make_mint_pk_sum(1, ktok, ek, 0);
    return rtok;
}

/* Success arm is `(Bytes ct, Cap<Key<KdfSecret>>)`: the bytes come first. */
static const BinaricSum *binaric_make_encap_sum(int ok, const BinaricBytes *ct, int64_t child_tok, int64_t err_code) {
    if (ok) {
        BinaricSum *s = binaric_sum_alloc(0, 2);
        if (s && s->fields) {
            s->fields[0] = (uint64_t)(uintptr_t)(ct ? ct : &g_empty_bytes);
            s->fields[1] = (uint64_t)child_tok;
        }
        return s;
    }
    BinaricSum *s = binaric_sum_alloc(1, 1);
    if (s && s->fields) { s->fields[0] = (uint64_t)err_code; }
    return s;
}

int64_t binaric_crypto_ml_kem_1024_encap(int64_t rtok, const BinaricBytes *ek, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_RNG, rtok);
    if (ek && ek->len < 0) { *out_sum = binaric_make_encap_sum(0, NULL, 0, 22); return rtok; }
    size_t ek_len = 0u;
    const uint8_t *ek_ptr = binaric_crypto_bytes_ptr(ek, &ek_len);
    int64_t ktok = binaric_cap_mint_derived(BINARIC_RES_KEY_KDF_SECRET, -1, NULL);
    if (ktok < 0) { *out_sum = binaric_make_encap_sum(0, NULL, 0, 12); return rtok; }
    uint8_t *ct_raw = NULL;
    size_t ct_len = 0u;
    int32_t rc = binaric_rt_mlkem1024_encap((uint64_t)ktok, ek_ptr, ek_len, &ct_raw, &ct_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_KDF_SECRET, ktok);
        if (ct_raw) { binaric_rt_free(ct_raw, ct_len); }
        *out_sum = binaric_make_encap_sum(0, NULL, 0, (int64_t)rc);
        return rtok;
    }
    int copy_err = 0;
    const BinaricBytes *ct = binaric_bytes_from_rt_buf(ct_raw, ct_len, &copy_err);
    if (copy_err != 0) {
        binaric_rt_key_destroy((uint64_t)ktok, 7u);
        binaric_cap_release_slot(BINARIC_RES_KEY_KDF_SECRET, ktok);
        *out_sum = binaric_make_encap_sum(0, NULL, 0, (int64_t)copy_err);
        return rtok;
    }
    *out_sum = binaric_make_encap_sum(1, ct, ktok, 0);
    return rtok;
}

int64_t binaric_crypto_ml_kem_1024_decap(int64_t ktok, const BinaricBytes *ct, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_MLKEM1024, ktok);
    if (ct && ct->len < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22); return ktok; }
    size_t ct_len = 0u;
    const uint8_t *ct_ptr = binaric_crypto_bytes_ptr(ct, &ct_len);
    int64_t stok = binaric_cap_mint_derived(BINARIC_RES_KEY_KDF_SECRET, -1, NULL);
    if (stok < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ktok; }
    int32_t rc = binaric_rt_mlkem1024_decap((uint64_t)ktok, (uint64_t)stok, ct_ptr, ct_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_KEY_KDF_SECRET, stok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return ktok;
    }
    *out_sum = binaric_make_mint_sum(1, stok, 0, 0, 0);
    return ktok;
}

/* `kind`: 0 = SHA-384 -> AES-256-GCM, 1 = SHA-384 -> HMAC-SHA384, 2 = SHA-512 -> HMAC-SHA512,
 * 3 = SHA-384 -> KdfSecret (matches binaric_rt_hkdf_derive). */
int64_t binaric_crypto_hkdf_derive(int64_t kind, int64_t stok, const BinaricBytes *salt, const BinaricBytes *info, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_KDF_SECRET, stok);
    int child_res = BINARIC_RES_KEY_KDF_SECRET;
    switch (kind) {
        case 0: child_res = BINARIC_RES_KEY_AES256GCM; break;
        case 1: child_res = BINARIC_RES_KEY_HMAC_SHA384; break;
        case 2: child_res = BINARIC_RES_KEY_HMAC_SHA512; break;
        default: break;
    }
    if ((salt && salt->len < 0) || (info && info->len < 0)) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22); return stok; }
    size_t salt_len = 0u, info_len = 0u;
    const uint8_t *salt_ptr = binaric_crypto_bytes_ptr(salt, &salt_len);
    const uint8_t *info_ptr = binaric_crypto_bytes_ptr(info, &info_len);
    int64_t ntok = binaric_cap_mint_derived(child_res, -1, NULL);
    if (ntok < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return stok; }
    int32_t rc = binaric_rt_hkdf_derive((uint32_t)kind, (uint64_t)stok, (uint64_t)ntok, salt_ptr, salt_len, info_ptr, info_len);
    if (rc != 0) {
        binaric_cap_release_slot(child_res, ntok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return stok;
    }
    *out_sum = binaric_make_mint_sum(1, ntok, 0, 0, 0);
    return stok;
}

/* ---- v0.19b Cap<KeyStore>: key_open_<alg> / key_release_<alg>/2 --------------------------- */

int64_t binaric_crypto_key_open(int64_t alg, int64_t stok, const BinaricBytes *slot, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEYSTORE, stok);
    int res = binaric_key_res_of_alg(alg);
    int asym = (alg == 0 || alg == 1 || alg == 6 || alg == 8);
    if (res < 0 || (slot && slot->len < 0)) {
        *out_sum = asym ? binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, 22) : binaric_make_mint_sum(0, 0, 0, 0, 22);
        return stok;
    }
    size_t slot_len = 0u;
    const uint8_t *slot_ptr = binaric_crypto_bytes_ptr(slot, &slot_len);
    int64_t ktok = binaric_cap_mint_derived(res, -1, NULL);
    if (ktok < 0) {
        *out_sum = asym ? binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, 12) : binaric_make_mint_sum(0, 0, 0, 0, 12);
        return stok;
    }
    uint8_t *pk_raw = NULL;
    size_t pk_len = 0u;
    int32_t rc = binaric_rt_key_open((uint16_t)alg, (uint64_t)ktok, slot_ptr, slot_len, &pk_raw, &pk_len);
    if (rc != 0) {
        binaric_cap_release_slot(res, ktok);
        if (pk_raw) { binaric_rt_free(pk_raw, pk_len); }
        *out_sum = asym ? binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)rc) : binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return stok;
    }
    int copy_err = 0;
    const BinaricBytes *pk = binaric_bytes_from_rt_buf(pk_raw, pk_len, &copy_err);
    if (copy_err != 0) {
        (void)binaric_rt_key_release((uint64_t)ktok, (uint16_t)alg);
        binaric_cap_release_slot(res, ktok);
        *out_sum = asym ? binaric_make_mint_pk_sum(0, 0, &g_empty_bytes, (int64_t)copy_err) : binaric_make_mint_sum(0, 0, 0, 0, (int64_t)copy_err);
        return stok;
    }
    *out_sum = asym ? binaric_make_mint_pk_sum(1, ktok, pk, 0) : binaric_make_mint_sum(1, ktok, 0, 0, 0);
    return stok;
}

/* key_release_<alg>/2: flush the session handle and zeroize the RAM copy on every path; a
 * persistent slot stays reopenable. Returns the errno (0 = ok). */
int64_t binaric_crypto_key_release(int64_t res, int64_t cap) {
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked((int)res, cap);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation((int)res, cap);
    }
    g_caps[idx].alive = 0;
    pthread_mutex_unlock(&g_cap_mu);
    int alg = binaric_key_alg_of_res(res);
    if (alg < 0) { return 22; }
    return (int64_t)binaric_rt_key_release((uint64_t)cap, (uint16_t)alg);
}

static int binaric_tls_link(int64_t ctok, int64_t ttok) {
    pthread_mutex_lock(&g_cap_mu);
    int cidx = binaric_cap_find_locked(BINARIC_RES_CONN, ctok);
    int tidx = binaric_cap_find_locked(BINARIC_RES_TLS, ttok);
    if (cidx < 0 || tidx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        return 0;
    }
    g_caps[cidx].tls_busy = 1;
    g_caps[cidx].tls_tok = ttok;
    g_caps[tidx].conn_tok = ctok;
    g_caps[tidx].tls_dead = 0;
    pthread_mutex_unlock(&g_cap_mu);
    return 1;
}

static int binaric_tls_get_fd(int64_t ttok, int *out_dead, int64_t *out_deadline) {
    *out_deadline = 0;
    pthread_mutex_lock(&g_cap_mu);
    int tidx = binaric_cap_find_locked(BINARIC_RES_TLS, ttok);
    if (tidx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        binaric_cap_abort_violation(BINARIC_RES_TLS, ttok);
    }
    if (g_caps[tidx].tls_dead) {
        pthread_mutex_unlock(&g_cap_mu);
        *out_dead = 1;
        return -1;
    }
    int64_t ctok = g_caps[tidx].conn_tok;
    int cidx = binaric_cap_find_locked(BINARIC_RES_CONN, ctok);
    int fd = (cidx >= 0) ? g_caps[cidx].fd : -1;
    if (cidx >= 0) { *out_deadline = g_caps[cidx].deadline_ns; }
    pthread_mutex_unlock(&g_cap_mu);
    *out_dead = 0;
    return fd;
}

int64_t binaric_tls_connect(int64_t ctok, const BinaricBytes *server_name, const BinaricSum **out_sum) {
    int busy = 0;
    int fd = binaric_cap_get_conn_fd(ctok, &busy);
    if (busy) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 16); return ctok; }
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9); return ctok; }
    if (server_name && server_name->len < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22); return ctok; }
    size_t sni_len = 0u;
    const uint8_t *sni_ptr = binaric_crypto_bytes_ptr(server_name, &sni_len);
    int64_t ttok = binaric_cap_mint_derived(BINARIC_RES_TLS, -1, NULL);
    if (ttok < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ctok; }
    int32_t rc = binaric_rt_tls_connect((uint64_t)ttok, BINARIC_NATIVE_SOCKET(fd), binaric_deadline_left(binaric_conn_deadline(ctok)), sni_ptr, sni_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_TLS, ttok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return ctok;
    }
    if (!binaric_tls_link(ctok, ttok)) {
        binaric_rt_tls_abort((uint64_t)ttok);
        binaric_cap_release_slot(BINARIC_RES_TLS, ttok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9);
        return ctok;
    }
    *out_sum = binaric_make_mint_sum(1, ttok, 0, 0, 0);
    return ctok;
}

int64_t binaric_tls_accept(int64_t ctok, const BinaricSum **out_sum) {
    int busy = 0;
    int fd = binaric_cap_get_conn_fd(ctok, &busy);
    if (busy) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 16); return ctok; }
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9); return ctok; }
    int64_t ttok = binaric_cap_mint_derived(BINARIC_RES_TLS, -1, NULL);
    if (ttok < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ctok; }
    int32_t rc = binaric_rt_tls_accept((uint64_t)ttok, BINARIC_NATIVE_SOCKET(fd), binaric_deadline_left(binaric_conn_deadline(ctok)));
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_TLS, ttok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return ctok;
    }
    if (!binaric_tls_link(ctok, ttok)) {
        binaric_rt_tls_abort((uint64_t)ttok);
        binaric_cap_release_slot(BINARIC_RES_TLS, ttok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9);
        return ctok;
    }
    *out_sum = binaric_make_mint_sum(1, ttok, 0, 0, 0);
    return ctok;
}

/* v0.20a tls_accept_with_key: returns (Conn, Key, Sum[(Tls),(I64)]); both caps come back on every
 * path. The Tls session keeps no reference to the key (the runtime revokes its signing handle
 * when the handshake ends). */
int64_t binaric_tls_accept_with_key(int64_t ctok, int64_t ktok, const BinaricBytes *chain_pem, const BinaricSum **out_sum) {
    binaric_cap_require(BINARIC_RES_KEY_ECDSA_P384, ktok);
    int busy = 0;
    int fd = binaric_cap_get_conn_fd(ctok, &busy);
    if (busy) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 16); return ctok; }
    if (fd < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9); return ctok; }
    if (chain_pem && chain_pem->len < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 22); return ctok; }
    size_t pem_len = 0u;
    const uint8_t *pem_ptr = binaric_crypto_bytes_ptr(chain_pem, &pem_len);
    int64_t ttok = binaric_cap_mint_derived(BINARIC_RES_TLS, -1, NULL);
    if (ttok < 0) { *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 12); return ctok; }
    int32_t rc = binaric_rt_tls_accept_with_key((uint64_t)ttok, BINARIC_NATIVE_SOCKET(fd), binaric_deadline_left(binaric_conn_deadline(ctok)), (uint64_t)ktok, pem_ptr, pem_len);
    if (rc != 0) {
        binaric_cap_release_slot(BINARIC_RES_TLS, ttok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, (int64_t)rc);
        return ctok;
    }
    if (!binaric_tls_link(ctok, ttok)) {
        binaric_rt_tls_abort((uint64_t)ttok);
        binaric_cap_release_slot(BINARIC_RES_TLS, ttok);
        *out_sum = binaric_make_mint_sum(0, 0, 0, 0, 9);
        return ctok;
    }
    *out_sum = binaric_make_mint_sum(1, ttok, 0, 0, 0);
    return ctok;
}

int64_t binaric_tls_read(int64_t ttok, int64_t max_len, int64_t *out_ok, const BinaricBytes **out_data, int64_t *out_err) {
    int dead = 0;
    int64_t deadline_ns = 0;
    int fd = binaric_tls_get_fd(ttok, &dead, &deadline_ns);
    if (max_len < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 22; return ttok; }
    if (dead) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 32; return ttok; }
    if (fd < 0) { *out_ok = 0; *out_data = &g_empty_bytes; *out_err = 9; return ttok; }
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    int32_t rc = binaric_rt_tls_read((uint64_t)ttok, BINARIC_NATIVE_SOCKET(fd), binaric_deadline_left(deadline_ns), max_len, &raw, &raw_len);
    if (rc != 0) {
        if (raw) { binaric_rt_free(raw, raw_len); }
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = (int64_t)rc;
        return ttok;
    }
    int copy_err = 0;
    const BinaricBytes *res = binaric_bytes_from_rt_buf(raw, raw_len, &copy_err);
    if (copy_err != 0) {
        *out_ok = 0; *out_data = &g_empty_bytes; *out_err = (int64_t)copy_err;
        return ttok;
    }
    *out_ok = 1; *out_data = res; *out_err = 0;
    return ttok;
}

int64_t binaric_tls_write(int64_t ttok, const BinaricBytes *data, int64_t *out_ok, int64_t *out_val) {
    int dead = 0;
    int64_t deadline_ns = 0;
    int fd = binaric_tls_get_fd(ttok, &dead, &deadline_ns);
    if (dead) { *out_ok = 0; *out_val = 32; return ttok; }
    if (fd < 0) { *out_ok = 0; *out_val = 9; return ttok; }
    if (data && data->len < 0) { *out_ok = 0; *out_val = 22; return ttok; }
    size_t len = 0u;
    const uint8_t *ptr = binaric_crypto_bytes_ptr(data, &len);
    int64_t written = 0;
    int32_t rc = binaric_rt_tls_write((uint64_t)ttok, BINARIC_NATIVE_SOCKET(fd), binaric_deadline_left(deadline_ns), ptr, len, &written);
    if (rc != 0) {
        *out_ok = 0; *out_val = (int64_t)rc;
        return ttok;
    }
    *out_ok = 1; *out_val = written;
    return ttok;
}
#endif

static int binaric_hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') { return ch - '0'; }
    if (ch >= 'a' && ch <= 'f') { return 10 + (ch - 'a'); }
    if (ch >= 'A' && ch <= 'F') { return 10 + (ch - 'A'); }
    return -1;
}

const BinaricBytes *binaric_parse_bytes_arg(const char *raw) {
    if (!raw) { return &g_empty_bytes; }
    const char *hex_start = NULL;
    size_t hex_len = 0u;
    size_t raw_len = strlen(raw);
    if (strncmp(raw, "#x\"", 3u) == 0) {
        if (raw_len < 4u || raw[raw_len - 1u] != '\"') { return NULL; }
        hex_start = raw + 3u;
        hex_len = raw_len - 4u;
    } else if (strncmp(raw, "0x", 2u) == 0) {
        hex_start = raw + 2u;
        hex_len = raw_len - 2u;
    }
    BinaricBytes *res = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    if (!res) { return NULL; }
    if (hex_start) {
        if ((hex_len & 1u) != 0u) { return NULL; }
        size_t n = hex_len / 2u;
        if (n == 0u) {
            res->len = 0;
            res->data = g_empty_bytes.data;
            return res;
        }
        uint8_t *buf = (uint8_t *)binaric_arena_alloc(n);
        if (!buf) { return NULL; }
        for (size_t i = 0u; i < n; i++) {
            int hi = binaric_hex_nibble(hex_start[i * 2u]);
            int lo = binaric_hex_nibble(hex_start[i * 2u + 1u]);
            if (hi < 0 || lo < 0) { return NULL; }
            buf[i] = (uint8_t)((hi << 4) | lo);
        }
        res->len = (int64_t)n;
        res->data = buf;
        return res;
    }
    res->len = (int64_t)raw_len;
    res->data = (const uint8_t *)raw;
    return res;
}

void binaric_print_bytes_inline(const BinaricBytes *b) {
    const BinaricBytes *src = b ? b : &g_empty_bytes;
    printf("#x\"");
    if (src->len > 0 && src->data) {
        size_t n = (size_t)src->len;
        for (size_t i = 0u; i < n; i++) {
            printf("%02x", (unsigned int)src->data[i]);
        }
    }
    putchar('"');
}

void binaric_print_bytes_hex(const BinaricBytes *b) {
    binaric_print_bytes_inline(b);
    putchar('\n');
}

void binaric_print_str_line(const BinaricBytes *s) {
    if (s && s->len > 0 && s->data) {
        fwrite(s->data, 1u, (size_t)s->len, stdout);
    }
    putchar('\n');
}

void binaric_print_quoted_str(const BinaricBytes *s) {
    const BinaricBytes *src = s ? s : &g_empty_bytes;
    putchar('"');
    if (src->len > 0 && src->data) {
        size_t n = (size_t)src->len;
        for (size_t i = 0u; i < n; i++) {
            unsigned char ch = src->data[i];
            if (ch == '\\') { printf("\\\\"); }
            else if (ch == '"') { printf("\\\""); }
            else if (ch == '\n') { printf("\\n"); }
            else if (ch == '\r') { printf("\\r"); }
            else if (ch == '\t') { printf("\\t"); }
            else if (ch < 0x20u || ch == 0x7fu) { printf("\\x%02x", (unsigned int)ch); }
            else { putchar((int)ch); }
        }
    }
    putchar('"');
}

#define BINARIC_B3_CHUNK_START 1u
#define BINARIC_B3_CHUNK_END 2u
#define BINARIC_B3_PARENT 4u
#define BINARIC_B3_ROOT 8u

static const uint32_t BINARIC_B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static uint32_t binaric_b3_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t binaric_b3_load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])
        | (((uint32_t)p[1]) << 8u)
        | (((uint32_t)p[2]) << 16u)
        | (((uint32_t)p[3]) << 24u);
}

static void binaric_b3_store32_le(uint8_t *p, uint32_t w) {
    p[0] = (uint8_t)(w & 0xffu);
    p[1] = (uint8_t)((w >> 8u) & 0xffu);
    p[2] = (uint8_t)((w >> 16u) & 0xffu);
    p[3] = (uint8_t)((w >> 24u) & 0xffu);
}

static void binaric_b3_g(
    uint32_t state[16],
    size_t a,
    size_t b,
    size_t c,
    size_t d,
    uint32_t mx,
    uint32_t my
) {
    state[a] = state[a] + state[b] + mx;
    state[d] = binaric_b3_rotr32(state[d] ^ state[a], 16u);
    state[c] = state[c] + state[d];
    state[b] = binaric_b3_rotr32(state[b] ^ state[c], 12u);
    state[a] = state[a] + state[b] + my;
    state[d] = binaric_b3_rotr32(state[d] ^ state[a], 8u);
    state[c] = state[c] + state[d];
    state[b] = binaric_b3_rotr32(state[b] ^ state[c], 7u);
}

static void binaric_b3_compress(
    const uint32_t cv[8],
    const uint8_t block[64],
    uint64_t counter,
    uint32_t block_len,
    uint32_t flags,
    uint32_t out_cv[8]
) {
    static const uint8_t perm[16] = {
        2u, 6u, 3u, 10u, 7u, 0u, 4u, 13u, 1u, 11u, 12u, 5u, 9u, 14u, 15u, 8u
    };
    uint32_t m[16];
    for (size_t i = 0u; i < 16u; i++) {
        m[i] = binaric_b3_load32_le(block + i * 4u);
    }
    uint32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        BINARIC_B3_IV[0], BINARIC_B3_IV[1], BINARIC_B3_IV[2], BINARIC_B3_IV[3],
        (uint32_t)(counter & 0xffffffffULL),
        (uint32_t)(counter >> 32u),
        block_len,
        flags
    };
    for (size_t r = 0u; r < 7u; r++) {
        binaric_b3_g(s, 0u, 4u, 8u, 12u, m[0], m[1]);
        binaric_b3_g(s, 1u, 5u, 9u, 13u, m[2], m[3]);
        binaric_b3_g(s, 2u, 6u, 10u, 14u, m[4], m[5]);
        binaric_b3_g(s, 3u, 7u, 11u, 15u, m[6], m[7]);
        binaric_b3_g(s, 0u, 5u, 10u, 15u, m[8], m[9]);
        binaric_b3_g(s, 1u, 6u, 11u, 12u, m[10], m[11]);
        binaric_b3_g(s, 2u, 7u, 8u, 13u, m[12], m[13]);
        binaric_b3_g(s, 3u, 4u, 9u, 14u, m[14], m[15]);
        if (r + 1u < 7u) {
            uint32_t permuted[16];
            for (size_t i = 0u; i < 16u; i++) {
                permuted[i] = m[perm[i]];
            }
            memcpy(m, permuted, sizeof(m));
        }
    }
    for (size_t i = 0u; i < 8u; i++) {
        out_cv[i] = s[i] ^ s[i + 8u];
    }
}

static void binaric_b3_compress_chunk(
    const uint8_t *data,
    size_t len,
    uint64_t chunk_counter,
    uint32_t is_root,
    uint32_t out_cv[8]
) {
    uint32_t cv[8];
    memcpy(cv, BINARIC_B3_IV, sizeof(cv));
    size_t off = 0u;
    for (;;) {
        size_t rem = len - off;
        size_t blen = rem > 64u ? 64u : rem;
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        if (blen > 0u) {
            memcpy(block, data + off, blen);
        }
        uint32_t flags = 0u;
        if (off == 0u) {
            flags |= BINARIC_B3_CHUNK_START;
        }
        if (off + blen == len) {
            flags |= BINARIC_B3_CHUNK_END;
            if (is_root) {
                flags |= BINARIC_B3_ROOT;
            }
        }
        binaric_b3_compress(cv, block, chunk_counter, (uint32_t)blen, flags, cv);
        off += blen;
        if (off == len) {
            break;
        }
    }
    memcpy(out_cv, cv, sizeof(cv));
}

const BinaricBytes *binaric_fastpath_blake3_hash(const BinaricBytes *input) {
    size_t total_len = (input && input->len > 0 && input->data) ? (size_t)input->len : 0u;
    const uint8_t *data = total_len > 0u ? input->data : g_empty_byte;
    uint32_t root_cv[8];

    if (total_len <= 1024u) {
        binaric_b3_compress_chunk(data, total_len, 0ULL, 1u, root_cv);
    } else {
        uint32_t cv_stack[54][8];
        size_t stack_len = 0u;
        size_t off = 0u;
        uint64_t chunk_idx = 0ULL;

        while (total_len - off > 1024u) {
            uint32_t chunk_cv[8];
            binaric_b3_compress_chunk(data + off, 1024u, chunk_idx, 0u, chunk_cv);
            off += 1024u;
            chunk_idx += 1ULL;

            uint64_t total_chunks = chunk_idx;
            while ((total_chunks & 1ULL) == 0ULL && stack_len > 0u) {
                uint8_t pblock[64];
                stack_len--;
                for (size_t i = 0u; i < 8u; i++) {
                    binaric_b3_store32_le(pblock + i * 4u, cv_stack[stack_len][i]);
                    binaric_b3_store32_le(pblock + 32u + i * 4u, chunk_cv[i]);
                }
                binaric_b3_compress(
                    BINARIC_B3_IV,
                    pblock,
                    0ULL,
                    64u,
                    BINARIC_B3_PARENT,
                    chunk_cv
                );
                total_chunks >>= 1u;
            }
            memcpy(cv_stack[stack_len], chunk_cv, sizeof(chunk_cv));
            stack_len++;
        }

        uint32_t cur_cv[8];
        binaric_b3_compress_chunk(data + off, total_len - off, chunk_idx, 0u, cur_cv);
        while (stack_len > 0u) {
            uint8_t pblock[64];
            stack_len--;
            uint32_t flags = BINARIC_B3_PARENT | (stack_len == 0u ? BINARIC_B3_ROOT : 0u);
            for (size_t i = 0u; i < 8u; i++) {
                binaric_b3_store32_le(pblock + i * 4u, cv_stack[stack_len][i]);
                binaric_b3_store32_le(pblock + 32u + i * 4u, cur_cv[i]);
            }
            binaric_b3_compress(BINARIC_B3_IV, pblock, 0ULL, 64u, flags, cur_cv);
        }
        memcpy(root_cv, cur_cv, sizeof(root_cv));
    }

    BinaricBytes *out = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    uint8_t *buf = out ? (uint8_t *)binaric_arena_alloc(32u) : NULL;
    if (!out || !buf) {
        return &g_empty_bytes;
    }
    for (size_t i = 0u; i < 8u; i++) {
        binaric_b3_store32_le(buf + i * 4u, root_cv[i]);
    }
    out->len = 32;
    out->data = buf;
    return out;
}

/* v0.30 blake3. The fastpath answers empty bytes only when it runs out of memory. */
const BinaricBytes *binaric_blake3(const BinaricBytes *input) {
    const BinaricBytes *res = binaric_fastpath_blake3_hash(input);
    if (res->len != 32) {
        fprintf(stderr, "binaric: out of memory in blake3\n");
        exit(1);
    }
    return res;
}

/* v0.27 exit_set: the status main returns once the program has returned and its caps are
   released. A spawned task may set it, hence the lock. */
static pthread_mutex_t g_exit_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_exit_code = 0;

int64_t binaric_exit_set(int64_t tok, int64_t code, int64_t *out_ok, int64_t *out_err) {
    binaric_cap_require(BINARIC_RES_EXIT, tok);
    if (code < 0 || code > 125) { *out_ok = 0; *out_err = 22; return tok; }
    pthread_mutex_lock(&g_exit_mu);
    g_exit_code = (int)code;
    pthread_mutex_unlock(&g_exit_mu);
    *out_ok = 1; *out_err = 0;
    return tok;
}

int binaric_get_exit_code(void) {
    pthread_mutex_lock(&g_exit_mu);
    int code = g_exit_code;
    pthread_mutex_unlock(&g_exit_mu);
    return code;
}

static const char **g_prog_argv = NULL;
static int64_t g_prog_argc = 0;

int64_t binaric_args_count(int64_t cap, int64_t *out_count) {
    binaric_cap_require(BINARIC_RES_ARGS, cap);
    if (out_count) { *out_count = g_prog_argc; }
    return cap;
}

int64_t binaric_args_get(int64_t cap, int64_t idx, int64_t *out_ok, const BinaricBytes **out_val) {
    binaric_cap_require(BINARIC_RES_ARGS, cap);
    if (idx < 0 || idx >= g_prog_argc || !g_prog_argv || !g_prog_argv[idx]) {
        if (out_ok) { *out_ok = 0; }
        if (out_val) { *out_val = &g_empty_bytes; }
        return cap;
    }
    const char *s = g_prog_argv[idx];
    size_t len = strlen(s);
    BinaricBytes *b = (BinaricBytes *)binaric_arena_alloc(sizeof(BinaricBytes));
    if (!b) {
        if (out_ok) { *out_ok = 0; }
        if (out_val) { *out_val = &g_empty_bytes; }
        return cap;
    }
    b->len = (int64_t)len;
    b->data = len > 0u ? (const uint8_t *)s : g_empty_byte;
    if (out_ok) { *out_ok = 1; }
    if (out_val) { *out_val = b; }
    return cap;
}

static int binaric_parse_strict_u64(const char *s) {
    if (!s || s[0] == '\0') { return 0; }
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') { return 0; }
    }
    errno = 0;
    char *end = NULL;
    (void)strtoull(s, &end, 10);
    return errno != ERANGE && end && *end == '\0';
}

static int binaric_parse_strict_i64(const char *s) {
    if (!s || s[0] == '\0') { return 0; }
    const char *p = s;
    if (*p == '-') { p++; }
    if (*p == '\0') { return 0; }
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') { return 0; }
    }
    errno = 0;
    char *end = NULL;
    (void)strtoll(s, &end, 10);
    return errno != ERANGE && end && *end == '\0';
}

static int binaric_match_flag(
    int argc,
    char **argv,
    int *idx,
    const char *flag,
    const char **out_val,
    int *out_missing
) {
    const char *arg = argv[*idx];
    size_t flen = strlen(flag);
    *out_missing = 0;
    if (strcmp(arg, flag) == 0) {
        if (*idx + 1 >= argc) {
            *out_missing = 1;
            return 1;
        }
        *out_val = argv[++(*idx)];
        return 1;
    }
    if (strncmp(arg, flag, flen) == 0 && arg[flen] == '=') {
        *out_val = arg + flen + 1;
        return 1;
    }
    return 0;
}

static int binaric_append_ca(char **acc, const char *path) {
    size_t plen = strlen(path);
    if (!*acc) {
        char *buf = (char *)malloc(plen + 1u);
        if (!buf) { return 0; }
        memcpy(buf, path, plen + 1u);
        *acc = buf;
        return 1;
    }
    size_t alen = strlen(*acc);
    char *buf = (char *)realloc(*acc, alen + 1u + plen + 1u);
    if (!buf) { return 0; }
#ifdef _WIN32
    buf[alen] = ';'; /* a drive letter already has the ':' */
#else
    buf[alen] = ':';
#endif
    memcpy(buf + alen + 1u, path, plen + 1u);
    *acc = buf;
    return 1;
}

static int binaric_push_pos_arg(const char ***arr, int *count, int *cap, const char *val) {
    if (*count == *cap) {
        int ncap = *cap == 0 ? 8 : (*cap * 2);
        const char **n = (const char **)realloc((void *)(*arr), (size_t)ncap * sizeof(const char *));
        if (!n) { return 0; }
        *arr = n;
        *cap = ncap;
    }
    (*arr)[(*count)++] = val;
    return 1;
}

static void binaric_print_cli_help(const char *prog, int has_args_cap, const char *sig_hint) {
    const char *name = (prog && prog[0] != '\0') ? prog : "program";
    if (sig_hint && sig_hint[0] != '\0') {
        printf("usage: %s [host-options] [--] %s\n", name, sig_hint);
    } else {
        printf("usage: %s [host-options] [--]\n", name);
    }
    printf("\nHost options are parsed only before the first non-host argument\n");
    printf("(override matching BINARIC_* environment variables). Pass --binaric-end\n");
    printf("before untrusted leading arguments:\n");
    printf("  --fs-root <dir>         Sandbox root directory (env: BINARIC_FS_ROOT)\n");
    printf("  --tls-cert <pem>        TLS server certificate chain PEM (env: BINARIC_TLS_CERT)\n");
    printf("  --tls-key <pem>         TLS server private key PEM (env: BINARIC_TLS_KEY)\n");
    printf("  --tls-ca <pem>          Extra TLS trust CA PEM, repeatable (env: BINARIC_TLS_CA)\n");
    printf("  --max-tasks <n>         Maximum concurrent spawned tasks (env: BINARIC_MAX_TASKS)\n");
    printf("  --chan-max-msgs <n>     Max queued messages per channel (env: BINARIC_CHAN_MAX_MSGS)\n");
    printf("  --chan-max-bytes <n>    Max queued bytes per channel (env: BINARIC_CHAN_MAX_BYTES)\n");
    printf("  --allow-net <policy>    Root net policy for connect and ping (env: BINARIC_NET_ALLOW)\n");
    printf("  --clock-ms <ms>         Pin wall clock in epoch ms (env: BINARIC_CLOCK_MS)\n");
    printf("  --mono-ns <ns>          Pin monotonic clock in ns (env: BINARIC_MONO_NS)\n");
    printf("  --secret <K=V>          Define secret K (env: BINARIC_SECRET_<K>), repeatable\n");
    printf("  --trace-out <path>      Append trace JSONL records to path (env: BINARIC_TRACE_OUT)\n");
    printf("  --key-slot <name>=<uri> Bind a Cap<KeyStore> slot (software://ephemeral/<label> or file://<path>), repeatable\n");
    printf("  --key-policy <path>     Key-slot manifest JSON (slots, algorithms, optional min_key_tier)\n");
    printf("  --min-key-tier <tier>   Minimum key assurance: software (default), hw-sealed or hw-native\n");
    printf("  --allow-keystore        Grant Cap<KeyStore> with no slots configured\n");
    printf("  --                      Stop parsing host options; pass remaining args verbatim\n");
    if (has_args_cap) {
        printf("  --binaric-end           Stop parsing host options without forwarding this flag\n");
        printf("  --binaric-help          Show this host option help and exit\n");
        printf("  (-h, --help and unknown --flags are forwarded to the program via (cap args);\n");
        printf("   host option parsing stops at the first non-host argument;\n");
        printf("   -- stops parsing host options and forwards -- and remaining args verbatim)\n");
    } else {
        printf("  --binaric-end           Stop parsing host options; pass remaining args verbatim\n");
        printf("  -h, --help, --binaric-help\n");
        printf("                          Show this help and exit\n");
        printf("  (host option parsing stops at the first non-host argument)\n");
    }
}

int binaric_parse_cli(
    int argc,
    char **argv,
    int has_args_cap,
    int expected_pos,
    const char *sig_hint,
    const char ***out_pos_argv,
    int *out_pos_argc
) {
    const char **pos_argv = NULL;
    int pos_argc = 0;
    int pos_cap = 0;
    char *tls_ca_acc = NULL;
    int saw_tls_cert = 0;
    int saw_tls_key = 0;
    int end_of_opts = 0;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!end_of_opts) {
            if (strcmp(arg, "--binaric-end") == 0) {
                end_of_opts = 1;
                continue;
            }
            if (strcmp(arg, "--") == 0) {
                end_of_opts = 1;
                if (!has_args_cap) {
                    continue;
                }
                /* When the root takes (cap args), stop parsing host options AND forward
                 * `--` verbatim into pos_argv so POSIX invocations like
                 * `./bcat -- -not-a-flag.txt` see the literal `--` separator. */
                if (!binaric_push_pos_arg(&pos_argv, &pos_argc, &pos_cap, arg)) {
                    goto cli_oom;
                }
                continue;
            }
            if (strcmp(arg, "--binaric-help") == 0 ||
                (!has_args_cap && (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0))) {
                binaric_print_cli_help(argc > 0 ? argv[0] : "program", has_args_cap, sig_hint);
                free(tls_ca_acc);
                free((void *)pos_argv);
                return 2;
            }
            const char *val = NULL;
            int missing = 0;
            if (binaric_match_flag(argc, argv, &i, "--fs-root", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--fs-root requires a non-empty directory path\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_FS_ROOT", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--tls-cert", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--tls-cert requires a non-empty PEM path\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_TLS_CERT", val, 1) != 0) { goto cli_oom; }
                saw_tls_cert = 1;
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--tls-key", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--tls-key requires a non-empty PEM path\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_TLS_KEY", val, 1) != 0) { goto cli_oom; }
                saw_tls_key = 1;
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--tls-ca", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--tls-ca requires a non-empty PEM path\n");
                    goto cli_err;
                }
                if (!binaric_append_ca(&tls_ca_acc, val)) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--max-tasks", &val, &missing)) {
                if (missing || !binaric_parse_strict_u64(val)) {
                    fprintf(stderr, "--max-tasks requires a non-negative integer\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_MAX_TASKS", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--chan-max-msgs", &val, &missing)) {
                if (missing || !binaric_parse_strict_u64(val)) {
                    fprintf(stderr, "--chan-max-msgs requires a non-negative integer\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_CHAN_MAX_MSGS", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--chan-max-bytes", &val, &missing)) {
                if (missing || !binaric_parse_strict_u64(val)) {
                    fprintf(stderr, "--chan-max-bytes requires a non-negative integer\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_CHAN_MAX_BYTES", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--allow-net", &val, &missing)
                || binaric_match_flag(argc, argv, &i, "--net-allow", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--allow-net requires a policy\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_NET_ALLOW", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--clock-ms", &val, &missing)) {
                if (missing || !binaric_parse_strict_i64(val)) {
                    fprintf(stderr, "--clock-ms requires a signed 64-bit integer\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_CLOCK_MS", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--mono-ns", &val, &missing)) {
                if (missing || !binaric_parse_strict_i64(val)) {
                    fprintf(stderr, "--mono-ns requires a signed 64-bit integer\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_MONO_NS", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--secret", &val, &missing)) {
                if (missing) {
                    fprintf(stderr, "--secret requires KEY=VALUE\n");
                    goto cli_err;
                }
                const char *eq = strchr(val, '=');
                if (!eq || eq == val) {
                    fprintf(stderr, "invalid --secret '%s' (expected KEY=VALUE)\n", val);
                    goto cli_err;
                }
                size_t klen = (size_t)(eq - val);
                char *ekey = (char *)malloc(15u + klen + 1u);
                if (!ekey) { goto cli_oom; }
                memcpy(ekey, "BINARIC_SECRET_", 15u);
                memcpy(ekey + 15u, val, klen);
                ekey[15u + klen] = '\0';
                int rc = setenv(ekey, eq + 1, 1);
                free(ekey);
                if (rc != 0) { goto cli_oom; }
                continue;
            }
            if (strcmp(arg, "--allow-keystore") == 0) {
#ifdef BINARIC_ENABLE_CRYPTO_RT
                (void)binaric_rt_key_allow_keystore();
                g_keystore_granted = 1;
                continue;
#else
                fprintf(stderr, "--allow-keystore: this program was built without the crypto runtime\n");
                goto cli_err;
#endif
            }
            if (binaric_match_flag(argc, argv, &i, "--key-slot", &val, &missing)) {
                const char *eq = (missing || !val) ? NULL : strchr(val, '=');
                if (!eq || eq == val || eq[1] == '\0') {
                    fprintf(stderr, "invalid --key-slot (expected <name>=<uri>)\n");
                    goto cli_err;
                }
#ifdef BINARIC_ENABLE_CRYPTO_RT
                int32_t krc = binaric_rt_key_configure_slot((const uint8_t *)val, (size_t)(eq - val), (const uint8_t *)(eq + 1), strlen(eq + 1));
                if (krc != 0) {
                    fprintf(stderr, "--key-slot %s: rejected (errno %d: invalid slot name, malformed uri, unknown uri scheme or duplicate slot)\n", val, (int)krc);
                    goto cli_err;
                }
                g_keystore_granted = 1;
                continue;
#else
                fprintf(stderr, "--key-slot: this program was built without the crypto runtime\n");
                goto cli_err;
#endif
            }
            if (binaric_match_flag(argc, argv, &i, "--key-policy", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--key-policy requires a non-empty JSON path\n");
                    goto cli_err;
                }
#ifdef BINARIC_ENABLE_CRYPTO_RT
                uint8_t *kmsg = NULL;
                size_t kmsg_len = 0u;
                int32_t krc = binaric_rt_key_load_policy((const uint8_t *)val, strlen(val), &kmsg, &kmsg_len);
                if (krc != 0) {
                    if (kmsg) {
                        fprintf(stderr, "--key-policy %s: %.*s\n", val, (int)kmsg_len, (const char *)kmsg);
                        binaric_rt_free(kmsg, kmsg_len);
                    } else {
                        fprintf(stderr, "--key-policy %s: rejected (errno %d)\n", val, (int)krc);
                    }
                    goto cli_err;
                }
                g_keystore_granted = 1;
                continue;
#else
                fprintf(stderr, "--key-policy: this program was built without the crypto runtime\n");
                goto cli_err;
#endif
            }
            if (binaric_match_flag(argc, argv, &i, "--min-key-tier", &val, &missing)) {
                uint32_t tier = 99u;
                if (!missing && strcmp(val, "software") == 0) { tier = 0u; }
                else if (!missing && strcmp(val, "hw-sealed") == 0) { tier = 1u; }
                else if (!missing && strcmp(val, "hw-native") == 0) { tier = 2u; }
                if (tier == 99u) {
                    fprintf(stderr, "--min-key-tier requires software, hw-sealed or hw-native\n");
                    goto cli_err;
                }
#ifdef BINARIC_ENABLE_CRYPTO_RT
                (void)binaric_rt_key_set_min_tier(tier);
#endif
                continue;
            }
            if (binaric_match_flag(argc, argv, &i, "--trace-out", &val, &missing)) {
                if (missing || val[0] == '\0') {
                    fprintf(stderr, "--trace-out requires a non-empty file path\n");
                    goto cli_err;
                }
                if (setenv("BINARIC_TRACE_OUT", val, 1) != 0) { goto cli_oom; }
                continue;
            }
            if (!has_args_cap && arg[0] == '-' && arg[1] == '-' && arg[2] != '\0') {
                fprintf(
                    stderr,
                    "unknown option '%s' (use '--' before positional arguments starting with '--', or '--help' for usage)\n",
                    arg
                );
                goto cli_err;
            }
            /* First non-host argument ends the host-option prefix. Later argv
             * entries are program arguments even when they look like host flags. */
            end_of_opts = 1;
        }
        if (!binaric_push_pos_arg(&pos_argv, &pos_argc, &pos_cap, arg)) {
            goto cli_oom;
        }
    }

    if (tls_ca_acc) {
        if (setenv("BINARIC_TLS_CA", tls_ca_acc, 1) != 0) { goto cli_oom; }
        free(tls_ca_acc);
        tls_ca_acc = NULL;
    }
    if (saw_tls_cert || saw_tls_key) {
        const char *cert = getenv("BINARIC_TLS_CERT");
        const char *key = getenv("BINARIC_TLS_KEY");
        if (!cert || cert[0] == '\0' || !key || key[0] == '\0') {
            fprintf(stderr, "--tls-cert and --tls-key must be given together\n");
            goto cli_err;
        }
    }
    if (!has_args_cap && pos_argc != expected_pos) {
        fprintf(
            stderr,
            "expected %d positional argument(s), got %d (run with --help for usage)\n",
            expected_pos,
            pos_argc
        );
        goto cli_err;
    }
    if (has_args_cap && pos_argc < expected_pos) {
        fprintf(
            stderr,
            "expected at least %d positional argument(s), got %d (run with --binaric-help for host options)\n",
            expected_pos,
            pos_argc
        );
        goto cli_err;
    }

    *out_pos_argv = pos_argv;
    *out_pos_argc = pos_argc;
    return 0;

cli_oom:
    fprintf(stderr, "out of memory while parsing CLI arguments\n");
cli_err:
    free(tls_ca_acc);
    free((void *)pos_argv);
    return 1;
}


/* --- v0.34 channel backpressure and typed channels ------------------------ */

static int binaric_chan_never_fits(const BinaricChan *ch, size_t len) {
    return ch->max_msgs == 0u || len > ch->max_bytes;
}

static int binaric_chan_fits(const BinaricChan *ch, size_t len) {
    return ch->q_len < ch->max_msgs && len <= ch->max_bytes && ch->q_bytes <= ch->max_bytes - len;
}

/* Park until the queue has room, the last receiver closes, or deadlock.
 * Caller holds ch->mu on entry and keeps it on a 0 return; on error the lock is released.
 * Returns 0, EPIPE (32), ENOBUFS (105) or EDEADLK (35). */
static int binaric_chan_wait_space_locked(BinaricChan *ch, size_t len) {
    uint64_t key = BINARIC_SEND_KEY(ch->id);
    for (;;) {
        if (ch->live_rx == 0u) { return 32; }
        if (binaric_chan_never_fits(ch, len)) { return 105; }
        if (binaric_chan_fits(ch, len)) { return 0; }
        pthread_mutex_lock(&g_sched.mu);
        if (g_sched.runnable > 0u) { g_sched.runnable--; }
        binaric_sched_vec_add(&g_sched.blocked, key, ch, 1u);
        BinaricChan **rel = NULL;
        size_t rel_n = binaric_sched_declare_locked(&rel);
        if (rel_n > 0u) {
            (void)binaric_sched_vec_consume(&g_sched.released, key);
            pthread_mutex_unlock(&g_sched.mu);
            pthread_mutex_unlock(&ch->mu);
            binaric_sched_notify_released(rel, rel_n);
            return 35;
        }
        pthread_mutex_unlock(&g_sched.mu);
        ch->send_waiting++;
        for (;;) {
            pthread_cond_wait(&ch->send_cv, &ch->mu);
            ch->send_waiting--;
            pthread_mutex_lock(&g_sched.mu);
            if (binaric_sched_vec_consume(&g_sched.released, key)) {
                pthread_mutex_unlock(&g_sched.mu);
                pthread_mutex_unlock(&ch->mu);
                return 35;
            }
            if (binaric_sched_vec_consume(&g_sched.woken, key)) {
                pthread_mutex_unlock(&g_sched.mu);
                break;
            }
            pthread_mutex_unlock(&g_sched.mu);
            ch->send_waiting++;
        }
    }
}

int64_t binaric_chan_send_wait(int64_t tx_tok, const BinaricBytes *msg, int64_t *out_ok, int64_t *out_err) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_TX, tx_tok);
    if (!ch) { *out_ok = 0; *out_err = 9; return tx_tok; }
    if (msg && msg->len < 0) {
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 22; return tx_tok;
    }
    size_t len = (msg && msg->len > 0 && msg->data) ? (size_t)msg->len : 0u;
    pthread_mutex_lock(&ch->mu);
    int err = binaric_chan_wait_space_locked(ch, len);
    if (err != 0) {
        if (err != 35) { pthread_mutex_unlock(&ch->mu); }
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = err; return tx_tok;
    }
    BinaricChanMsg *node = (BinaricChanMsg *)calloc(1u, sizeof(BinaricChanMsg));
    uint8_t *buf = len > 0u ? (uint8_t *)malloc(len) : NULL;
    if (!node || (len > 0u && !buf)) {
        free(buf); free(node);
        pthread_mutex_unlock(&ch->mu);
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 12; return tx_tok;
    }
    if (len > 0u) { memcpy(buf, msg->data, len); }
    node->data = buf;
    node->len = len;
    if (ch->tail) { ch->tail->next = node; } else { ch->head = node; }
    ch->tail = node;
    ch->q_len++;
    ch->q_bytes += len;
    binaric_chan_wake_one_locked(ch);
    pthread_mutex_unlock(&ch->mu);
    binaric_chan_unref(ch);
    *out_ok = 1; *out_err = 0;
    return tx_tok;
}

int64_t binaric_chan_new_t(int64_t stok, void *drop_fn, const BinaricSum **out_sum) {
    int64_t r = binaric_chan_new(stok, out_sum);
    if (!out_sum || !*out_sum || (*out_sum)->tag != 0 || !(*out_sum)->fields) { return r; }
    int64_t tx = (int64_t)(*out_sum)->fields[0];
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_TX, tx);
    if (ch) {
        ch->drop_fn = (BinaricChanDropFn)drop_fn;
        binaric_chan_unref(ch);
    }
    return r;
}

/* `wait` 0 is chan_send_t (ENOBUFS when full); 1 is chan_send_wait_t.
 * On failure the caller still owns `arena` and the original value. */
int64_t binaric_chan_send_typed(int64_t tx_tok, uint64_t val, BinaricArena *arena, int64_t accounted, int64_t wait, int64_t *out_ok, int64_t *out_err) {
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_TX, tx_tok);
    if (!ch) { *out_ok = 0; *out_err = 9; return tx_tok; }
    size_t len = accounted > 0 ? (size_t)accounted : 0u;
    pthread_mutex_lock(&ch->mu);
    int err = 0;
    if (wait) {
        err = binaric_chan_wait_space_locked(ch, len);
        if (err == 35) {
            binaric_chan_unref(ch);
            *out_ok = 0; *out_err = 35; return tx_tok;
        }
    } else if (ch->live_rx == 0u) {
        err = 32;
    } else if (!binaric_chan_fits(ch, len)) {
        err = 105;
    }
    if (err != 0) {
        pthread_mutex_unlock(&ch->mu);
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = err; return tx_tok;
    }
    BinaricChanMsg *node = (BinaricChanMsg *)calloc(1u, sizeof(BinaricChanMsg));
    if (!node) {
        pthread_mutex_unlock(&ch->mu);
        binaric_chan_unref(ch);
        *out_ok = 0; *out_err = 12; return tx_tok;
    }
    node->is_typed = 1;
    node->val = val;
    node->len = len;
    if (arena) {
        node->msg_arena = *arena;
        arena->head = NULL;
        arena->min_cap = 0u;
    }
    if (ch->tail) { ch->tail->next = node; } else { ch->head = node; }
    ch->tail = node;
    ch->q_len++;
    ch->q_bytes += len;
    binaric_chan_wake_one_locked(ch);
    pthread_mutex_unlock(&ch->mu);
    binaric_chan_unref(ch);
    *out_ok = 1; *out_err = 0;
    return tx_tok;
}

/* Pops a typed message. On success `out_arena` owns the message arena. */
int64_t binaric_chan_recv_typed(int64_t rx_tok, int64_t try_only, uint64_t *out_val, BinaricArena *out_arena, int64_t *out_ok, int64_t *out_err) {
    if (out_val) { *out_val = 0; }
    if (out_arena) { out_arena->head = NULL; out_arena->min_cap = 0u; }
    BinaricChan *ch = binaric_cap_ref_chan(BINARIC_RES_RX, rx_tok);
    if (!ch) { *out_ok = 0; *out_err = 9; return rx_tok; }
    pthread_mutex_lock(&ch->mu);
    for (;;) {
        BinaricChanMsg *node = binaric_chan_pop_locked(ch);
        if (node) {
            binaric_chan_wake_senders_locked(ch);
            pthread_mutex_unlock(&ch->mu);
            binaric_chan_unref(ch);
            if (out_val) { *out_val = node->val; }
            if (out_arena) { *out_arena = node->msg_arena; }
            else { binaric_arena_destroy(&node->msg_arena); }
            free(node);
            *out_ok = 1; *out_err = 0;
            return rx_tok;
        }
        if (try_only) {
            size_t live_tx = ch->live_tx;
            pthread_mutex_unlock(&ch->mu);
            binaric_chan_unref(ch);
            *out_ok = 0; *out_err = live_tx == 0u ? 32 : 11;
            return rx_tok;
        }
        if (ch->live_tx == 0u) {
            pthread_mutex_unlock(&ch->mu);
            binaric_chan_unref(ch);
            *out_ok = 0; *out_err = 32;
            return rx_tok;
        }
        pthread_mutex_lock(&g_sched.mu);
        if (g_sched.runnable > 0u) { g_sched.runnable--; }
        binaric_sched_vec_add(&g_sched.blocked, BINARIC_RECV_KEY(ch->id), ch, 1u);
        BinaricChan **rel = NULL;
        size_t rel_n = binaric_sched_declare_locked(&rel);
        if (rel_n > 0u) {
            (void)binaric_sched_vec_consume(&g_sched.released, BINARIC_RECV_KEY(ch->id));
            pthread_mutex_unlock(&g_sched.mu);
            pthread_mutex_unlock(&ch->mu);
            binaric_sched_notify_released(rel, rel_n);
            binaric_chan_unref(ch);
            *out_ok = 0; *out_err = 35;
            return rx_tok;
        }
        pthread_mutex_unlock(&g_sched.mu);
        ch->waiting++;
        for (;;) {
            pthread_cond_wait(&ch->cv, &ch->mu);
            ch->waiting--;
            pthread_mutex_lock(&g_sched.mu);
            if (binaric_sched_vec_consume(&g_sched.released, BINARIC_RECV_KEY(ch->id))) {
                pthread_mutex_unlock(&g_sched.mu);
                pthread_mutex_unlock(&ch->mu);
                binaric_chan_unref(ch);
                *out_ok = 0; *out_err = 35;
                return rx_tok;
            }
            if (binaric_sched_vec_consume(&g_sched.woken, BINARIC_RECV_KEY(ch->id))) {
                pthread_mutex_unlock(&g_sched.mu);
                break;
            }
            pthread_mutex_unlock(&g_sched.mu);
            ch->waiting++;
        }
    }
}

/* --- v0.34 unprivileged echo-only ping ------------------------------------ */

static int binaric_policy_allows_host(const BinaricNetPolicy *pol, const char *host) {
    if (!pol) { return 1; }
    if (pol->kind == BINARIC_NET_HOST) { return strcmp(pol->host, host) == 0; }
    uint8_t ip[16];
    if (inet_pton(AF_INET, host, ip) == 1) { return binaric_policy_allows_ip(pol, AF_INET, ip); }
    if (inet_pton(AF_INET6, host, ip) == 1) { return binaric_policy_allows_ip(pol, AF_INET6, ip); }
    return 0;
}

static int binaric_root_policy(BinaricNetPolicy *out) {
    const char *raw = getenv("BINARIC_NET_ALLOW");
    if (!raw || raw[0] == '\0' || strcmp(raw, "any") == 0 || strcmp(raw, "*") == 0) { return 0; }
    BinaricBytes b;
    b.len = (int64_t)strlen(raw);
    b.data = (const uint8_t *)raw;
    int err = 0;
    BinaricNetPolicy *pol = binaric_parse_net_policy(&b, &err);
    if (!pol) { return 0; }
    *out = *pol;
    free(pol);
    return 1;
}

static uint16_t binaric_icmp_cksum(const uint8_t *data, size_t n) {
    uint32_t sum = 0u;
    size_t i = 0u;
    while (i + 1u < n) {
        sum += ((uint32_t)data[i] << 8) | data[i + 1u];
        i += 2u;
    }
    if (i < n) { sum += (uint32_t)data[i] << 8; }
    while (sum >> 16) { sum = (sum & 0xffffu) + (sum >> 16); }
    return (uint16_t)~sum;
}

#ifdef _WIN32
static int binaric_icmp_one(const struct sockaddr *sa, int salen, int64_t timeout_ms, int64_t *rtt_us, int *err) {
    (void)salen;
    int64_t start = binaric_deadline_now();
    HANDLE h;
    DWORD n = 0u;
    uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t reply[256];
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        h = IcmpCreateFile();
        if (h == INVALID_HANDLE_VALUE) { *err = 13; return -1; }
        n = IcmpSendEcho(h, in->sin_addr.s_addr, payload, (WORD)sizeof(payload), NULL, reply, (DWORD)sizeof(reply), (DWORD)(timeout_ms < 1 ? 1 : timeout_ms));
        IcmpCloseHandle(h);
        if (n == 0u) {
            DWORD st = GetLastError();
            if (st == 11010u) { *err = 110; }
            else if (st == 11002u) { *err = 101; }
            else if (st == 11003u || st == 11013u) { *err = 113; }
            else { *err = 110; }
            return -1;
        }
        ICMP_ECHO_REPLY *rep = (ICMP_ECHO_REPLY *)reply;
        if (rep->Status != 0u) {
            if (rep->Status == 11010u) { *err = 110; }
            else if (rep->Status == 11002u) { *err = 101; }
            else if (rep->Status == 11003u || rep->Status == 11013u) { *err = 113; }
            else { *err = 110; }
            return -1;
        }
    } else if (sa->sa_family == AF_INET6) {
        struct sockaddr_in6 src, dst;
        memset(&src, 0, sizeof(src));
        src.sin6_family = AF_INET6;
        memcpy(&dst, sa, sizeof(dst));
        h = Icmp6CreateFile();
        if (h == INVALID_HANDLE_VALUE) { *err = 13; return -1; }
        n = Icmp6SendEcho2(h, NULL, NULL, NULL, &src, &dst, payload, (USHORT)sizeof(payload), NULL, reply, (DWORD)sizeof(reply), (DWORD)(timeout_ms < 1 ? 1 : timeout_ms));
        IcmpCloseHandle(h);
        if (n == 0u) { *err = GetLastError() == 11010u ? 110 : 110; return -1; }
        ICMPV6_ECHO_REPLY *rep = (ICMPV6_ECHO_REPLY *)reply;
        if (rep->Status != 0u) { *err = rep->Status == 11003u ? 113 : 110; return -1; }
    } else {
        *err = 22;
        return -1;
    }
    int64_t us = (binaric_deadline_now() - start) / 1000;
    *rtt_us = us < 0 ? 0 : us;
    *err = 0;
    return 0;
}
#else
#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

static int binaric_icmp_one(const struct sockaddr *sa, int salen, int64_t timeout_ms, int64_t *rtt_us, int *err) {
    int v6 = sa->sa_family == AF_INET6;
    int fd = socket(sa->sa_family, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    if (fd < 0) {
        *err = (errno == EPERM || errno == EACCES) ? 13 : errno;
        return -1;
    }
    static uint64_t seq_ctr = 1;
    uint64_t n = seq_ctr++;
    uint16_t seq = (uint16_t)n;
    uint8_t token[8];
    uint64_t mixed = n ^ ((uint64_t)getpid() << 17);
    memcpy(token, &mixed, 8);
    uint8_t pkt[16];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = v6 ? 128 : 8;
    pkt[6] = (uint8_t)(seq >> 8);
    pkt[7] = (uint8_t)seq;
    memcpy(pkt + 8, token, 8);
    if (!v6) {
        uint16_t c = binaric_icmp_cksum(pkt, sizeof(pkt));
        pkt[2] = (uint8_t)(c >> 8);
        pkt[3] = (uint8_t)c;
    }
    int64_t start = binaric_deadline_now();
    int64_t deadline = start + timeout_ms * 1000000;
    if (sendto(fd, pkt, sizeof(pkt), 0, sa, (socklen_t)salen) < 0) {
        *err = (errno == EPERM || errno == EACCES) ? 13 : errno;
        close(fd);
        return -1;
    }
    uint8_t buf[1500];
    for (;;) {
        int64_t left = deadline - binaric_deadline_now();
        if (left <= 0) { close(fd); *err = 110; return -1; }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int ms = (int)(left / 1000000);
        if (ms < 1) { ms = 1; }
        int ready = poll(&pfd, 1, ms);
        if (ready < 0) {
            if (errno == EINTR) { continue; }
            *err = errno; close(fd); return -1;
        }
        if (ready == 0) { close(fd); *err = 110; return -1; }
        ssize_t got = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (got < 0) {
            if (errno == EINTR) { continue; }
            *err = errno; close(fd); return -1;
        }
        size_t off = 0u;
#ifdef __APPLE__
        if (!v6) {
            if (got < 20) { continue; }
            size_t ihl = (size_t)(buf[0] & 0x0f) * 4u;
            if (ihl < 20u || ihl > (size_t)got) { continue; }
            off = ihl;
        }
#endif
        if ((size_t)got < off + 16u) { continue; }
        const uint8_t *icmp = buf + off;
        uint8_t want = v6 ? 129 : 0;
        if (icmp[0] != want || icmp[1] != 0) { continue; }
        uint16_t got_seq = (uint16_t)(((uint16_t)icmp[6] << 8) | icmp[7]);
        if (got_seq != seq) { continue; }
        if (memcmp(icmp + 8, token, 8) != 0) { continue; }
        int64_t us = (binaric_deadline_now() - start) / 1000;
        close(fd);
        *rtt_us = us < 0 ? 0 : us;
        *err = 0;
        return 0;
    }
}
#endif

static void binaric_ping_host(const char *host, int64_t timeout_ms, const BinaricNetPolicy *scope, int64_t *out_ok, int64_t *out_rtt, int64_t *out_err) {
    BinaricNetPolicy root;
    int has_root = binaric_root_policy(&root);
    if ((scope && !binaric_policy_allows_host(scope, host)) || (has_root && !binaric_policy_allows_host(&root, host))) {
        *out_ok = 0; *out_rtt = 0; *out_err = 13; return;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    int64_t deadline = binaric_deadline_now() + timeout_ms * 1000000;
    int gai = getaddrinfo(host, NULL, &hints, &res);
    if (gai != 0 || !res) { *out_ok = 0; *out_rtt = 0; *out_err = 2; return; }
    int err = 2;
    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        const uint8_t *ip = NULL;
        int fam = 0;
        if (rp->ai_family == AF_INET) {
            ip = (const uint8_t *)&((struct sockaddr_in *)rp->ai_addr)->sin_addr;
            fam = AF_INET;
        } else if (rp->ai_family == AF_INET6) {
            ip = (const uint8_t *)&((struct sockaddr_in6 *)rp->ai_addr)->sin6_addr;
            fam = AF_INET6;
        } else {
            continue;
        }
        if ((scope && !binaric_policy_allows_ip(scope, fam, ip)) || (has_root && !binaric_policy_allows_ip(&root, fam, ip))) {
            err = 13;
            continue;
        }
        int64_t left_ns = deadline - binaric_deadline_now();
        if (left_ns <= 0) { err = 110; break; }
        int64_t left_ms = left_ns / 1000000;
        if (left_ms < 1) { left_ms = 1; }
        int64_t rtt = 0;
        int one = 0;
        if (binaric_icmp_one(rp->ai_addr, (int)rp->ai_addrlen, left_ms, &rtt, &one) == 0) {
            freeaddrinfo(res);
            *out_ok = 1; *out_rtt = rtt; *out_err = 0;
            return;
        }
        err = one;
    }
    freeaddrinfo(res);
    *out_ok = 0; *out_rtt = 0; *out_err = err;
}

static int binaric_ping_args(const BinaricBytes *host, int64_t timeout_ms, char **out_host) {
    *out_host = NULL;
    if (timeout_ms < 1 || timeout_ms > 60000) { return 22; }
    int err = 22;
    size_t n = 0u;
    char *h = binaric_cstr_from_bytes(host, &n, &err);
    if (!h) { return err ? err : 22; }
    if (n == 0u) { free(h); return 22; }
    *out_host = h;
    return 0;
}

int64_t binaric_net_ping(int64_t ntok, const BinaricBytes *host, int64_t timeout_ms, int64_t *out_ok, int64_t *out_rtt, int64_t *out_err) {
    char *h = NULL;
    int bad = binaric_ping_args(host, timeout_ms, &h);
    if (bad) { *out_ok = 0; *out_rtt = 0; *out_err = bad; return ntok; }
    binaric_cap_require(BINARIC_RES_NET, ntok);
    binaric_ping_host(h, timeout_ms, NULL, out_ok, out_rtt, out_err);
    free(h);
    return ntok;
}

int64_t binaric_net_scoped_ping(int64_t stok, const BinaricBytes *host, int64_t timeout_ms, int64_t *out_ok, int64_t *out_rtt, int64_t *out_err) {
    char *h = NULL;
    int bad = binaric_ping_args(host, timeout_ms, &h);
    if (bad) { *out_ok = 0; *out_rtt = 0; *out_err = bad; return stok; }
    BinaricNetPolicy pol;
    int has = 0;
    pthread_mutex_lock(&g_cap_mu);
    int idx = binaric_cap_find_locked(BINARIC_RES_NET_SCOPED, stok);
    if (idx < 0) {
        pthread_mutex_unlock(&g_cap_mu);
        free(h);
        *out_ok = 0; *out_rtt = 0; *out_err = 9;
        return stok;
    }
    if (g_caps[idx].policy) { memcpy(&pol, g_caps[idx].policy, sizeof(pol)); has = 1; }
    pthread_mutex_unlock(&g_cap_mu);
    if (!has) {
        free(h);
        *out_ok = 0; *out_rtt = 0; *out_err = 9;
        return stok;
    }
    binaric_ping_host(h, timeout_ms, &pol, out_ok, out_rtt, out_err);
    free(h);
    return stok;
}
