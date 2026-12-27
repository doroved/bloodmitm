// BloodMITM: lightweight HTTP/HTTPS MITM debugging proxy engine for Blood.
// Generates a local Root CA (~/.bloodmitm/ca.crt) and dynamically signs leaf
// certificates per hostname using OpenSSL 3 (EC P-256) for instant TLS handshakes.

#include "compat.h"
#ifdef __APPLE__
#include <libproc.h>
#endif
#ifdef _WIN32
#include <iphlpapi.h>
#include <wininet.h>
#endif

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

enum {
    BP_MAX_EXCHANGES = 512,
    BP_MAX_CERTS     = 256,
    BP_MAX_BODY      = 512 * 1024,
    BP_MAX_HEADERS   = 32 * 1024,
};

// Field IDs for bp_text()
enum {
    BP_F_METHOD      = 0,
    BP_F_SCHEME      = 1,
    BP_F_HOST        = 2,
    BP_F_PATH        = 3,
    BP_F_REQ_HEADERS = 4,
    BP_F_REQ_BODY    = 5,
    BP_F_RES_HEADERS = 6,
    BP_F_RES_BODY    = 7,
    BP_F_ERROR       = 8,
    BP_F_CONTENT_TYPE = 9,
    BP_F_PROC_NAME   = 10,
    BP_F_TIME        = 11,
};

extern uint32_t bp_icon_for_path(const char *path);

typedef struct {
    uint64_t id;
    uint32_t status;
    uint32_t duration_ms;
    uint32_t decrypted;
    uint32_t req_body_len;
    uint32_t res_body_len;
    uint32_t proc_pid;
    uint32_t proc_kind;
    uint32_t icon_id;
    char method[16];
    char scheme[8];
    char host[256];
    char path[1024];
    char content_type[128];
    char proc_name[64];
    char time_str[16];
    char *req_headers;
    char *req_body;
    char *res_headers;
    char *res_body;
    char *error;
} Exchange;

typedef struct {
    char host[256];
    X509 *cert;
    EVP_PKEY *key;
} CertEntry;

typedef struct {
    int fd;
    SSL *ssl;
} Conn;

typedef struct {
    uint32_t pid;
    uint32_t kind;
    uint32_t icon_id;
    char name[64];
} ProcInfo;

typedef struct {
    int fd;
    uint16_t peer_port;
} ClientArg;

static uint32_t classify_proc(const char *name, const char *path) {
    if (bm_strcasestr(name, "curl") || bm_strcasestr(name, "wget") || bm_strcasestr(name, "python") ||
        bm_strcasestr(name, "node") || bm_strcasestr(name, "ruby") || bm_strcasestr(name, "go") ||
        bm_strcasestr(name, "http") || bm_strcasestr(name, "zsh") || bm_strcasestr(name, "bash") ||
        bm_strcasestr(name, "git") || bm_strcasestr(name, "cargo") || bm_strcasestr(name, "blood")) {
        return 2; // CLI
    }
    if (bm_strcasestr(name, "Ardia") || bm_strcasestr(name, "Safari") || bm_strcasestr(name, "Chrome") ||
        bm_strcasestr(name, "Chromium") || bm_strcasestr(name, "Firefox") || bm_strcasestr(name, "Arc") ||
        bm_strcasestr(name, "Brave") || bm_strcasestr(name, "Edge") || bm_strcasestr(name, "Opera") ||
        bm_strcasestr(name, "WebKit")) {
        return 1; // Browser
    }
    if (bm_strcasestr(name, "Antigravity") || bm_strcasestr(name, "Code") || bm_strcasestr(name, "Cursor") ||
        bm_strcasestr(name, "Zed") || bm_strcasestr(name, "Xcode") || bm_strcasestr(name, "opencode") ||
        bm_strcasestr(name, "IntelliJ") || bm_strcasestr(name, "PyCharm")) {
        return 3; // IDE / Dev
    }
    if (bm_strcasestr(name, "nsurl") || bm_strcasestr(name, "cloudd") || bm_strcasestr(name, "trustd") ||
        bm_strcasestr(path, "/System/") || bm_strcasestr(path, "/usr/libexec/")) {
        return 4; // System daemon
    }
    return 5; // Desktop App
}

static void find_client_proc(uint16_t client_port, uint16_t proxy_port, ProcInfo *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->name, sizeof(out->name), "unknown");
    if (client_port == 0) return;

#ifdef __APPLE__
    int my_pid = getpid();
    int npids = proc_listallpids(NULL, 0);
    if (npids <= 0) return;
    int max_pids = npids + 256;
    pid_t *pids = malloc((size_t)max_pids * sizeof(pid_t));
    if (!pids) return;
    int count = proc_listallpids(pids, max_pids * (int)sizeof(pid_t));
    if (count > max_pids) count = max_pids;
    int want_lport = htons(client_port);
    int want_fport = htons(proxy_port);

    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (pid <= 0 || pid == my_pid) continue;
        int fd_buf_sz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (fd_buf_sz <= 0) continue;
        struct proc_fdinfo *fds = malloc((size_t)fd_buf_sz);
        if (!fds) continue;
        int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, fd_buf_sz);
        int nfds = got / (int)sizeof(struct proc_fdinfo);
        bool matched = false;
        for (int f = 0; f < nfds; f++) {
            if (fds[f].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            if (proc_pidfdinfo(pid, fds[f].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si)) != (int)sizeof(si)) continue;
            if (si.psi.soi_kind != SOCKINFO_TCP) continue;
            int lp = si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport;
            int fp = si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport;
            if (lp == want_lport && fp == want_fport) {
                matched = true;
                break;
            }
        }
        free(fds);
        if (matched) {
            out->pid = (uint32_t)pid;
            char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
            char icon_path[PROC_PIDPATHINFO_MAXSIZE] = {0};
            proc_pidpath(pid, path, sizeof(path));
            snprintf(icon_path, sizeof(icon_path), "%s", path);
            // Prefer outer .app bundle name & icon (e.g. /Applications/Ardia.app)
            const char *app_dot = strstr(path, ".app/");
            if (app_dot) {
                size_t bundle_len = (size_t)((app_dot + 4) - path);
                if (bundle_len < sizeof(icon_path)) {
                    memcpy(icon_path, path, bundle_len);
                    icon_path[bundle_len] = '\0';
                }
                const char *slash = app_dot;
                while (slash > path && *slash != '/') slash--;
                if (*slash == '/') slash++;
                size_t n = (size_t)(app_dot - slash);
                if (n > 0 && n < sizeof(out->name)) {
                    memcpy(out->name, slash, n);
                    out->name[n] = '\0';
                }
            }
            if (strcmp(out->name, "unknown") == 0) {
                char pname[64] = {0};
                if (proc_name(pid, pname, sizeof(pname)) > 0 && pname[0]) {
                    snprintf(out->name, sizeof(out->name), "%s", pname);
                } else if (path[0]) {
                    const char *base = strrchr(path, '/');
                    snprintf(out->name, sizeof(out->name), "%s", base ? base + 1 : path);
                }
            }
            out->kind = classify_proc(out->name, path);
            out->icon_id = bp_icon_for_path(icon_path);
            break;
        }
    }
    free(pids);
#elif defined(_WIN32)
    DWORD sz = 0;
    GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (sz == 0) return;
    MIB_TCPTABLE_OWNER_PID *tbl = (MIB_TCPTABLE_OWNER_PID *)malloc(sz);
    if (!tbl) return;
    if (GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        DWORD want_lp = htons(client_port);
        DWORD want_rp = htons(proxy_port);
        for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
            if ((tbl->table[i].dwLocalPort & 0xFFFF) == want_lp &&
                (tbl->table[i].dwRemotePort & 0xFFFF) == want_rp) {
                DWORD pid = tbl->table[i].dwOwningPid;
                out->pid = (uint32_t)pid;
                HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (hp) {
                    char path[MAX_PATH] = {0};
                    DWORD plen = sizeof(path);
                    if (QueryFullProcessImageNameA(hp, 0, path, &plen)) {
                        const char *base = strrchr(path, '\\');
                        snprintf(out->name, sizeof(out->name), "%s", base ? base + 1 : path);
                        out->kind = classify_proc(out->name, path);
                        out->icon_id = bp_icon_for_path(path);
                    }
                    CloseHandle(hp);
                }
                break;
            }
        }
    }
    free(tbl);
#else
    (void)proxy_port;
    out->kind = 5;
#endif
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buf;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ca_lock = PTHREAD_MUTEX_INITIALIZER;

static Exchange g_exchanges[BP_MAX_EXCHANGES];
static uint32_t g_count = 0;
static uint64_t g_next_id = 1;
static uint64_t g_seq = 1;

static volatile int g_running = 0;
static volatile int g_mitm = 1;
static volatile int g_recording = 1;
static int g_listen_fd = -1;
static uint32_t g_port = 0;
static pthread_t g_accept_thread;

static X509 *g_ca_cert = NULL;
static EVP_PKEY *g_ca_key = NULL;
static char g_ca_path[1024] = {0};
// 0 = not installed, 1 = waiting for macOS dialog, 2 = installed, 3 = failed/cancelled
static volatile uint32_t g_ca_status = 0;

// System proxy state (macOS networksetup)
// 0 = OFF, 1 = busy, 2 = ON (our port), 3 = ON (other server/port), 4 = error
static volatile uint32_t g_sys_proxy_status = 0;
static volatile int g_we_enabled_sys_proxy = 0;
static char g_net_service[128] = "Wi-Fi";
static pthread_mutex_t g_sys_lock = PTHREAD_MUTEX_INITIALIZER;

// Upstream proxy chaining (0 = direct, 1 = HTTP CONNECT, 2 = SOCKS5)
static pthread_mutex_t g_up_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_up_kind = 0;
static char g_up_host[256] = {0};
static uint16_t g_up_port = 0;
static char g_up_url[320] = {0};

static CertEntry g_cert_cache[BP_MAX_CERTS];
static size_t g_cert_count = 0;

static uint64_t now_ms(void) {
    return bm_now_ms();
}

static void buf_free(Buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool buf_push(Buf *b, const void *src, size_t n) {
    if (n == 0) return true;
    if (b->len + n + 1 > b->cap) {
        size_t next = b->cap ? b->cap * 2 : 4096;
        while (next < b->len + n + 1) next *= 2;
        char *p = realloc(b->data, next);
        if (!p) return false;
        b->data = p;
        b->cap = next;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

static char *dup_str_limit(const char *s, size_t len, size_t limit) {
    if (!s) return strdup("");
    if (len > limit) len = limit;
    char *out = malloc(len + 1);
    if (!out) return NULL;
    memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static void exchange_free(Exchange *e) {
    free(e->req_headers);
    free(e->req_body);
    free(e->res_headers);
    free(e->res_body);
    free(e->error);
    memset(e, 0, sizeof(*e));
}

static uint64_t record_exchange(Exchange *src) {
    if (!g_recording) {
        exchange_free(src);
        return 0;
    }
    time_t now = time(NULL);
    struct tm tm_now;
    bm_localtime(&now, &tm_now);
    snprintf(src->time_str, sizeof(src->time_str), "%02d:%02d:%02d", tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);
    pthread_mutex_lock(&g_lock);
    uint64_t id = g_next_id++;
    src->id = id;
    if (g_count == BP_MAX_EXCHANGES) {
        exchange_free(&g_exchanges[0]);
        memmove(&g_exchanges[0], &g_exchanges[1], sizeof(Exchange) * (BP_MAX_EXCHANGES - 1));
        g_count--;
    }
    g_exchanges[g_count++] = *src;
    g_seq++;
    pthread_mutex_unlock(&g_lock);
    return id;
}

static void finish_exchange(uint64_t id, uint32_t status, uint32_t duration_ms, const char *ct,
                            char *res_headers, char *res_body, uint32_t res_body_len, char *err) {
    if (id == 0) {
        free(res_headers);
        free(res_body);
        free(err);
        return;
    }
    pthread_mutex_lock(&g_lock);
    for (uint32_t i = g_count; i > 0; i--) {
        Exchange *e = &g_exchanges[i - 1];
        if (e->id == id) {
            e->status = status;
            e->duration_ms = duration_ms;
            if (ct && ct[0]) snprintf(e->content_type, sizeof(e->content_type), "%s", ct);
            free(e->res_headers); e->res_headers = res_headers;
            free(e->res_body);    e->res_body = res_body;
            e->res_body_len = res_body_len;
            free(e->error);       e->error = err;
            g_seq++;
            pthread_mutex_unlock(&g_lock);
            return;
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(res_headers);
    free(res_body);
    free(err);
}

// ── Root CA & Dynamic Leaf Certificates ─────────────────────────────────────

static bool add_ext(X509 *cert, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    if (!ex) return false;
    bool ok = X509_add_ext(cert, ex, -1) == 1;
    X509_EXTENSION_free(ex);
    return ok;
}

static bool init_root_ca(void) {
    pthread_mutex_lock(&g_ca_lock);
    if (g_ca_cert && g_ca_key) {
        pthread_mutex_unlock(&g_ca_lock);
        return true;
    }

    const char *home = bm_home_dir();
    if (!home) home = "/tmp";
    char dir[1024], key_path[1024];
    snprintf(dir, sizeof(dir), "%s/.bloodmitm", home);
    bm_mkdir(dir);
    snprintf(g_ca_path, sizeof(g_ca_path), "%s/ca.crt", dir);
    snprintf(key_path, sizeof(key_path), "%s/ca.key", dir);

    // Try loading existing CA (BIO_new_file avoids Windows OPENSSL_Applink crash)
    BIO *bc = BIO_new_file(g_ca_path, "r");
    BIO *bk = BIO_new_file(key_path, "r");
    if (bc && bk) {
        g_ca_cert = PEM_read_bio_X509(bc, NULL, NULL, NULL);
        g_ca_key = PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL);
    }
    if (bc) BIO_free(bc);
    if (bk) BIO_free(bk);

    if (g_ca_cert && g_ca_key) {
        pthread_mutex_unlock(&g_ca_lock);
        return true;
    }

    // Generate a fresh EC P-256 Root CA
    if (g_ca_cert) { X509_free(g_ca_cert); g_ca_cert = NULL; }
    if (g_ca_key) { EVP_PKEY_free(g_ca_key); g_ca_key = NULL; }

    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    X509 *cert = X509_new();
    if (!pkey || !cert) {
        if (pkey) EVP_PKEY_free(pkey);
        if (cert) X509_free(cert);
        pthread_mutex_unlock(&g_ca_lock);
        return false;
    }

    X509_set_version(cert, 2); // X.509 v3
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -86400L);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3650L * 86400L);
    X509_set_pubkey(cert, pkey);

    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (const unsigned char *)"BloodMITM", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"BloodMITM Local Root CA", -1, -1, 0);
    X509_set_issuer_name(cert, name);

    add_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign");
    add_ext(cert, cert, NID_subject_key_identifier, "hash");

    if (X509_sign(cert, pkey, EVP_sha256()) == 0) {
        EVP_PKEY_free(pkey);
        X509_free(cert);
        pthread_mutex_unlock(&g_ca_lock);
        return false;
    }

    BIO *out_c = BIO_new_file(g_ca_path, "w");
    if (out_c) { PEM_write_bio_X509(out_c, cert); BIO_free(out_c); }
    BIO *out_k = BIO_new_file(key_path, "w");
    if (out_k) { bm_chmod_600(key_path); PEM_write_bio_PrivateKey(out_k, pkey, NULL, NULL, 0, NULL, NULL); BIO_free(out_k); }

    g_ca_cert = cert;
    g_ca_key = pkey;
    pthread_mutex_unlock(&g_ca_lock);
    return true;
}

static bool is_ip_literal(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1;
}

static bool get_leaf_cert(const char *host, X509 **out_cert, EVP_PKEY **out_key) {
    pthread_mutex_lock(&g_ca_lock);
    for (size_t i = 0; i < g_cert_count; i++) {
        if (strcasecmp(g_cert_cache[i].host, host) == 0) {
            *out_cert = g_cert_cache[i].cert;
            *out_key = g_cert_cache[i].key;
            pthread_mutex_unlock(&g_ca_lock);
            return true;
        }
    }

    if (!g_ca_cert || !g_ca_key) {
        pthread_mutex_unlock(&g_ca_lock);
        return false;
    }

    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    X509 *cert = X509_new();
    if (!pkey || !cert) {
        if (pkey) EVP_PKEY_free(pkey);
        if (cert) X509_free(cert);
        pthread_mutex_unlock(&g_ca_lock);
        return false;
    }

    X509_set_version(cert, 2);
    unsigned char serial_bytes[8];
    RAND_bytes(serial_bytes, sizeof(serial_bytes));
    serial_bytes[0] &= 0x7F;
    BIGNUM *bn = BN_bin2bn(serial_bytes, sizeof(serial_bytes), NULL);
    BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(cert));
    BN_free(bn);

    X509_gmtime_adj(X509_getm_notBefore(cert), -86400L);
    X509_gmtime_adj(X509_getm_notAfter(cert), 365L * 86400L);
    X509_set_pubkey(cert, pkey);

    X509_NAME *subj = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, (const unsigned char *)host, -1, -1, 0);
    X509_set_issuer_name(cert, X509_get_subject_name(g_ca_cert));

    char san[300];
    snprintf(san, sizeof(san), "%s:%s", is_ip_literal(host) ? "IP" : "DNS", host);
    add_ext(cert, g_ca_cert, NID_basic_constraints, "CA:FALSE");
    add_ext(cert, g_ca_cert, NID_key_usage, "digitalSignature,keyEncipherment");
    add_ext(cert, g_ca_cert, NID_ext_key_usage, "serverAuth");
    add_ext(cert, g_ca_cert, NID_authority_key_identifier, "keyid:always");
    add_ext(cert, g_ca_cert, NID_subject_alt_name, san);

    if (X509_sign(cert, g_ca_key, EVP_sha256()) == 0) {
        EVP_PKEY_free(pkey);
        X509_free(cert);
        pthread_mutex_unlock(&g_ca_lock);
        return false;
    }

    if (g_cert_count < BP_MAX_CERTS) {
        snprintf(g_cert_cache[g_cert_count].host, sizeof(g_cert_cache[g_cert_count].host), "%s", host);
        g_cert_cache[g_cert_count].cert = cert;
        g_cert_cache[g_cert_count].key = pkey;
        g_cert_count++;
    }
    *out_cert = cert;
    *out_key = pkey;
    pthread_mutex_unlock(&g_ca_lock);
    return true;
}

// ── Socket / TLS I/O Helpers ────────────────────────────────────────────────

static ssize_t conn_read(Conn *c, void *buf, size_t n) {
    if (c->ssl) return SSL_read(c->ssl, buf, (int)n);
    for (;;) {
        ssize_t r = recv(c->fd, (char *)buf, (int)n, 0);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

static bool conn_write_all(Conn *c, const void *buf, size_t n) {
    const char *p = (const char *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = c->ssl ? SSL_write(c->ssl, p + sent, (int)(n - sent)) : send(c->fd, p + sent, (int)(n - sent), 0);
        if (w < 0 && !c->ssl && errno == EINTR) continue;
        if (w <= 0) return false;
        sent += (size_t)w;
    }
    return true;
}

static void set_timeouts(int fd, int sec) {
    bm_set_sock_timeout(fd, sec);
}

static int connect_tcp_raw(const char *host, uint16_t port) {
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = (int)socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        set_timeouts(fd, 8);
        if (connect(fd, p->ai_addr, (int)p->ai_addrlen) == 0) break;
        bm_close_sock(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static bool read_exact_fd(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, (char *)(buf + got), (int)(n - got), 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

static int connect_via_http_proxy(const char *up_host, uint16_t up_port, const char *target_host, uint16_t target_port) {
    int fd = connect_tcp_raw(up_host, up_port);
    if (fd < 0) return -1;
    char req[640];
    int n = snprintf(req, sizeof(req),
                     "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\nProxy-Connection: Keep-Alive\r\n\r\n",
                     target_host, (unsigned)target_port, target_host, (unsigned)target_port);
    Conn c = { .fd = fd, .ssl = NULL };
    if (n <= 0 || !conn_write_all(&c, req, (size_t)n)) { bm_close_sock(fd); return -1; }
    char resp[2048];
    size_t used = 0;
    bool done = false;
    while (used + 1 < sizeof(resp)) {
        ssize_t r = recv(fd, resp + used, 1, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        used += (size_t)r;
        resp[used] = '\0';
        if (used >= 4 && memcmp(resp + used - 4, "\r\n\r\n", 4) == 0) { done = true; break; }
    }
    if (!done || used < 12 || atoi(resp + 9) != 200) {
        bm_close_sock(fd);
        return -1;
    }
    return fd;
}

static int connect_via_socks5_proxy(const char *up_host, uint16_t up_port, const char *target_host, uint16_t target_port) {
    size_t hlen = strlen(target_host);
    if (hlen == 0 || hlen > 255) return -1;
    int fd = connect_tcp_raw(up_host, up_port);
    if (fd < 0) return -1;
    Conn c = { .fd = fd, .ssl = NULL };
    uint8_t greet[3] = { 0x05, 0x01, 0x00 };
    uint8_t rep[2] = {0};
    if (!conn_write_all(&c, greet, 3) || !read_exact_fd(fd, rep, 2) || rep[0] != 0x05 || rep[1] != 0x00) {
        bm_close_sock(fd);
        return -1;
    }
    uint8_t req[300];
    size_t pos = 0;
    req[pos++] = 0x05; // VER
    req[pos++] = 0x01; // CMD CONNECT
    req[pos++] = 0x00; // RSV
    req[pos++] = 0x03; // ATYP DOMAINNAME (remote DNS!)
    req[pos++] = (uint8_t)hlen;
    memcpy(req + pos, target_host, hlen);
    pos += hlen;
    req[pos++] = (uint8_t)(target_port >> 8);
    req[pos++] = (uint8_t)(target_port & 0xff);
    uint8_t hdr[4] = {0};
    if (!conn_write_all(&c, req, pos) || !read_exact_fd(fd, hdr, 4) || hdr[0] != 0x05 || hdr[1] != 0x00) {
        bm_close_sock(fd);
        return -1;
    }
    size_t skip = 0;
    if (hdr[3] == 0x01) skip = 4 + 2;
    else if (hdr[3] == 0x04) skip = 16 + 2;
    else if (hdr[3] == 0x03) {
        uint8_t dlen = 0;
        if (!read_exact_fd(fd, &dlen, 1)) { bm_close_sock(fd); return -1; }
        skip = (size_t)dlen + 2;
    } else {
        bm_close_sock(fd);
        return -1;
    }
    uint8_t trash[260];
    if (skip > sizeof(trash) || !read_exact_fd(fd, trash, skip)) { bm_close_sock(fd); return -1; }
    return fd;
}

static int connect_upstream(const char *host, uint16_t port) {
    uint32_t kind = 0;
    char up_host[256] = {0};
    uint16_t up_port = 0;
    pthread_mutex_lock(&g_up_lock);
    kind = g_up_kind;
    if (kind != 0) {
        snprintf(up_host, sizeof(up_host), "%s", g_up_host);
        up_port = g_up_port;
    }
    pthread_mutex_unlock(&g_up_lock);

    if (kind == 1) return connect_via_http_proxy(up_host, up_port, host, port);
    if (kind == 2) return connect_via_socks5_proxy(up_host, up_port, host, port);
    return connect_tcp_raw(host, port);
}

// ── HTTP/1.1 Message Reader ─────────────────────────────────────────────────

static const char *find_header_end(const char *buf, size_t len) {
    if (len < 4) return NULL;
    for (size_t i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return buf + i + 4;
        }
    }
    return NULL;
}

static bool get_header_value(const char *headers, size_t hlen, const char *name, char *out, size_t cap) {
    size_t nlen = strlen(name);
    const char *p = headers;
    const char *end = headers + hlen;
    // skip start line
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return false;
    p = nl + 1;
    while (p < end) {
        const char *line_end = memchr(p, '\n', (size_t)(end - p));
        if (!line_end) line_end = end;
        size_t llen = (size_t)(line_end - p);
        if (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen == 0) break;
        if (llen > nlen + 1 && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            size_t vlen = llen - (nlen + 1);
            while (vlen > 0 && (*v == ' ' || *v == '\t')) { v++; vlen--; }
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return true;
        }
        p = line_end + 1;
    }
    return false;
}

static bool decode_chunked(const char *in, size_t in_len, Buf *out) {
    size_t pos = 0;
    while (pos < in_len) {
        const char *nl = memchr(in + pos, '\n', in_len - pos);
        if (!nl) return false;
        size_t line_len = (size_t)(nl - (in + pos));
        char tmp[32];
        size_t copy = line_len < sizeof(tmp) - 1 ? line_len : sizeof(tmp) - 1;
        memcpy(tmp, in + pos, copy);
        tmp[copy] = '\0';
        char *semi = strchr(tmp, ';');
        if (semi) *semi = '\0';
        unsigned long chunk = strtoul(tmp, NULL, 16);
        pos = (size_t)(nl - in) + 1;
        if (chunk == 0) return true;
        if (pos + chunk > in_len) return false;
        buf_push(out, in + pos, chunk);
        pos += chunk;
        if (pos + 2 <= in_len && in[pos] == '\r' && in[pos + 1] == '\n') pos += 2;
        else if (pos < in_len && in[pos] == '\n') pos += 1;
    }
    return false;
}

static bool read_http_message(Conn *c, bool is_response, bool head_req, Buf *raw_headers, Buf *body, Buf *raw_wire) {
    Buf acc = {0};
    char tmp[8192];
    const char *hend = NULL;

    while (acc.len < BP_MAX_HEADERS) {
        ssize_t r = conn_read(c, tmp, sizeof(tmp));
        if (r <= 0) { buf_free(&acc); return false; }
        buf_push(&acc, tmp, (size_t)r);
        hend = find_header_end(acc.data, acc.len);
        if (hend) break;
    }
    if (!hend) { buf_free(&acc); return false; }

    size_t hlen = (size_t)(hend - acc.data);
    buf_push(raw_headers, acc.data, hlen);
    if (raw_wire) buf_push(raw_wire, acc.data, hlen);

    size_t extra = acc.len - hlen;
    Buf body_raw = {0};
    if (extra > 0) buf_push(&body_raw, hend, extra);
    buf_free(&acc);

    if (is_response && head_req) {
        buf_free(&body_raw);
        return true;
    }

    // Check status 204 / 304 for response
    if (is_response && raw_headers->len >= 12) {
        int code = atoi(raw_headers->data + 9);
        if ((code >= 100 && code < 200) || code == 204 || code == 304) {
            buf_free(&body_raw);
            return true;
        }
    }

    char te[128] = {0}, cl[64] = {0};
    bool is_chunked = get_header_value(raw_headers->data, raw_headers->len, "Transfer-Encoding", te, sizeof(te)) &&
                      (strstr(te, "chunked") || strstr(te, "Chunked"));
    bool has_cl = get_header_value(raw_headers->data, raw_headers->len, "Content-Length", cl, sizeof(cl));

    if (is_chunked) {
        while (body_raw.len < BP_MAX_BODY * 2) {
            Buf decoded = {0};
            if (decode_chunked(body_raw.data, body_raw.len, &decoded)) {
                if (raw_wire) buf_push(raw_wire, body_raw.data, body_raw.len);
                buf_push(body, decoded.data ? decoded.data : "", decoded.len);
                buf_free(&decoded);
                buf_free(&body_raw);
                return true;
            }
            buf_free(&decoded);
            ssize_t r = conn_read(c, tmp, sizeof(tmp));
            if (r <= 0) break;
            buf_push(&body_raw, tmp, (size_t)r);
        }
        if (raw_wire) buf_push(raw_wire, body_raw.data, body_raw.len);
        buf_push(body, body_raw.data ? body_raw.data : "", body_raw.len);
        buf_free(&body_raw);
        return true;
    }

    if (has_cl) {
        size_t want = (size_t)strtoull(cl, NULL, 10);
        if (want > BP_MAX_BODY * 4) want = BP_MAX_BODY * 4;
        while (body_raw.len < want) {
            size_t need = want - body_raw.len;
            if (need > sizeof(tmp)) need = sizeof(tmp);
            ssize_t r = conn_read(c, tmp, need);
            if (r <= 0) break;
            buf_push(&body_raw, tmp, (size_t)r);
        }
        if (raw_wire) buf_push(raw_wire, body_raw.data, body_raw.len);
        buf_push(body, body_raw.data ? body_raw.data : "", body_raw.len);
        buf_free(&body_raw);
        return true;
    }

    if (is_response) {
        // Read until EOF
        while (body_raw.len < BP_MAX_BODY * 2) {
            ssize_t r = conn_read(c, tmp, sizeof(tmp));
            if (r <= 0) break;
            buf_push(&body_raw, tmp, (size_t)r);
        }
        if (raw_wire) buf_push(raw_wire, body_raw.data, body_raw.len);
        buf_push(body, body_raw.data ? body_raw.data : "", body_raw.len);
    }
    buf_free(&body_raw);
    return true;
}

// Rewrites request headers: normalizes start line to origin-form, removes Proxy-Connection,
// forces Connection: close and Accept-Encoding: identity so bodies are readable plain text.
static void build_upstream_request(const Buf *req_headers, const Buf *req_body, const char *method,
                                   const char *path, const char *host_hdr, Buf *out) {
    char start[1400];
    snprintf(start, sizeof(start), "%s %s HTTP/1.1\r\n", method, path);
    buf_push(out, start, strlen(start));

    bool saw_host = false;
    const char *p = req_headers->data;
    const char *end = req_headers->data + req_headers->len;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (nl) p = nl + 1;

    while (p < end) {
        const char *le = memchr(p, '\n', (size_t)(end - p));
        if (!le) le = end;
        size_t llen = (size_t)(le - p);
        if (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen == 0) break;

        if (strncasecmp(p, "Proxy-Connection:", 17) == 0 ||
            strncasecmp(p, "Connection:", 11) == 0 ||
            strncasecmp(p, "Accept-Encoding:", 16) == 0) {
            p = le + 1;
            continue;
        }
        if (strncasecmp(p, "Host:", 5) == 0) saw_host = true;
        buf_push(out, p, llen);
        buf_push(out, "\r\n", 2);
        p = le + 1;
    }
    if (!saw_host && host_hdr && host_hdr[0]) {
        buf_push(out, "Host: ", 6);
        buf_push(out, host_hdr, strlen(host_hdr));
        buf_push(out, "\r\n", 2);
    }
    buf_push(out, "Accept-Encoding: identity\r\nConnection: close\r\n\r\n", 48);
    if (req_body->len > 0) buf_push(out, req_body->data, req_body->len);
}

static void parse_host_port(const char *hp, char *host, size_t hcap, uint16_t *port, uint16_t def_port) {
    *port = def_port;
    const char *colon = strrchr(hp, ':');
    if (colon && colon[1]) {
        size_t n = (size_t)(colon - hp);
        if (n >= hcap) n = hcap - 1;
        memcpy(host, hp, n);
        host[n] = '\0';
        *port = (uint16_t)atoi(colon + 1);
    } else {
        snprintf(host, hcap, "%s", hp);
    }
}

static bool handle_http_exchange(Conn *client, Conn *upstream, bool is_https, const char *default_host,
                                 uint16_t default_port, Buf *first_headers, Buf *first_body, const ProcInfo *proc) {
    uint64_t t0 = now_ms();
    Buf req_h = {0}, req_b = {0};
    if (first_headers) {
        buf_push(&req_h, first_headers->data, first_headers->len);
        if (first_body && first_body->len) buf_push(&req_b, first_body->data, first_body->len);
    } else {
        if (!read_http_message(client, false, false, &req_h, &req_b, NULL)) {
            buf_free(&req_h);
            buf_free(&req_b);
            return false;
        }
    }

    char method[16] = "GET", target[1024] = "/", host[256] = {0}, path[1024] = "/";
    uint16_t port = default_port;
    sscanf(req_h.data, "%15s %1023s", method, target);

    if (strncmp(target, "http://", 7) == 0) {
        const char *rest = target + 7;
        const char *slash = strchr(rest, '/');
        char hp[280] = {0};
        if (slash) {
            size_t n = (size_t)(slash - rest);
            if (n >= sizeof(hp)) n = sizeof(hp) - 1;
            memcpy(hp, rest, n);
            snprintf(path, sizeof(path), "%s", slash);
        } else {
            snprintf(hp, sizeof(hp), "%s", rest);
            snprintf(path, sizeof(path), "/");
        }
        parse_host_port(hp, host, sizeof(host), &port, 80);
    } else {
        snprintf(path, sizeof(path), "%s", target);
        char hh[280] = {0};
        if (get_header_value(req_h.data, req_h.len, "Host", hh, sizeof(hh))) {
            parse_host_port(hh, host, sizeof(host), &port, default_port);
        } else if (default_host) {
            snprintf(host, sizeof(host), "%s", default_host);
        }
    }

    Exchange ex = {0};
    snprintf(ex.method, sizeof(ex.method), "%s", method);
    snprintf(ex.scheme, sizeof(ex.scheme), "%s", is_https ? "https" : "http");
    snprintf(ex.host, sizeof(ex.host), "%s", host);
    snprintf(ex.path, sizeof(ex.path), "%s", path);
    if (proc) {
        ex.proc_pid = proc->pid;
        ex.proc_kind = proc->kind;
        ex.icon_id = proc->icon_id;
        snprintf(ex.proc_name, sizeof(ex.proc_name), "%s", proc->name);
    } else {
        snprintf(ex.proc_name, sizeof(ex.proc_name), "unknown");
    }
    ex.decrypted = is_https ? 1 : 0;
    ex.req_headers = dup_str_limit(req_h.data, req_h.len, BP_MAX_HEADERS);
    ex.req_body = dup_str_limit(req_b.data ? req_b.data : "", req_b.len, BP_MAX_BODY);
    ex.req_body_len = (uint32_t)req_b.len;
    // Record immediately so slow/streaming requests appear in the UI right away!
    uint64_t ex_id = record_exchange(&ex);

    Conn own_up = { .fd = -1, .ssl = NULL };
    Conn *up = upstream;
    if (!up) {
        own_up.fd = connect_upstream(host, port);
        if (own_up.fd < 0) {
            const char *err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 12\r\nConnection: close\r\n\r\nBad Gateway\n";
            conn_write_all(client, err, strlen(err));
            finish_exchange(ex_id, 502, (uint32_t)(now_ms() - t0), "", NULL, NULL, 0, strdup("Upstream connection failed"));
            buf_free(&req_h);
            buf_free(&req_b);
            return false;
        }
        up = &own_up;
    }

    Buf up_req = {0};
    build_upstream_request(&req_h, &req_b, method, path, host, &up_req);
    bool sent = conn_write_all(up, up_req.data, up_req.len);
    buf_free(&up_req);

    Buf res_h = {0}, res_b = {0}, res_wire = {0};
    bool is_head = strcasecmp(method, "HEAD") == 0;
    bool ok = false;
    if (sent && read_http_message(up, true, is_head, &res_h, &res_b, &res_wire)) {
        uint32_t status = res_h.len >= 12 ? (uint32_t)atoi(res_h.data + 9) : 0;
        char ct[128] = {0};
        get_header_value(res_h.data, res_h.len, "Content-Type", ct, sizeof(ct));
        finish_exchange(ex_id, status, (uint32_t)(now_ms() - t0), ct,
                        dup_str_limit(res_h.data, res_h.len, BP_MAX_HEADERS),
                        dup_str_limit(res_b.data ? res_b.data : "", res_b.len, BP_MAX_BODY),
                        (uint32_t)res_b.len, NULL);
        ok = conn_write_all(client, res_wire.data, res_wire.len);
    } else {
        finish_exchange(ex_id, 502, (uint32_t)(now_ms() - t0), "", NULL, NULL, 0, strdup("Failed to read upstream response"));
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 12\r\nConnection: close\r\n\r\nBad Gateway\n";
        conn_write_all(client, err, strlen(err));
    }

    if (own_up.fd >= 0) bm_close_sock(own_up.fd);
    buf_free(&req_h);
    buf_free(&req_b);
    buf_free(&res_h);
    buf_free(&res_b);
    buf_free(&res_wire);
    return ok;
}

static void tunnel_raw(int a, int b) {
    char buf[16384];
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(a, &rfds);
        FD_SET(b, &rfds);
        int mx = (a > b ? a : b) + 1;
        struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
        int rc = select(mx, &rfds, NULL, NULL, &tv);
        if (rc <= 0) break;
        if (FD_ISSET(a, &rfds)) {
            ssize_t r = recv(a, buf, (int)sizeof(buf), 0);
            if (r <= 0) break;
            Conn cb = { .fd = b, .ssl = NULL };
            if (!conn_write_all(&cb, buf, (size_t)r)) break;
        }
        if (FD_ISSET(b, &rfds)) {
            ssize_t r = recv(b, buf, (int)sizeof(buf), 0);
            if (r <= 0) break;
            Conn ca = { .fd = a, .ssl = NULL };
            if (!conn_write_all(&ca, buf, (size_t)r)) break;
        }
    }
}

static int alpn_select_http11(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl; (void)arg;
    static const unsigned char http11[] = { 8, 'h','t','t','p','/','1','.','1' };
    if (SSL_select_next_proto((unsigned char **)out, outlen, http11, sizeof(http11), in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static bool host_matches_suffix(const char *host, const char *suffix) {
    size_t hl = strlen(host), sl = strlen(suffix);
    if (hl < sl) return false;
    if (strcasecmp(host + (hl - sl), suffix) != 0) return false;
    return hl == sl || host[hl - sl - 1] == '.';
}

// System domains with strict certificate pinning (macOS Software Update, iCloud, App Store, etc.)
static bool is_tls_passthrough_host(const char *host) {
    if (!host || !host[0]) return false;
    static const char *const pinned[] = {
        "apple.com",
        "icloud.com",
        "icloud-content.com",
        "mzstatic.com",
        "cdn-apple.com",
        "aaplimg.com",
        "apple-cloudkit.com",
        "apple-dns.net",
        "apple-mapkit.com",
    };
    for (size_t i = 0; i < sizeof(pinned) / sizeof(pinned[0]); i++) {
        if (host_matches_suffix(host, pinned[i])) return true;
    }
    return false;
}

static void handle_connect(int client_fd, const char *target, const ProcInfo *proc) {
    char host[256] = {0};
    uint16_t port = 443;
    parse_host_port(target, host, sizeof(host), &port, 443);

    int up_fd = connect_upstream(host, port);
    if (up_fd < 0) {
        const char *err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        Conn c = { .fd = client_fd, .ssl = NULL };
        conn_write_all(&c, err, strlen(err));
        return;
    }

    const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
    Conn c_plain = { .fd = client_fd, .ssl = NULL };
    if (!conn_write_all(&c_plain, ok, strlen(ok))) {
        bm_close_sock(up_fd);
        return;
    }

    bool passthrough = !g_mitm || is_tls_passthrough_host(host);
    if (passthrough) {
        uint64_t t0 = now_ms();
        tunnel_raw(client_fd, up_fd);
        Exchange ex = {0};
        snprintf(ex.method, sizeof(ex.method), "CONNECT");
        snprintf(ex.scheme, sizeof(ex.scheme), "https");
        snprintf(ex.host, sizeof(ex.host), "%s", host);
        snprintf(ex.path, sizeof(ex.path), ":%u (passthrough)", (unsigned)port);
        if (proc) {
            ex.proc_pid = proc->pid;
            ex.proc_kind = proc->kind;
            ex.icon_id = proc->icon_id;
            snprintf(ex.proc_name, sizeof(ex.proc_name), "%s", proc->name);
        }
        ex.status = 200;
        ex.decrypted = 0;
        ex.duration_ms = (uint32_t)(now_ms() - t0);
        record_exchange(&ex);
        bm_close_sock(up_fd);
        return;
    }

    X509 *leaf = NULL;
    EVP_PKEY *key = NULL;
    if (!get_leaf_cert(host, &leaf, &key)) {
        bm_close_sock(up_fd);
        return;
    }

    SSL_CTX *srv_ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cli_ctx = SSL_CTX_new(TLS_client_method());
    if (!srv_ctx || !cli_ctx) {
        if (srv_ctx) SSL_CTX_free(srv_ctx);
        if (cli_ctx) SSL_CTX_free(cli_ctx);
        bm_close_sock(up_fd);
        return;
    }

    // Force HTTP/1.1 ALPN and disable TLS session tickets so browser restarts never hit stale tickets
    SSL_CTX_set_options(srv_ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_alpn_select_cb(srv_ctx, alpn_select_http11, NULL);
    SSL_CTX_use_certificate(srv_ctx, leaf);
    SSL_CTX_use_PrivateKey(srv_ctx, key);
    if (g_ca_cert) SSL_CTX_add_extra_chain_cert(srv_ctx, X509_dup(g_ca_cert));

    static const unsigned char alpn_h1[] = { 8, 'h','t','t','p','/','1','.','1' };
    SSL_CTX_set_alpn_protos(cli_ctx, alpn_h1, sizeof(alpn_h1));
    SSL_CTX_set_default_verify_paths(cli_ctx);

    SSL *srv_ssl = SSL_new(srv_ctx);
    SSL *cli_ssl = SSL_new(cli_ctx);
    SSL_set_fd(srv_ssl, client_fd);
    SSL_set_fd(cli_ssl, up_fd);
    if (!is_ip_literal(host)) SSL_set_tlsext_host_name(cli_ssl, host);

    set_timeouts(client_fd, 4);
    set_timeouts(up_fd, 6);
    ERR_clear_error();
    int acc = SSL_accept(srv_ssl);
    int con = (acc == 1) ? SSL_connect(cli_ssl) : 0;
    if (acc == 1 && con == 1) {
        set_timeouts(client_fd, 8);
        set_timeouts(up_fd, 8);
        Conn c_tls = { .fd = client_fd, .ssl = srv_ssl };
        Conn u_tls = { .fd = up_fd, .ssl = cli_ssl };
        handle_http_exchange(&c_tls, &u_tls, true, host, port, NULL, NULL, proc);
    } else {
        unsigned long ec = ERR_get_error();
        char ebuf[256] = {0};
        if (ec) ERR_error_string_n(ec, ebuf, sizeof(ebuf));
        char msg[384];
        snprintf(msg, sizeof(msg), "%s TLS handshake failed%s%s",
                 acc != 1 ? "Client" : "Upstream",
                 ebuf[0] ? ": " : " (peer closed / timeout)",
                 ebuf);
        Exchange ex = {0};
        snprintf(ex.method, sizeof(ex.method), "CONNECT");
        snprintf(ex.scheme, sizeof(ex.scheme), "https");
        snprintf(ex.host, sizeof(ex.host), "%s", host);
        snprintf(ex.path, sizeof(ex.path), "/");
        if (proc) {
            ex.proc_pid = proc->pid;
            ex.proc_kind = proc->kind;
            ex.icon_id = proc->icon_id;
            snprintf(ex.proc_name, sizeof(ex.proc_name), "%s", proc->name);
        }
        ex.status = 0;
        ex.decrypted = 1;
        ex.error = strdup(msg);
        record_exchange(&ex);
    }

    SSL_shutdown(srv_ssl);
    SSL_shutdown(cli_ssl);
    SSL_free(srv_ssl);
    SSL_free(cli_ssl);
    SSL_CTX_free(srv_ctx);
    SSL_CTX_free(cli_ctx);
    bm_close_sock(up_fd);
}

static void *client_thread(void *arg) {
    ClientArg *ca = (ClientArg *)arg;
    int fd = ca->fd;
    uint16_t peer_port = ca->peer_port;
    free(ca);
    set_timeouts(fd, 15);

    ProcInfo proc;
    find_client_proc(peer_port, (uint16_t)g_port, &proc);

    Conn c = { .fd = fd, .ssl = NULL };
    Buf h = {0}, b = {0};
    if (read_http_message(&c, false, false, &h, &b, NULL)) {
        char method[16] = {0}, target[1024] = {0};
        sscanf(h.data, "%15s %1023s", method, target);
        if (strcasecmp(method, "CONNECT") == 0) {
            buf_free(&h);
            buf_free(&b);
            handle_connect(fd, target, &proc);
            bm_close_sock(fd);
            return NULL;
        }
        handle_http_exchange(&c, NULL, false, NULL, 80, &h, &b, &proc);
    }
    buf_free(&h);
    buf_free(&b);
    bm_close_sock(fd);
    return NULL;
}

static void *accept_loop(void *arg) {
    (void)arg;
    while (g_running) {
        struct sockaddr_in ca;
        socklen_t clen = sizeof(ca);
        int cfd = (int)accept(g_listen_fd, (struct sockaddr *)&ca, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (!g_running) break;
            bm_sleep_ms(10);
            continue;
        }
        ClientArg *carg = malloc(sizeof(ClientArg));
        if (!carg) { bm_close_sock(cfd); continue; }
        carg->fd = cfd;
        carg->peer_port = ntohs(ca.sin_port);
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, client_thread, carg) != 0) {
            free(carg);
            bm_close_sock(cfd);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

// ── Replay Thread ───────────────────────────────────────────────────────────

typedef struct {
    bool is_https;
    char method[16];
    char host[256];
    char path[1024];
    char *req_headers;
    char *req_body;
    size_t req_body_len;
} ReplayJob;

static void *replay_thread(void *arg) {
    ReplayJob *job = (ReplayJob *)arg;
    uint64_t t0 = now_ms();

    char host[256] = {0};
    uint16_t port = job->is_https ? 443 : 80;
    parse_host_port(job->host, host, sizeof(host), &port, port);

    Exchange ex = {0};
    snprintf(ex.method, sizeof(ex.method), "%s", job->method);
    snprintf(ex.scheme, sizeof(ex.scheme), "%s", job->is_https ? "https" : "http");
    snprintf(ex.host, sizeof(ex.host), "%s", job->host);
    snprintf(ex.path, sizeof(ex.path), "%s", job->path);
    ex.proc_pid = (uint32_t)getpid();
    ex.proc_kind = 2;
    snprintf(ex.proc_name, sizeof(ex.proc_name), "Replay");
    ex.decrypted = job->is_https ? 1 : 0;
    ex.req_headers = strdup(job->req_headers ? job->req_headers : "");
    ex.req_body = dup_str_limit(job->req_body ? job->req_body : "", job->req_body_len, BP_MAX_BODY);
    ex.req_body_len = (uint32_t)job->req_body_len;

    int fd = connect_upstream(host, port);
    if (fd < 0) {
        ex.status = 502;
        ex.error = strdup("Replay: upstream connection failed");
        ex.duration_ms = (uint32_t)(now_ms() - t0);
        record_exchange(&ex);
        goto cleanup;
    }

    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    Conn up = { .fd = fd, .ssl = NULL };

    if (job->is_https) {
        ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_default_verify_paths(ctx);
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (!is_ip_literal(host)) SSL_set_tlsext_host_name(ssl, host);
        if (SSL_connect(ssl) != 1) {
            ex.status = 502;
            ex.error = strdup("Replay: TLS connect failed");
            ex.duration_ms = (uint32_t)(now_ms() - t0);
            record_exchange(&ex);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            bm_close_sock(fd);
            goto cleanup;
        }
        up.ssl = ssl;
    }

    Buf rh = {0}, rb = {0}, req_wire = {0};
    if (job->req_headers) buf_push(&rh, job->req_headers, strlen(job->req_headers));
    if (job->req_body && job->req_body_len) buf_push(&rb, job->req_body, job->req_body_len);
    build_upstream_request(&rh, &rb, job->method, job->path, job->host, &req_wire);

    bool ok = conn_write_all(&up, req_wire.data, req_wire.len);
    Buf res_h = {0}, res_b = {0};
    if (ok && read_http_message(&up, true, strcasecmp(job->method, "HEAD") == 0, &res_h, &res_b, NULL)) {
        if (res_h.len >= 12) ex.status = (uint32_t)atoi(res_h.data + 9);
        get_header_value(res_h.data, res_h.len, "Content-Type", ex.content_type, sizeof(ex.content_type));
        ex.res_headers = dup_str_limit(res_h.data, res_h.len, BP_MAX_HEADERS);
        ex.res_body = dup_str_limit(res_b.data ? res_b.data : "", res_b.len, BP_MAX_BODY);
        ex.res_body_len = (uint32_t)res_b.len;
    } else {
        ex.status = 502;
        ex.error = strdup("Replay: failed reading response");
    }

    ex.duration_ms = (uint32_t)(now_ms() - t0);
    record_exchange(&ex);

    buf_free(&rh);
    buf_free(&rb);
    buf_free(&req_wire);
    buf_free(&res_h);
    buf_free(&res_b);
    if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
    if (ctx) SSL_CTX_free(ctx);
    bm_close_sock(fd);

cleanup:
    free(job->req_headers);
    free(job->req_body);
    free(job);
    return NULL;
}

// ── Public FFI API for Blood ────────────────────────────────────────────────

#ifdef __APPLE__
static int run_cmd_wait(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1;
}

static bool run_cmd_capture(char *const argv[], char *out, size_t cap) {
    int fds[2];
    if (pipe(fds) != 0) return false;
    pid_t pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return false; }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(fds[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(fds[1]);
    size_t used = 0;
    while (used + 1 < cap) {
        ssize_t r = read(fds[0], out + used, cap - 1 - used);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        used += (size_t)r;
    }
    out[used] = '\0';
    close(fds[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static void check_ca_installed_sync(void) {
    const char *home = bm_home_dir();
    if (!home) return;
    char kc[1024];
    snprintf(kc, sizeof(kc), "%s/Library/Keychains/login.keychain-db", home);
    char *argv[] = { "/usr/bin/security", "find-certificate", "-c", "BloodMITM Local Root CA", kc, NULL };
    if (run_cmd_wait(argv) == 0) g_ca_status = 2;
    else g_ca_status = 0;
}

static void *install_ca_thread(void *arg) {
    (void)arg;
    const char *home = bm_home_dir();
    if (!home || !g_ca_path[0]) { g_ca_status = 3; return NULL; }
    char kc[1024];
    snprintf(kc, sizeof(kc), "%s/Library/Keychains/login.keychain-db", home);
    char *argv[] = { "/usr/bin/security", "add-trusted-cert", "-r", "trustRoot", "-k", kc, g_ca_path, NULL };
    g_ca_status = (run_cmd_wait(argv) == 0) ? 2 : 3;
    return NULL;
}

static void *remove_ca_thread(void *arg) {
    (void)arg;
    const char *home = bm_home_dir();
    if (!home) { g_ca_status = 3; return NULL; }
    char kc[1024];
    snprintf(kc, sizeof(kc), "%s/Library/Keychains/login.keychain-db", home);
    char *argv[] = { "/usr/bin/security", "delete-certificate", "-c", "BloodMITM Local Root CA", kc, NULL };
    run_cmd_wait(argv);
    check_ca_installed_sync();
    return NULL;
}

static void detect_network_service(void) {
    char route_out[2048] = {0};
    char dev[64] = {0};
    char *r_argv[] = { "/sbin/route", "-n", "get", "default", NULL };
    if (run_cmd_capture(r_argv, route_out, sizeof(route_out))) {
        const char *p = strstr(route_out, "interface:");
        if (p) {
            p += 10;
            while (*p == ' ' || *p == '\t') p++;
            size_t i = 0;
            while (*p && *p != '\n' && *p != '\r' && *p != ' ' && i + 1 < sizeof(dev)) dev[i++] = *p++;
            dev[i] = '\0';
        }
    }
    if (!dev[0]) return;

    char order_out[8192] = {0};
    char *o_argv[] = { "/usr/sbin/networksetup", "-listnetworkserviceorder", NULL };
    if (!run_cmd_capture(o_argv, order_out, sizeof(order_out))) return;

    char needle[96];
    snprintf(needle, sizeof(needle), "Device: %s)", dev);
    char current_name[128] = {0};
    char *line = order_out;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (line[0] == '(' && isdigit((unsigned char)line[1])) {
            const char *sp = strchr(line, ')');
            if (sp && sp[1] == ' ') {
                snprintf(current_name, sizeof(current_name), "%s", sp + 2);
            }
        } else if (strstr(line, needle) && current_name[0]) {
            pthread_mutex_lock(&g_sys_lock);
            snprintf(g_net_service, sizeof(g_net_service), "%s", current_name);
            pthread_mutex_unlock(&g_sys_lock);
            return;
        }
        line = nl ? nl + 1 : NULL;
    }
}

static uint32_t parse_proxy_info(const char *txt, uint32_t expected_port) {
    bool enabled = strstr(txt, "Enabled: Yes") != NULL;
    if (!enabled) return 0;
    char want_port[32];
    snprintf(want_port, sizeof(want_port), "Port: %u", (unsigned)expected_port);
    bool same_host = strstr(txt, "Server: 127.0.0.1") != NULL;
    bool same_port = strstr(txt, want_port) != NULL;
    return (same_host && same_port) ? 2 : 3;
}

static void check_sys_proxy_sync(void) {
    char svc[128];
    pthread_mutex_lock(&g_sys_lock);
    snprintf(svc, sizeof(svc), "%s", g_net_service);
    pthread_mutex_unlock(&g_sys_lock);

    char out1[1024] = {0}, out2[1024] = {0};
    char *a1[] = { "/usr/sbin/networksetup", "-getwebproxy", svc, NULL };
    char *a2[] = { "/usr/sbin/networksetup", "-getsecurewebproxy", svc, NULL };
    bool ok1 = run_cmd_capture(a1, out1, sizeof(out1));
    bool ok2 = run_cmd_capture(a2, out2, sizeof(out2));
    if (!ok1 && !ok2) { g_sys_proxy_status = 4; return; }
    uint32_t s1 = ok1 ? parse_proxy_info(out1, g_port) : 0;
    uint32_t s2 = ok2 ? parse_proxy_info(out2, g_port) : 0;
    if (s1 == 2 && s2 == 2) g_sys_proxy_status = 2;
    else if (s1 == 3 || s2 == 3 || s1 == 2 || s2 == 2) g_sys_proxy_status = 3;
    else g_sys_proxy_status = 0;
}

static void disable_sys_proxy_sync(void) {
    char svc[128];
    pthread_mutex_lock(&g_sys_lock);
    snprintf(svc, sizeof(svc), "%s", g_net_service);
    pthread_mutex_unlock(&g_sys_lock);
    char *off1[] = { "/usr/sbin/networksetup", "-setwebproxystate", svc, "off", NULL };
    char *off2[] = { "/usr/sbin/networksetup", "-setsecurewebproxystate", svc, "off", NULL };
    run_cmd_wait(off1);
    run_cmd_wait(off2);
    g_we_enabled_sys_proxy = 0;
}

static void *sys_proxy_set_thread(void *arg) {
    int enable = (int)(intptr_t)arg;
    char svc[128];
    pthread_mutex_lock(&g_sys_lock);
    snprintf(svc, sizeof(svc), "%s", g_net_service);
    pthread_mutex_unlock(&g_sys_lock);

    if (enable) {
        char port_s[16];
        snprintf(port_s, sizeof(port_s), "%u", (unsigned)g_port);
        char *set1[] = { "/usr/sbin/networksetup", "-setwebproxy", svc, "127.0.0.1", port_s, NULL };
        char *set2[] = { "/usr/sbin/networksetup", "-setsecurewebproxy", svc, "127.0.0.1", port_s, NULL };
        char *on1[]  = { "/usr/sbin/networksetup", "-setwebproxystate", svc, "on", NULL };
        char *on2[]  = { "/usr/sbin/networksetup", "-setsecurewebproxystate", svc, "on", NULL };
        bool ok = run_cmd_wait(set1) == 0 && run_cmd_wait(set2) == 0 &&
                  run_cmd_wait(on1) == 0 && run_cmd_wait(on2) == 0;
        if (ok) g_we_enabled_sys_proxy = 1;
        check_sys_proxy_sync();
        if (!ok && g_sys_proxy_status != 2) g_sys_proxy_status = 4;
    } else {
        disable_sys_proxy_sync();
        check_sys_proxy_sync();
    }
    return NULL;
}
#elif defined(_WIN32)
static void check_ca_installed_sync(void) {
    FILE *fp = popen("certutil -user -store Root \"BloodMITM Local Root CA\" 2>NUL", "r");
    if (!fp) { g_ca_status = 0; return; }
    char buf[256];
    bool found = false;
    while (fgets(buf, sizeof(buf), fp)) {
        if (strstr(buf, "BloodMITM Local Root CA")) found = true;
    }
    int rc = pclose(fp);
    g_ca_status = (rc == 0 && found) ? 2 : 0;
}

static void *install_ca_thread(void *arg) {
    (void)arg;
    if (!g_ca_path[0]) { g_ca_status = 3; return NULL; }
    char cmd[1280];
    snprintf(cmd, sizeof(cmd), "certutil -user -addstore Root \"%s\" >NUL 2>&1", g_ca_path);
    g_ca_status = (system(cmd) == 0) ? 2 : 3;
    return NULL;
}

static void *remove_ca_thread(void *arg) {
    (void)arg;
    system("certutil -user -delstore Root \"BloodMITM Local Root CA\" >NUL 2>&1");
    check_ca_installed_sync();
    return NULL;
}

static void detect_network_service(void) {
    pthread_mutex_lock(&g_sys_lock);
    snprintf(g_net_service, sizeof(g_net_service), "Windows");
    pthread_mutex_unlock(&g_sys_lock);
}

static void check_sys_proxy_sync(void) {
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        g_sys_proxy_status = 0;
        return;
    }
    DWORD en = 0, esz = sizeof(en);
    RegQueryValueExA(hk, "ProxyEnable", NULL, NULL, (LPBYTE)&en, &esz);
    char srv[256] = {0};
    DWORD ssz = sizeof(srv);
    RegQueryValueExA(hk, "ProxyServer", NULL, NULL, (LPBYTE)srv, &ssz);
    RegCloseKey(hk);
    if (!en) { g_sys_proxy_status = 0; return; }
    char want[64];
    snprintf(want, sizeof(want), "127.0.0.1:%u", (unsigned)g_port);
    g_sys_proxy_status = strstr(srv, want) ? 2 : 3;
}

static void disable_sys_proxy_sync(void) {
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        DWORD zero = 0;
        RegSetValueExA(hk, "ProxyEnable", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
        RegCloseKey(hk);
        InternetSetOptionA(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
        InternetSetOptionA(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    }
    g_we_enabled_sys_proxy = 0;
}

static void *sys_proxy_set_thread(void *arg) {
    int enable = (int)(intptr_t)arg;
    if (enable) {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
            DWORD one = 1;
            char srv[64];
            snprintf(srv, sizeof(srv), "127.0.0.1:%u", (unsigned)g_port);
            RegSetValueExA(hk, "ProxyServer", 0, REG_SZ, (const BYTE *)srv, (DWORD)strlen(srv) + 1);
            RegSetValueExA(hk, "ProxyEnable", 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
            RegCloseKey(hk);
            InternetSetOptionA(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
            InternetSetOptionA(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
            g_we_enabled_sys_proxy = 1;
        }
        check_sys_proxy_sync();
    } else {
        disable_sys_proxy_sync();
        check_sys_proxy_sync();
    }
    return NULL;
}
#else
// Linux: GNOME gsettings system proxy + user CA status
static void check_ca_installed_sync(void) {
    struct stat st;
    g_ca_status = (stat("/usr/local/share/ca-certificates/bloodmitm.crt", &st) == 0) ? 2 : 0;
}

static void *install_ca_thread(void *arg) {
    (void)arg;
    g_ca_status = 3; // Requires sudo update-ca-certificates on Linux
    return NULL;
}

static void *remove_ca_thread(void *arg) {
    (void)arg;
    check_ca_installed_sync();
    return NULL;
}

static void detect_network_service(void) {
    pthread_mutex_lock(&g_sys_lock);
    snprintf(g_net_service, sizeof(g_net_service), "Linux");
    pthread_mutex_unlock(&g_sys_lock);
}

static void check_sys_proxy_sync(void) {
    FILE *fp = popen("gsettings get org.gnome.system.proxy mode 2>/dev/null", "r");
    if (!fp) { g_sys_proxy_status = 0; return; }
    char mode[64] = {0};
    if (fgets(mode, sizeof(mode), fp)) {}
    pclose(fp);
    if (!strstr(mode, "manual")) { g_sys_proxy_status = 0; return; }
    FILE *fp2 = popen("gsettings get org.gnome.system.proxy.http port 2>/dev/null", "r");
    uint32_t p = 0;
    if (fp2) {
        char pb[32] = {0};
        if (fgets(pb, sizeof(pb), fp2)) p = (uint32_t)atoi(pb);
        pclose(fp2);
    }
    g_sys_proxy_status = (p == g_port) ? 2 : 3;
}

static void disable_sys_proxy_sync(void) {
    int _r = system("gsettings set org.gnome.system.proxy mode 'none' >/dev/null 2>&1");
    (void)_r;
    g_we_enabled_sys_proxy = 0;
}

static void *sys_proxy_set_thread(void *arg) {
    int enable = (int)(intptr_t)arg;
    if (enable) {
        char cmd[512];
        snprintf(cmd, sizeof(cmd),
                 "gsettings set org.gnome.system.proxy.http host '127.0.0.1' && "
                 "gsettings set org.gnome.system.proxy.http port %u && "
                 "gsettings set org.gnome.system.proxy.https host '127.0.0.1' && "
                 "gsettings set org.gnome.system.proxy.https port %u && "
                 "gsettings set org.gnome.system.proxy mode 'manual' >/dev/null 2>&1",
                 (unsigned)g_port, (unsigned)g_port);
        if (system(cmd) == 0) g_we_enabled_sys_proxy = 1;
        check_sys_proxy_sync();
    } else {
        disable_sys_proxy_sync();
        check_sys_proxy_sync();
    }
    return NULL;
}
#endif

uint32_t bp_ca_status(void) { return g_ca_status; }

uint32_t bp_install_ca(void) {
    if (g_ca_status == 1) return 1;
    if (!init_root_ca()) { g_ca_status = 3; return 0; }
    g_ca_status = 1;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, install_ca_thread, NULL) != 0) {
        g_ca_status = 3;
        pthread_attr_destroy(&attr);
        return 0;
    }
    pthread_attr_destroy(&attr);
    return 1;
}

uint32_t bp_remove_ca(void) {
    if (g_ca_status == 1) return 0;
    g_ca_status = 1;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, remove_ca_thread, NULL) != 0) {
        g_ca_status = 3;
        pthread_attr_destroy(&attr);
        return 0;
    }
    pthread_attr_destroy(&attr);
    return 1;
}

static void *sys_proxy_refresh_thread(void *arg) {
    (void)arg;
    if (g_sys_proxy_status == 1) return NULL;
    check_sys_proxy_sync();
    return NULL;
}

static void cleanup_sys_proxy_atexit(void) {
    if (g_we_enabled_sys_proxy) disable_sys_proxy_sync();
}

uint32_t bp_set_upstream(const uint8_t *text, uint64_t len) {
    char raw[320] = {0};
    if (len >= sizeof(raw)) return 0;
    if (len > 0 && text) memcpy(raw, text, (size_t)len);
    raw[len] = '\0';
    // Trim whitespace
    char *s = raw;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t sl = strlen(s);
    while (sl > 0 && (s[sl - 1] == ' ' || s[sl - 1] == '\t' || s[sl - 1] == '\r' || s[sl - 1] == '\n' || s[sl - 1] == '/')) s[--sl] = '\0';

    if (sl == 0) {
        pthread_mutex_lock(&g_up_lock);
        g_up_kind = 0;
        g_up_host[0] = '\0';
        g_up_port = 0;
        g_up_url[0] = '\0';
        pthread_mutex_unlock(&g_up_lock);
        return 1;
    }

    uint32_t kind = 1; // default HTTP
    const char *hp = s;
    if (strncasecmp(s, "http://", 7) == 0) { kind = 1; hp = s + 7; }
    else if (strncasecmp(s, "socks5://", 9) == 0 || strncasecmp(s, "socks5h://", 10) == 0) {
        kind = 2;
        hp = strstr(s, "://") + 3;
    } else if (strstr(s, "://") != NULL) {
        return 0; // unsupported scheme
    }

    char host[256] = {0};
    uint16_t port = 0;
    const char *colon = strrchr(hp, ':');
    if (!colon || !colon[1]) return 0;
    size_t hn = (size_t)(colon - hp);
    if (hn == 0 || hn >= sizeof(host)) return 0;
    memcpy(host, hp, hn);
    host[hn] = '\0';
    int pval = atoi(colon + 1);
    if (pval <= 0 || pval > 65535) return 0;
    port = (uint16_t)pval;

    pthread_mutex_lock(&g_up_lock);
    g_up_kind = kind;
    snprintf(g_up_host, sizeof(g_up_host), "%s", host);
    g_up_port = port;
    snprintf(g_up_url, sizeof(g_up_url), "%s://%s:%u", kind == 2 ? "socks5" : "http", host, (unsigned)port);
    pthread_mutex_unlock(&g_up_lock);
    return 1;
}

int64_t bp_get_upstream(uint8_t *out, uint64_t cap) {
    pthread_mutex_lock(&g_up_lock);
    size_t len = strlen(g_up_url);
    size_t copy = len < (size_t)cap ? len : (size_t)cap;
    if (copy > 0 && out) memcpy(out, g_up_url, copy);
    pthread_mutex_unlock(&g_up_lock);
    return (int64_t)copy;
}

uint32_t bp_sys_proxy_status(void) { return g_sys_proxy_status; }

int64_t bp_sys_proxy_service(uint8_t *out, uint64_t cap) {
    pthread_mutex_lock(&g_sys_lock);
    size_t len = strlen(g_net_service);
    size_t copy = len < (size_t)cap ? len : (size_t)cap;
    if (copy > 0 && out) memcpy(out, g_net_service, copy);
    pthread_mutex_unlock(&g_sys_lock);
    return (int64_t)copy;
}

uint32_t bp_sys_proxy_set(uint32_t on) {
    if (g_sys_proxy_status == 1) return 0;
    g_sys_proxy_status = 1;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, sys_proxy_set_thread, (void *)(intptr_t)(on ? 1 : 0)) != 0) {
        g_sys_proxy_status = 4;
        pthread_attr_destroy(&attr);
        return 0;
    }
    pthread_attr_destroy(&attr);
    return 1;
}

void bp_sys_proxy_refresh(void) {
    if (g_sys_proxy_status == 1) return;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, sys_proxy_refresh_thread, NULL);
    pthread_attr_destroy(&attr);
}

uint32_t bp_start(uint32_t port) {
    bm_sock_init();
    if (g_running) return g_port;
    if (!init_root_ca()) return 0;
    check_ca_installed_sync();
    detect_network_service();
    atexit(cleanup_sys_proxy_atexit);

    int fd = (int)socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    bm_set_reuseaddr(fd);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bool bound = false;
    for (uint32_t off = 0; off <= 20; off++) {
        uint16_t try_port = (port == 0 || off == 20) ? 0 : (uint16_t)(port + off);
        addr.sin_port = htons(try_port);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = true;
            break;
        }
        if (port == 0) break;
    }
    if (!bound || listen(fd, 128) != 0) {
        bm_close_sock(fd);
        return 0;
    }

    socklen_t alen = sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);
    g_port = ntohs(addr.sin_port);
    g_listen_fd = fd;
    g_running = 1;
    check_sys_proxy_sync();

    if (pthread_create(&g_accept_thread, NULL, accept_loop, NULL) != 0) {
        g_running = 0;
        bm_close_sock(fd);
        g_listen_fd = -1;
        return 0;
    }
    return g_port;
}

void bp_stop(void) {
    if (g_we_enabled_sys_proxy) disable_sys_proxy_sync();
    if (!g_running) return;
    g_running = 0;
    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
        bm_close_sock(g_listen_fd);
        g_listen_fd = -1;
    }
    pthread_join(g_accept_thread, NULL);
}

void bp_set_mitm(uint32_t on) { g_mitm = on ? 1 : 0; }
uint32_t bp_get_mitm(void) { return (uint32_t)g_mitm; }
void bp_set_recording(uint32_t on) { g_recording = on ? 1 : 0; }
uint32_t bp_running_port(void) { return g_running ? g_port : 0; }

uint32_t bp_count(void) {
    pthread_mutex_lock(&g_lock);
    uint32_t n = g_count;
    pthread_mutex_unlock(&g_lock);
    return n;
}

uint64_t bp_seq(void) {
    pthread_mutex_lock(&g_lock);
    uint64_t s = g_seq;
    pthread_mutex_unlock(&g_lock);
    return s;
}

uint32_t bp_restart(uint32_t new_port) {
    int had_sys = g_we_enabled_sys_proxy;
    if (g_running) {
        g_running = 0;
        if (g_listen_fd >= 0) {
            shutdown(g_listen_fd, SHUT_RDWR);
            bm_close_sock(g_listen_fd);
            g_listen_fd = -1;
        }
        pthread_join(g_accept_thread, NULL);
    }
    uint32_t bound = bp_start(new_port);
    if (bound > 0 && had_sys) {
        bp_sys_proxy_set(1);
    }
    return bound;
}

void bp_clear(void) {
    pthread_mutex_lock(&g_lock);
    for (uint32_t i = 0; i < g_count; i++) exchange_free(&g_exchanges[i]);
    g_count = 0;
    pthread_mutex_unlock(&g_lock);
}

// Packs status(16) | duration_ms(24) | decrypted(1) | req_len(11) ... simpler: query by field!
// what: 0=id, 1=status, 2=duration_ms, 3=decrypted, 4=req_body_len, 5=res_body_len
uint64_t bp_meta(uint32_t idx, uint32_t what) {
    pthread_mutex_lock(&g_lock);
    uint64_t v = 0;
    if (idx < g_count) {
        const Exchange *e = &g_exchanges[idx];
        switch (what) {
            case 0: v = e->id; break;
            case 1: v = e->status; break;
            case 2: v = e->duration_ms; break;
            case 3: v = e->decrypted; break;
            case 4: v = e->req_body_len; break;
            case 5: v = e->res_body_len; break;
            case 6: v = e->proc_pid; break;
            case 7: v = e->proc_kind; break;
            case 8: v = e->icon_id; break;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return v;
}

int64_t bp_text(uint32_t idx, uint32_t field, uint8_t *out, uint64_t cap) {
    pthread_mutex_lock(&g_lock);
    const char *s = "";
    if (idx < g_count) {
        const Exchange *e = &g_exchanges[idx];
        switch (field) {
            case BP_F_METHOD: s = e->method; break;
            case BP_F_SCHEME: s = e->scheme; break;
            case BP_F_HOST: s = e->host; break;
            case BP_F_PATH: s = e->path; break;
            case BP_F_REQ_HEADERS: s = e->req_headers ? e->req_headers : ""; break;
            case BP_F_REQ_BODY: s = e->req_body ? e->req_body : ""; break;
            case BP_F_RES_HEADERS: s = e->res_headers ? e->res_headers : ""; break;
            case BP_F_RES_BODY: s = e->res_body ? e->res_body : ""; break;
            case BP_F_ERROR: s = e->error ? e->error : ""; break;
            case BP_F_CONTENT_TYPE: s = e->content_type; break;
            case BP_F_PROC_NAME: s = e->proc_name; break;
            case BP_F_TIME: s = e->time_str; break;
        }
    }
    size_t len = strlen(s);
    size_t copy = len < (size_t)cap ? len : (size_t)cap;
    if (copy > 0 && out) memcpy(out, s, copy);
    pthread_mutex_unlock(&g_lock);
    return (int64_t)copy;
}

int64_t bp_ca_path(uint8_t *out, uint64_t cap) {
    pthread_mutex_lock(&g_ca_lock);
    size_t len = strlen(g_ca_path);
    size_t copy = len < (size_t)cap ? len : (size_t)cap;
    if (copy > 0 && out) memcpy(out, g_ca_path, copy);
    pthread_mutex_unlock(&g_ca_lock);
    return (int64_t)copy;
}

uint32_t bp_replay(uint32_t idx) {
    pthread_mutex_lock(&g_lock);
    if (idx >= g_count) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    const Exchange *e = &g_exchanges[idx];
    if (strcasecmp(e->method, "CONNECT") == 0) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    ReplayJob *job = calloc(1, sizeof(ReplayJob));
    job->is_https = strcmp(e->scheme, "https") == 0;
    snprintf(job->method, sizeof(job->method), "%s", e->method);
    snprintf(job->host, sizeof(job->host), "%s", e->host);
    snprintf(job->path, sizeof(job->path), "%s", e->path);
    job->req_headers = strdup(e->req_headers ? e->req_headers : "");
    job->req_body = dup_str_limit(e->req_body ? e->req_body : "", e->req_body_len, BP_MAX_BODY);
    job->req_body_len = e->req_body_len;
    pthread_mutex_unlock(&g_lock);

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, replay_thread, job) != 0) {
        pthread_attr_destroy(&attr);
        free(job->req_headers);
        free(job->req_body);
        free(job);
        return 0;
    }
    pthread_attr_destroy(&attr);
    return 1;
}
