// BloodMITM lightweight auto-updater (GitHub Releases + SHA-256 + Ed25519 via OpenSSL 3)
// No Apple Developer certificate required: files downloaded by the app itself do not get
// com.apple.quarantine, so ad-hoc signed updates swap and relaunch seamlessly on Apple Silicon.

#include <ctype.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#define BM_VERSION      "0.1.0"
#define BM_GITHUB_REPO  "doroved/bloodmitm"

// Optional 64-hex-char Ed25519 public key (32 bytes) to enforce cryptographic signature checks.
// Generate a keypair with:
//   openssl genpkey -algorithm ED25519 -out release_priv.pem
//   openssl pkey -in release_priv.pem -pubout -outform DER | tail -c 32 | xxd -p -c 32
// Leave empty to verify SHA-256 only (convenient for forks before setting up signing keys).
#define BM_ED25519_PUB_HEX ""

enum {
    UPD_IDLE = 0,
    UPD_CHECKING = 1,
    UPD_UP_TO_DATE = 2,
    UPD_AVAILABLE = 3,
    UPD_DOWNLOADING = 4,
    UPD_RESTARTING = 5,
    UPD_ERROR = 6
};

static pthread_mutex_t g_upd_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_upd_status = UPD_IDLE;
static char g_upd_latest[64] = {0};
static char g_upd_tar_url[512] = {0};
static char g_upd_sig_url[512] = {0};
static char g_upd_sha_url[512] = {0};
static char g_upd_err[256] = {0};

static void upd_set_err(const char *msg) {
    pthread_mutex_lock(&g_upd_mu);
    snprintf(g_upd_err, sizeof(g_upd_err), "%s", msg ? msg : "Update failed");
    g_upd_status = UPD_ERROR;
    pthread_mutex_unlock(&g_upd_mu);
}

static bool parse_semver(const char *s, int *maj, int *min, int *pat) {
    if (!s) return false;
    while (*s == 'v' || *s == 'V' || *s == ' ') s++;
    *maj = *min = *pat = 0;
    return sscanf(s, "%d.%d.%d", maj, min, pat) >= 2;
}

static bool is_newer_version(const char *cur, const char *cand) {
    int c1, c2, c3, n1, n2, n3;
    if (!parse_semver(cur, &c1, &c2, &c3)) return false;
    if (!parse_semver(cand, &n1, &n2, &n3)) return false;
    if (n1 != c1) return n1 > c1;
    if (n2 != c2) return n2 > c2;
    return n3 > c3;
}

static bool json_find_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static void find_release_assets(const char *json, char *tar_u, size_t tcap,
                                char *sig_u, size_t scap, char *sha_u, size_t hcap) {
    tar_u[0] = sig_u[0] = sha_u[0] = '\0';
    const char *p = json;
    while ((p = strstr(p, "\"browser_download_url\"")) != NULL) {
        char url[512] = {0};
        if (json_find_str(p, "browser_download_url", url, sizeof(url))) {
            size_t len = strlen(url);
            if (len > 7 && strcmp(url + len - 7, ".tar.gz") == 0 && !tar_u[0]) {
                snprintf(tar_u, tcap, "%s", url);
            } else if (len > 4 && strcmp(url + len - 4, ".sig") == 0 && !sig_u[0]) {
                snprintf(sig_u, scap, "%s", url);
            } else if (strstr(url, "SHA256SUMS") && !sha_u[0]) {
                snprintf(sha_u, hcap, "%s", url);
            }
        }
        p += 22;
    }
}

static bool hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (strlen(hex) < out_len * 2) return false;
    for (size_t i = 0; i < out_len; i++) {
        unsigned int v = 0;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return false;
        out[i] = (uint8_t)v;
    }
    return true;
}

static bool sha256_file_hex(const char *path, char out_hex[65]) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) { fclose(f); return false; }
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);
    uint8_t buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) EVP_DigestUpdate(md, buf, n);
    uint8_t hash[32];
    unsigned int hlen = 0;
    EVP_DigestFinal_ex(md, hash, &hlen);
    EVP_MD_CTX_free(md);
    fclose(f);
    for (int i = 0; i < 32; i++) sprintf(out_hex + i * 2, "%02x", hash[i]);
    out_hex[64] = '\0';
    return hlen == 32;
}

static bool verify_ed25519_file(const char *file_path, const char *sig_path, const char *pub_hex) {
    uint8_t pub[32], sig[64];
    if (!hex_to_bytes(pub_hex, pub, 32)) return false;

    FILE *sf = fopen(sig_path, "rb");
    if (!sf) return false;
    uint8_t sbuf[256];
    size_t sn = fread(sbuf, 1, sizeof(sbuf) - 1, sf);
    fclose(sf);
    if (sn == 64) {
        memcpy(sig, sbuf, 64);
    } else {
        sbuf[sn] = '\0';
        if (!hex_to_bytes((const char *)sbuf, sig, 64)) return false;
    }

    FILE *ff = fopen(file_path, "rb");
    if (!ff) return false;
    fseek(ff, 0, SEEK_END);
    long fsz = ftell(ff);
    fseek(ff, 0, SEEK_SET);
    if (fsz <= 0 || fsz > 64 * 1024 * 1024) { fclose(ff); return false; }
    uint8_t *data = (uint8_t *)malloc((size_t)fsz);
    if (!data) { fclose(ff); return false; }
    size_t rn = fread(data, 1, (size_t)fsz, ff);
    fclose(ff);
    if ((long)rn != fsz) { free(data); return false; }

    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    if (!pkey) { free(data); return false; }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = false;
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1) {
        ok = (EVP_DigestVerify(ctx, sig, 64, data, (size_t)fsz) == 1);
    }
    if (ctx) EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    free(data);
    return ok;
}

static bool get_current_app_bundle(char *out, size_t cap) {
    char exe[1024] = {0};
    uint32_t sz = sizeof(exe);
    if (_NSGetExecutablePath(exe, &sz) != 0) return false;
    char realp[1024] = {0};
    if (!realpath(exe, realp)) snprintf(realp, sizeof(realp), "%s", exe);
    char *app = strstr(realp, ".app/Contents/MacOS/");
    if (!app) return false;
    size_t len = (size_t)(app - realp) + 4; // include ".app"
    if (len + 1 > cap) return false;
    memcpy(out, realp, len);
    out[len] = '\0';
    return true;
}

static bool url_is_safe(const char *u) {
    if (!u || strncmp(u, "https://", 8) != 0) return false;
    for (const char *p = u; *p; p++) {
        if (*p == '\'' || *p == '"' || *p == ';' || *p == '`' || *p == '$' || isspace((unsigned char)*p))
            return false;
    }
    return true;
}

static void *upd_check_thread(void *arg) {
    (void)arg;
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "curl -fsSL --max-time 8 -H 'Accept: application/vnd.github+json' "
             "-H 'User-Agent: BloodMITM/%s' "
             "'https://api.github.com/repos/%s/releases/latest' 2>/dev/null",
             BM_VERSION, BM_GITHUB_REPO);
    FILE *fp = popen(cmd, "r");
    if (!fp) { upd_set_err("Failed to launch curl"); return NULL; }

    size_t cap = 65536, len = 0;
    char *json = (char *)malloc(cap);
    if (!json) { pclose(fp); upd_set_err("Out of memory"); return NULL; }
    size_t n;
    while ((n = fread(json + len, 1, cap - len - 1, fp)) > 0) {
        len += n;
        if (len + 1024 >= cap && cap < 262144) {
            cap *= 2;
            char *tmp = (char *)realloc(json, cap);
            if (!tmp) break;
            json = tmp;
        }
    }
    json[len] = '\0';
    int rc = pclose(fp);

    if (rc != 0 || len == 0) {
        free(json);
        // No published release yet -> treat as up to date
        pthread_mutex_lock(&g_upd_mu);
        g_upd_latest[0] = '\0';
        g_upd_err[0] = '\0';
        g_upd_status = UPD_UP_TO_DATE;
        pthread_mutex_unlock(&g_upd_mu);
        return NULL;
    }

    char tag[64] = {0}, tar_u[512] = {0}, sig_u[512] = {0}, sha_u[512] = {0};
    if (!json_find_str(json, "tag_name", tag, sizeof(tag))) {
        free(json);
        pthread_mutex_lock(&g_upd_mu);
        g_upd_status = UPD_UP_TO_DATE;
        pthread_mutex_unlock(&g_upd_mu);
        return NULL;
    }
    find_release_assets(json, tar_u, sizeof(tar_u), sig_u, sizeof(sig_u), sha_u, sizeof(sha_u));
    free(json);

    pthread_mutex_lock(&g_upd_mu);
    snprintf(g_upd_latest, sizeof(g_upd_latest), "%s", tag);
    snprintf(g_upd_tar_url, sizeof(g_upd_tar_url), "%s", tar_u);
    snprintf(g_upd_sig_url, sizeof(g_upd_sig_url), "%s", sig_u);
    snprintf(g_upd_sha_url, sizeof(g_upd_sha_url), "%s", sha_u);
    if (is_newer_version(BM_VERSION, tag) && tar_u[0]) {
        g_upd_status = UPD_AVAILABLE;
    } else {
        g_upd_status = UPD_UP_TO_DATE;
    }
    pthread_mutex_unlock(&g_upd_mu);
    return NULL;
}

static void *upd_install_thread(void *arg) {
    (void)arg;
    char tar_u[512], sig_u[512], sha_u[512];
    pthread_mutex_lock(&g_upd_mu);
    snprintf(tar_u, sizeof(tar_u), "%s", g_upd_tar_url);
    snprintf(sig_u, sizeof(sig_u), "%s", g_upd_sig_url);
    snprintf(sha_u, sizeof(sha_u), "%s", g_upd_sha_url);
    pthread_mutex_unlock(&g_upd_mu);

    if (!url_is_safe(tar_u)) { upd_set_err("Invalid release download URL"); return NULL; }

    char cur_app[1024] = {0};
    if (!get_current_app_bundle(cur_app, sizeof(cur_app))) {
        upd_set_err("Auto-update requires running BloodMITM.app");
        return NULL;
    }

    const char *work = "/tmp/bloodmitm-update";
    char cmd[2048];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s' && mkdir -p '%s'", work, work);
    if (system(cmd) != 0) { upd_set_err("Failed to prepare temp directory"); return NULL; }

    char tar_path[256], sig_path[256], sha_path[256];
    snprintf(tar_path, sizeof(tar_path), "%s/release.tar.gz", work);
    snprintf(sig_path, sizeof(sig_path), "%s/release.tar.gz.sig", work);
    snprintf(sha_path, sizeof(sha_path), "%s/SHA256SUMS.txt", work);

    snprintf(cmd, sizeof(cmd), "curl -fsSL --max-time 60 '%s' -o '%s'", tar_u, tar_path);
    if (system(cmd) != 0) { upd_set_err("Failed to download release archive"); return NULL; }

    // 1. Optional SHA-256 verification against SHA256SUMS.txt
    if (sha_u[0] && url_is_safe(sha_u)) {
        snprintf(cmd, sizeof(cmd), "curl -fsSL --max-time 15 '%s' -o '%s'", sha_u, sha_path);
        if (system(cmd) == 0) {
            char got[65] = {0};
            if (!sha256_file_hex(tar_path, got)) { upd_set_err("SHA-256 hash failed"); return NULL; }
            FILE *sf = fopen(sha_path, "r");
            bool match = false;
            if (sf) {
                char line[512];
                while (fgets(line, sizeof(line), sf)) {
                    if (strncasecmp(line, got, 64) == 0) { match = true; break; }
                }
                fclose(sf);
            }
            if (!match) { upd_set_err("SHA-256 checksum mismatch"); return NULL; }
        }
    }

    // 2. Ed25519 cryptographic signature verification (enforced when BM_ED25519_PUB_HEX is set)
    if (strlen(BM_ED25519_PUB_HEX) == 64) {
        if (!sig_u[0] || !url_is_safe(sig_u)) { upd_set_err("Missing Ed25519 .sig in release"); return NULL; }
        snprintf(cmd, sizeof(cmd), "curl -fsSL --max-time 15 '%s' -o '%s'", sig_u, sig_path);
        if (system(cmd) != 0) { upd_set_err("Failed to download .sig file"); return NULL; }
        if (!verify_ed25519_file(tar_path, sig_path, BM_ED25519_PUB_HEX)) {
            upd_set_err("Invalid Ed25519 signature — update aborted");
            return NULL;
        }
    }

    // 3. Extract BloodMITM.app (downloaded by app -> no com.apple.quarantine!)
    snprintf(cmd, sizeof(cmd), "tar -xzf '%s' -C '%s'", tar_path, work);
    if (system(cmd) != 0) { upd_set_err("Failed to extract archive"); return NULL; }

    char new_app[512];
    snprintf(new_app, sizeof(new_app), "%s/BloodMITM.app", work);
    struct stat st;
    if (stat(new_app, &st) != 0 || !S_ISDIR(st.st_mode)) {
        upd_set_err("Archive does not contain BloodMITM.app");
        return NULL;
    }

    // 4. Spawn detached swap-and-relaunch helper; Blood main loop will stop proxy & exit cleanly
    snprintf(cmd, sizeof(cmd),
             "nohup /bin/sh -c '"
             "sleep 0.6; "
             "mv \"$1\" \"$1.old\" && mv \"$2\" \"$1\" && rm -rf \"$1.old\" && open -n \"$1\""
             "' _ '%s' '%s' >/dev/null 2>&1 &",
             cur_app, new_app);
    if (system(cmd) != 0) { upd_set_err("Failed to launch updater helper"); return NULL; }

    pthread_mutex_lock(&g_upd_mu);
    g_upd_status = UPD_RESTARTING;
    pthread_mutex_unlock(&g_upd_mu);
    return NULL;
}

uint32_t bp_upd_status(void) {
    pthread_mutex_lock(&g_upd_mu);
    uint32_t s = g_upd_status;
    pthread_mutex_unlock(&g_upd_mu);
    return s;
}

uint32_t bp_upd_check(void) {
    pthread_mutex_lock(&g_upd_mu);
    if (g_upd_status == UPD_CHECKING || g_upd_status == UPD_DOWNLOADING || g_upd_status == UPD_RESTARTING) {
        pthread_mutex_unlock(&g_upd_mu);
        return 0;
    }
    g_upd_status = UPD_CHECKING;
    g_upd_err[0] = '\0';
    pthread_mutex_unlock(&g_upd_mu);

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, upd_check_thread, NULL);
    pthread_attr_destroy(&attr);
    return 1;
}

uint32_t bp_upd_install(void) {
    pthread_mutex_lock(&g_upd_mu);
    if (g_upd_status != UPD_AVAILABLE) {
        pthread_mutex_unlock(&g_upd_mu);
        return 0;
    }
    g_upd_status = UPD_DOWNLOADING;
    g_upd_err[0] = '\0';
    pthread_mutex_unlock(&g_upd_mu);

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, upd_install_thread, NULL);
    pthread_attr_destroy(&attr);
    return 1;
}

int64_t bp_upd_info(uint32_t field, uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return 0;
    const char *src = "";
    pthread_mutex_lock(&g_upd_mu);
    if (field == 0) src = BM_VERSION;
    else if (field == 1) src = g_upd_latest;
    else if (field == 2) src = g_upd_err;
    size_t n = strlen(src);
    if (n >= cap) n = (size_t)cap - 1;
    memcpy(out, src, n);
    out[n] = '\0';
    pthread_mutex_unlock(&g_upd_mu);
    return (int64_t)n;
}
