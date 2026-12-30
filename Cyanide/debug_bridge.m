//
//  debug_bridge.m
//  AMstike
//
//  LAN debug bridge: one line per request, one response per line.
//
//    <password> PING
//    <password> INFO
//    <password> STATE
//    <password> LOG [lines]
//    <password> READ <hex addr> <size>
//    <password> WRITE <hex addr> <hex bytes>
//    <password> QUIT
//
//  The password is the first token on every line and is never echoed back.
//  The bridge is opt-in: AppDelegate starts it only when DebugBridgeEnabled is
//  set, and only after the kernel session is ready for kernel commands.
//

#import "debug_bridge.h"
#import "LogTextView.h"
#import "kexploit/terminus_backend.h"
#import <pthread.h>
#import <stdatomic.h>
#import <UIKit/UIKit.h>

#import <arpa/inet.h>
#import <errno.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/types.h>
#import <sys/utsname.h>
#import <unistd.h>

static int g_listen_fd = -1;
static uint16_t g_port = 0;
static NSString *g_password = nil;
static _Atomic int g_clients = 0;
static _Atomic int g_started = 0;

// Response builder. Every reply is one line terminated by '\n'.
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} DBBuilder;

static void db_init(DBBuilder *b)
{
    b->cap = 4096;
    b->len = 0;
    b->buf = malloc(b->cap);
    if (b->buf) b->buf[0] = '\0';
}

static void db_append(DBBuilder *b, const char *fmt, ...)
{
    if (!b->buf) return;
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return; }
    if (b->len + (size_t)need + 1 > b->cap) {
        size_t ncap = b->cap * 2;
        while (ncap < b->len + (size_t)need + 1) ncap *= 2;
        char *nb = realloc(b->buf, ncap);
        if (!nb) { va_end(ap2); return; }
        b->buf = nb;
        b->cap = ncap;
    }
    vsnprintf(b->buf + b->len, b->cap - b->len, fmt, ap2);
    b->len += (size_t)need;
    va_end(ap2);
}

static void db_line(DBBuilder *b, const char *fmt, ...)
{
    if (!b || !b->buf) return;
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return; }
    if (b->len + (size_t)need + 2 > b->cap) {
        size_t ncap = b->cap * 2;
        while (ncap < b->len + (size_t)need + 2) ncap *= 2;
        char *nb = realloc(b->buf, ncap);
        if (!nb) { va_end(ap2); return; }
        b->buf = nb;
        b->cap = ncap;
    }
    vsnprintf(b->buf + b->len, b->cap - b->len, fmt, ap2);
    b->len += (size_t)need;
    b->buf[b->len++] = '\n';
    b->buf[b->len] = '\0';
    va_end(ap2);
}

static void db_send(int fd, const char *data, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, data + off, len - off, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
}

static void db_send_str(int fd, const char *s)
{
    if (!s) s = "";
    db_send(fd, s, strlen(s));
}

static BOOL db_parse_hex_u64(const char *s, uint64_t *out)
{
    if (!s || !*s) return NO;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (!*s || strlen(s) > 16) return NO;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        unsigned d;
        if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A' + 10);
        else return NO;
        v = (v << 4) | d;
    }
    *out = v;
    return YES;
}

static int db_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t db_parse_hex_bytes(const char *s, uint8_t *out, size_t max)
{
    size_t n = 0;
    if (!s) return 0;
    while (*s && n < max) {
        while (*s == ':' || *s == ' ') s++;
        int hi = db_hex_nibble(*s);
        if (hi < 0) break;
        s++;
        int lo = db_hex_nibble(*s);
        if (lo < 0) break;
        s++;
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static void db_info(DBBuilder *b)
{
    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);
    NSString *ver = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"?";
    db_line(b, "OK AMstike");
    db_line(b, "machine=%s", u.machine);
    db_line(b, "sysname=%s", u.sysname);
    db_line(b, "release=%s", u.release);
    db_line(b, "ios_version=%s", [[UIDevice currentDevice].systemVersion UTF8String] ?: "?");
    db_line(b, "build=%s", [[[[NSBundle mainBundle] infoDictionary][@"CFBundleVersion"] description] UTF8String] ?: "?");
    db_line(b, "app_version=%s", [ver UTF8String]);
    db_line(b, "pid=%d", (int)getpid());
    db_line(b, "terminus_ready=%d", terminus_backend_is_ready() ? 1 : 0);
    db_line(b, "terminus_active=%d", terminus_backend_is_active() ? 1 : 0);
    const char *profile = terminus_backend_profile_name();
    db_line(b, "profile=%s", profile ? profile : "none");
    db_line(b, "kernel_base=0x%016llx", (unsigned long long)terminus_backend_kernel_base());
    db_line(b, "kernel_slide=0x%016llx", (unsigned long long)terminus_backend_kernel_slide());
    db_line(b, "allproc=0x%016llx", (unsigned long long)terminus_backend_allproc());
    db_line(b, "kernproc=0x%016llx", (unsigned long long)terminus_backend_kernproc_global());
    db_line(b, "clients=%d", atomic_load(&g_clients));
}

static void db_state(DBBuilder *b)
{
    db_line(b, "terminus_ready=%d", terminus_backend_is_ready() ? 1 : 0);
    db_line(b, "terminus_active=%d", terminus_backend_is_active() ? 1 : 0);
    db_line(b, "kernel_base=0x%016llx", (unsigned long long)terminus_backend_kernel_base());
    db_line(b, "kernel_slide=0x%016llx", (unsigned long long)terminus_backend_kernel_slide());
}

static void db_log(DBBuilder *b, int lines)
{
    if (lines <= 0) lines = 40;
    if (lines > 500) lines = 500;
    NSString *path = log_most_recent_session_path();
    if (!path) {
        path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/live.log"];
    }
    NSString *content = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!content) {
        db_line(b, "ERR no log file");
        return;
    }
    NSArray<NSString *> *all = [content componentsSeparatedByString:@"\n"];
    NSInteger start = (NSInteger)all.count - lines;
    if (start < 0) start = 0;
    db_line(b, "LOG lines=%ld", (long)lines);
    for (NSInteger i = start; i < (NSInteger)all.count; i++) {
        NSData *data = [all[(NSUInteger)i] dataUsingEncoding:NSUTF8StringEncoding];
        if (data.length == 0) { db_line(b, ""); continue; }
        db_append(b, "%.*s", (int)MIN(data.length, (NSUInteger)4000), (const char *)data.bytes);
        db_line(b, "");
    }
}

static void db_read(DBBuilder *b, const char *addrTok, const char *sizeTok)
{
    uint64_t addr = 0;
    uint64_t size = 0;
    if (!db_parse_hex_u64(addrTok, &addr)) { db_line(b, "ERR bad address"); return; }
    if (!db_parse_hex_u64(sizeTok, &size) || size == 0) { db_line(b, "ERR bad size"); return; }
    if (size > 4096) { db_line(b, "ERR size too large (max 0x1000)"); return; }
    if (!terminus_backend_is_ready()) { db_line(b, "ERR terminus not ready"); return; }
    uint8_t *buf = calloc(1, (size_t)size);
    if (!buf) { db_line(b, "ERR oom"); return; }
    int st = terminus_backend_read(addr, buf, (size_t)size);
    if (st != 0) {
        db_line(b, "ERR read status=%d", st);
        free(buf);
        return;
    }
    db_append(b, "OK ");
    for (uint64_t i = 0; i < size; i++) db_append(b, "%02x", buf[i]);
    db_line(b, "");
    free(buf);
}

static void db_write(DBBuilder *b, const char *addrTok, const char *hex)
{
    uint64_t addr = 0;
    if (!db_parse_hex_u64(addrTok, &addr)) { db_line(b, "ERR bad address"); return; }
    uint8_t bytes[4096];
    size_t n = db_parse_hex_bytes(hex, bytes, sizeof(bytes));
    if (n == 0) { db_line(b, "ERR bad hex"); return; }
    if (!terminus_backend_is_ready()) { db_line(b, "ERR terminus not ready"); return; }
    int st = terminus_backend_write(addr, bytes, n);
    if (st != 0) { db_line(b, "ERR write status=%d", st); return; }
    db_line(b, "OK wrote=%zu", n);
}

static void db_handle(int fd, char *line)
{
    char *save = NULL;
    char *pw = strtok_r(line, " \t\r\n", &save);
    if (!pw) return;
    if (g_password.length && strcmp(pw, g_password.UTF8String) != 0) {
        db_send_str(fd, "ERR auth\n");
        return;
    }
    char *cmd = strtok_r(NULL, " \t\r\n", &save);
    if (!cmd) { db_send_str(fd, "ERR no command\n"); return; }

    DBBuilder b;
    db_init(&b);
    if (strcasecmp(cmd, "PING") == 0) {
        db_line(&b, "PONG");
    } else if (strcasecmp(cmd, "INFO") == 0) {
        db_info(&b);
    } else if (strcasecmp(cmd, "STATE") == 0) {
        db_state(&b);
    } else if (strcasecmp(cmd, "LOG") == 0) {
        char *n = strtok_r(NULL, " \t\r\n", &save);
        db_log(&b, n ? atoi(n) : 40);
    } else if (strcasecmp(cmd, "READ") == 0) {
        char *addr = strtok_r(NULL, " \t\r\n", &save);
        char *size = strtok_r(NULL, " \t\r\n", &save);
        db_read(&b, addr, size);
    } else if (strcasecmp(cmd, "WRITE") == 0) {
        char *addr = strtok_r(NULL, " \t\r\n", &save);
        char *hex = strtok_r(NULL, " \t\r\n", &save);
        db_write(&b, addr, hex);
    } else if (strcasecmp(cmd, "QUIT") == 0) {
        db_line(&b, "BYE");
        db_send(fd, b.buf, b.len);
        free(b.buf);
        close(fd);
        atomic_fetch_sub(&g_clients, 1);
        return NULL;
    } else {
        db_line(&b, "ERR unknown command (PING INFO STATE LOG READ WRITE QUIT)");
    }
    db_send(fd, b.buf, b.len);
    free(b.buf);
}

static void *db_client_thread(void *arg)
{
    int fd = (int)(intptr_t)arg;
    atomic_fetch_add(&g_clients, 1);
    char line[8192];
    size_t off = 0;
    while (1) {
        ssize_t n = recv(fd, line + off, sizeof(line) - off - 1, 0);
        if (n <= 0) break;
        off += (size_t)n;
        line[off] = '\0';
        char *nl;
        while ((nl = strchr(line, '\n')) != NULL) {
            *nl = '\0';
            db_handle(fd, line);
            size_t rest = off - (size_t)(nl - line) - 1;
            memmove(line, nl + 1, rest);
            off = rest;
            line[off] = '\0';
        }
        if (off >= sizeof(line) - 1) off = 0;
    }
    close(fd);
    atomic_fetch_sub(&g_clients, 1);
    return NULL;
}

static void *db_accept_thread(void *arg)
{
    (void)arg;
    while (1) {
        struct sockaddr_in addr;
        socklen_t alen = sizeof(addr);
        int cfd = accept(g_listen_fd, (struct sockaddr *)&addr, &alen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&th, &attr, db_client_thread, (void *)(intptr_t)cfd);
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

void debug_bridge_start(uint16_t port, NSString *password)
{
    if (atomic_load(&g_started)) return;
    if (port == 0) port = 2323;
    g_password = password ?: @"amstike";

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return;
    }
    if (listen(fd, 8) < 0) {
        close(fd);
        return;
    }
    g_listen_fd = fd;
    g_port = port;
    atomic_store(&g_started, 1);

    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, db_accept_thread, NULL);
    pthread_attr_destroy(&attr);
}

void debug_bridge_stop(void)
{
    if (!atomic_load(&g_started)) return;
    atomic_store(&g_started, 0);
    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
        close(g_listen_fd);
        g_listen_fd = -1;
    }
}

NSString *debug_bridge_status(void)
{
    if (!atomic_load(&g_started)) return @"stopped";
    return [NSString stringWithFormat:@"listening (port=%u, clients=%d)",
            (unsigned)g_port, atomic_load(&g_clients)];
}
