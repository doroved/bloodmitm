// Cross-platform compatibility layer for BloodMITM (macOS, Linux, Windows).
#ifndef BLOODMITM_COMPAT_H
#define BLOODMITM_COMPAT_H

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
  #ifndef _CRT_SECURE_NO_WARNINGS
  #define _CRT_SECURE_NO_WARNINGS
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <direct.h>
  #include <io.h>
  #include <sys/stat.h>

  typedef intptr_t ssize_t;
  #define SHUT_RDWR SD_BOTH
  #define getpid() ((int)GetCurrentProcessId())
  #ifndef S_ISDIR
  #define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
  #endif
  #define strcasecmp _stricmp
  #define strncasecmp _strnicmp
  #ifndef strdup
  #define strdup _strdup
  #endif
  #define popen _popen
  #define pclose _pclose

  static inline void bm_close_sock(int fd) { closesocket((SOCKET)fd); }
  static inline void bm_mkdir(const char *p) { _mkdir(p); }
  static inline void bm_sleep_ms(uint32_t ms) { Sleep(ms); }
  static inline void bm_chmod_600(const char *p) { (void)p; }
  static inline uint64_t bm_now_ms(void) { return (uint64_t)GetTickCount64(); }
  static inline const char *bm_home_dir(void) {
      const char *h = getenv("USERPROFILE");
      return (h && h[0]) ? h : getenv("HOME");
  }
  static inline void bm_localtime(const time_t *t, struct tm *out) { localtime_s(out, t); }
  static inline void bm_sock_init(void) {
      static bool done = false;
      if (!done) { WSADATA w; WSAStartup(MAKEWORD(2, 2), &w); done = true; }
  }
  static inline void bm_set_sock_timeout(int fd, int sec) {
      DWORD ms = (DWORD)(sec * 1000);
      setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
      setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms));
  }
  static inline void bm_set_reuseaddr(int fd) {
      int one = 1;
      setsockopt((SOCKET)fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
  }

  // Minimal pthread shim on Win32 SRWLOCK + CreateThread
  typedef SRWLOCK pthread_mutex_t;
  #define PTHREAD_MUTEX_INITIALIZER SRWLOCK_INIT
  static inline void pthread_mutex_lock(pthread_mutex_t *m) { AcquireSRWLockExclusive(m); }
  static inline void pthread_mutex_unlock(pthread_mutex_t *m) { ReleaseSRWLockExclusive(m); }

  typedef HANDLE pthread_t;
  typedef struct { int detached; } pthread_attr_t;
  #define PTHREAD_CREATE_DETACHED 1
  static inline void pthread_attr_init(pthread_attr_t *a) { a->detached = 0; }
  static inline void pthread_attr_setdetachstate(pthread_attr_t *a, int d) { a->detached = d; }
  static inline void pthread_attr_destroy(pthread_attr_t *a) { (void)a; }

  typedef struct { void *(*fn)(void *); void *arg; } bm_th_arg;
  static DWORD WINAPI bm_th_trampoline(LPVOID p) {
      bm_th_arg *a = (bm_th_arg *)p;
      void *(*fn)(void *) = a->fn;
      void *arg = a->arg;
      free(a);
      fn(arg);
      return 0;
  }
  static inline int pthread_create(pthread_t *th, const pthread_attr_t *attr, void *(*fn)(void *), void *arg) {
      bm_th_arg *a = (bm_th_arg *)malloc(sizeof(bm_th_arg));
      if (!a) return -1;
      a->fn = fn;
      a->arg = arg;
      HANDLE h = CreateThread(NULL, 0, bm_th_trampoline, a, 0, NULL);
      if (!h) { free(a); return -1; }
      if (attr && attr->detached) { CloseHandle(h); if (th) *th = NULL; }
      else if (th) *th = h;
      return 0;
  }
  static inline int pthread_join(pthread_t th, void **ret) {
      (void)ret;
      if (!th) return 0;
      WaitForSingleObject(th, INFINITE);
      CloseHandle(th);
      return 0;
  }
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <pthread.h>
  #include <signal.h>
  #include <strings.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <sys/stat.h>
  #include <sys/time.h>
  #include <sys/wait.h>
  #include <unistd.h>

  static inline void bm_close_sock(int fd) { close(fd); }
  static inline void bm_mkdir(const char *p) { mkdir(p, 0700); }
  static inline void bm_sleep_ms(uint32_t ms) { usleep((useconds_t)ms * 1000u); }
  static inline void bm_chmod_600(const char *p) { chmod(p, 0600); }
  static inline uint64_t bm_now_ms(void) {
      struct timeval tv;
      gettimeofday(&tv, NULL);
      return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)tv.tv_usec / 1000ULL;
  }
  static inline const char *bm_home_dir(void) { return getenv("HOME"); }
  static inline void bm_localtime(const time_t *t, struct tm *out) { localtime_r(t, out); }
  static inline void bm_sock_init(void) { signal(SIGPIPE, SIG_IGN); }
  static inline void bm_set_sock_timeout(int fd, int sec) {
      struct timeval tv = { .tv_sec = sec, .tv_usec = 0 };
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  #ifdef SO_NOSIGPIPE
      int one = 1;
      setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
  #endif
  }
  static inline void bm_set_reuseaddr(int fd) {
      int one = 1;
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  }
#endif

// Portable case-insensitive substring search (works identically on macOS, Linux, Windows)
static inline const char *bm_strcasestr(const char *hay, const char *needle) {
    if (!hay || !needle) return NULL;
    if (!*needle) return hay;
    size_t nlen = strlen(needle);
    for (; *hay; hay++) {
        if (tolower((unsigned char)*hay) == tolower((unsigned char)*needle)) {
            if (strncasecmp(hay, needle, nlen) == 0) return hay;
        }
    }
    return NULL;
}

#endif // BLOODMITM_COMPAT_H
