#include <jni.h>
#include <string>
#include <vector>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <errno.h>
#include <dirent.h>
#include <poll.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <android/log.h>
#include <atomic>

#ifdef NDEBUG
#define LOGI(...) ((void)0)
#define LOGW(...) ((void)0)
#define LOGE(...) ((void)0)
#else
#define TAG "NativeSecurity"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)
#endif

// Threat bitmask constants matching Kotlin
#define THREAT_DEBUGGER_ATTACHED         0x0001
#define THREAT_PTRACE_FAILED             0x0002 // Deprecated: active ptrace removed to prevent false positives
#define THREAT_FRIDA_MEMORY_INJECTED     0x0004
#define THREAT_FRIDA_THREADS_RUNNING     0x0008
#define THREAT_FRIDA_DBUS_SERVER         0x0010
#define THREAT_ROOT_ABSTRACT_SOCKET      0x0020
#define THREAT_ROOT_BINARY_RAW_SYSCALL   0x0040
#define THREAT_ROOT_OVERLAY_MOUNT        0x0080

// Native scan error bitmask constants
#define ERROR_NONE                       0x0000
#define ERROR_STATUS_READ                0x0001
#define ERROR_MAPS_READ                  0x0002
#define ERROR_TASK_READ                  0x0004
#define ERROR_MOUNTS_READ                0x0008
#define ERROR_UNIX_READ                  0x0010
#define ERROR_TCP_READ                   0x0020

// Thread-safe synchronization and storage for errors encountered during native scans
#include <mutex>
static std::mutex g_scan_mutex;
static thread_local bool t_has_scan_errors = false;
static thread_local int t_last_scan_errors = ERROR_NONE;
static std::atomic<int> g_last_scan_errors{ERROR_NONE};

// Compile-time XOR string masking to prevent static binary inspection (e.g. `strings libnative_security.so`)
template <size_t N, char K = 0x57>
class XorStr {
private:
    char m_data[N];
public:
    constexpr XorStr(const char (&str)[N]) : m_data{} {
        for (size_t i = 0; i < N; ++i) {
            m_data[i] = str[i] ^ K;
        }
    }

    std::string str() const {
        std::string s;
        s.resize(N - 1);
        for (size_t i = 0; i < N - 1; ++i) {
            s[i] = m_data[i] ^ K;
        }
        return s;
    }
};

#define XOR(s) (XorStr<sizeof(s)>(s).str())

// Direct syscall wrappers provide defense-in-depth against userspace libc hooking.
// Note: syscalls are not an absolute guarantee against kernel-level instrumentation or seccomp/ptrace filters.
#if defined(__aarch64__)
static inline long sys_call4(long num, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = num;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ __volatile__(
        "svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
        : "memory", "cc"
    );
    return x0;
}
static inline long sys_call2(long num, long a0, long a1) {
    return sys_call4(num, a0, a1, 0, 0);
}
static inline long sys_call1(long num, long a0) {
    return sys_call4(num, a0, 0, 0, 0);
}
static inline long sys_call0(long num) {
    return sys_call4(num, 0, 0, 0, 0);
}
#else
static inline long sys_call4(long num, long a0, long a1, long a2, long a3) {
    return syscall(num, a0, a1, a2, a3);
}
static inline long sys_call2(long num, long a0, long a1) {
    return syscall(num, a0, a1);
}
static inline long sys_call1(long num, long a0) {
    return syscall(num, a0);
}
static inline long sys_call0(long num) {
    return syscall(num);
}
#endif

// Raw file operations
static inline int raw_open(const char* path, int flags) {
#if defined(__NR_openat)
    return (int)sys_call4(__NR_openat, AT_FDCWD, (long)path, flags, 0);
#elif defined(__NR_open)
    return (int)sys_call2(__NR_open, (long)path, flags);
#else
    return open(path, flags);
#endif
}

static inline ssize_t raw_read(int fd, void* buf, size_t count) {
    return (ssize_t)sys_call4(__NR_read, (long)fd, (long)buf, (long)count, 0);
}

static inline int raw_close(int fd) {
    return (int)sys_call1(__NR_close, (long)fd);
}

static inline pid_t raw_getpid() {
#if defined(__NR_getpid)
    return (pid_t)sys_call0(__NR_getpid);
#else
    return getpid();
#endif
}

static inline int raw_kill(pid_t pid, int sig) {
#if defined(__NR_kill)
    return (int)sys_call2(__NR_kill, (long)pid, (long)sig);
#else
    return kill(pid, sig);
#endif
}

static inline int64_t get_monotonic_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((int64_t)ts.tv_sec * 1000LL) + (ts.tv_nsec / 1000000LL);
}

// Immediate process termination when explicitly commanded by application policy
static void execute_hard_kill(const char* reason) {
    LOGE("Explicit process termination requested: %s", reason);
    raw_kill(raw_getpid(), SIGKILL);
    _exit(1);
}

// 1. Scan TracerPid in /proc/self/status and /proc/self/task/*/status via direct raw syscalls
// Accurately handles whitespace/tabs, catches per-thread ptrace attachment, and distinguishes read failures.
static bool check_tracer_pid_file(const char* path, bool* pOutError) {
    int fd = raw_open(path, O_RDONLY);
    if (fd < 0) {
        if (pOutError) *pOutError = true;
        return false;
    }

    char buffer[2048];
    ssize_t bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1);
    raw_close(fd);

    if (bytesRead <= 0) {
        if (pOutError) *pOutError = true;
        return false;
    }

    buffer[bytesRead] = '\0';
    std::string tracerTag = XOR("TracerPid:");
    char* pos = strstr(buffer, tracerTag.c_str());
    if (pos != nullptr) {
        pos += tracerTag.length();
        while (*pos == ' ' || *pos == '\t') pos++;
        int tracerPid = atoi(pos);
        if (tracerPid > 0) {
            LOGW("Active TracerPid detected in %s: %d", path, tracerPid);
            return true;
        }
    }
    return false;
}

static bool check_tracer_pid(bool* pOutError) {
    bool statusErr = false;
    if (check_tracer_pid_file(XOR("/proc/self/status").c_str(), &statusErr)) {
        return true;
    }
    if (statusErr) {
        LOGW("Failed to read /proc/self/status: errno=%d", errno);
        if (pOutError) *pOutError = true;
    }

    // Also inspect individual threads under /proc/self/task/<tid>/status for thread-scoped ptrace/gdb
    DIR* taskDir = opendir(XOR("/proc/self/task").c_str());
    if (taskDir != nullptr) {
        struct dirent* entry;
        std::string statusSuffix = XOR("/status");
        std::string taskPrefix = XOR("/proc/self/task/");
        while ((entry = readdir(taskDir)) != nullptr) {
            if (entry->d_name[0] == '.') continue;
            char tidStatusPath[256];
            snprintf(tidStatusPath, sizeof(tidStatusPath), "%s%s%s",
                     taskPrefix.c_str(), entry->d_name, statusSuffix.c_str());
            if (check_tracer_pid_file(tidStatusPath, nullptr)) {
                closedir(taskDir);
                return true;
            }
        }
        closedir(taskDir);
    }

    return false;
}

// 2. Scan /proc/self/maps for injected Frida memory segments & hook engines
// Handles partial lines, arbitrary line lengths with overlap preservation, and unclosed EOF lines.
static bool check_maps_for_injection(bool* pOutError) {
    int fd = raw_open(XOR("/proc/self/maps").c_str(), O_RDONLY);
    if (fd < 0) {
        LOGW("Failed to open /proc/self/maps: errno=%d", errno);
        if (pOutError) *pOutError = true;
        return false;
    }

    char chunk[2048];
    char line[1024];
    size_t line_len = 0;
    ssize_t bytes_read = 0;
    bool foundInjected = false;
    bool readError = false;

    // Strict signatures targeting Frida, Xposed, and Cydia Substrate (XOR-masked)
    std::string suspiciousSignatures[] = {
        XOR("frida-agent"),
        XOR("frida-gadget"),
        XOR("libfrida"),
        XOR("libgadget"),
        XOR("linjector"),
        XOR("libgum"),
        XOR("xposed.installer"),
        XOR("edxposed"),
        XOR("substrate"),
        XOR("cydia"),
        XOR("memfd:frida")
    };
    const size_t numSignatures = sizeof(suspiciousSignatures) / sizeof(suspiciousSignatures[0]);

    while ((bytes_read = raw_read(fd, chunk, sizeof(chunk))) > 0) {
        for (ssize_t i = 0; i < bytes_read; ++i) {
            char c = chunk[i];
            if (c == '\n') {
                line[line_len] = '\0';
                for (size_t k = 0; k < numSignatures; ++k) {
                    if (strstr(line, suspiciousSignatures[k].c_str()) != nullptr) {
                        LOGW("Injected library matched signature in maps line");
                        foundInjected = true;
                        break;
                    }
                }
                line_len = 0;
                if (foundInjected) break;
            } else {
                if (line_len < sizeof(line) - 1) {
                    line[line_len++] = c;
                } else {
                    // Line exceeds line buffer: test current slice
                    line[line_len] = '\0';
                    for (size_t k = 0; k < numSignatures; ++k) {
                        if (strstr(line, suspiciousSignatures[k].c_str()) != nullptr) {
                            foundInjected = true;
                            break;
                        }
                    }
                    if (foundInjected) break;

                    // Preserve trailing overlap (64 bytes) to avoid missing signatures that cross the buffer boundary
                    const size_t overlap = 64;
                    memmove(line, line + line_len - overlap, overlap);
                    line_len = overlap;
                    line[line_len++] = c;
                }
            }
        }
        if (foundInjected) break;
    }

    if (bytes_read < 0) {
        LOGW("Failed reading /proc/self/maps: errno=%d", errno);
        readError = true;
    }

    // Process EOF line if unclosed
    if (!foundInjected && line_len > 0) {
        line[line_len] = '\0';
        for (size_t k = 0; k < numSignatures; ++k) {
            if (strstr(line, suspiciousSignatures[k].c_str()) != nullptr) {
                foundInjected = true;
                break;
            }
        }
    }

    raw_close(fd);
    if (readError && pOutError) *pOutError = true;
    return foundInjected;
}

// 3. Scan /proc/self/task to inspect active thread names for Frida worker threads
static bool check_threads_for_frida(bool* pOutError) {
    DIR* dir = opendir(XOR("/proc/self/task").c_str());
    if (dir == nullptr) {
        LOGW("Failed to opendir /proc/self/task: errno=%d", errno);
        if (pOutError) *pOutError = true;
        return false;
    }

    struct dirent* entry;
    bool foundFridaThread = false;

    std::string suspiciousNames[] = {
        XOR("gum-js-loop"),
        XOR("pool-frida"),
        XOR("frida-"),
        XOR("frida-agent"),
        XOR("frida-gadget"),
        XOR("frida-worker")
    };
    const size_t numSuspicious = sizeof(suspiciousNames) / sizeof(suspiciousNames[0]);

    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] == '.') continue;

        char commPath[256];
        snprintf(commPath, sizeof(commPath), XOR("/proc/self/task/%s/comm").c_str(), entry->d_name);

        int fd = raw_open(commPath, O_RDONLY);
        if (fd >= 0) {
            char commBuf[64];
            ssize_t n = raw_read(fd, commBuf, sizeof(commBuf) - 1);
            raw_close(fd);
            if (n > 0) {
                commBuf[n] = '\0';
                for (ssize_t k = 0; k < n; ++k) {
                    if (commBuf[k] == '\n' || commBuf[k] == '\r') {
                        commBuf[k] = '\0';
                        break;
                    }
                }
                for (size_t i = 0; i < numSuspicious; ++i) {
                    if (strstr(commBuf, suspiciousNames[i].c_str()) != nullptr) {
                        LOGW("Frida worker thread detected (tid: %s)", entry->d_name);
                        foundFridaThread = true;
                        break;
                    }
                }
            }
        }
        if (foundFridaThread) break;
    }

    closedir(dir);
    return foundFridaThread;
}

// 4. Scan /proc/net/unix for root and cloaking abstract sockets
static bool check_abstract_unix_sockets(bool* pOutError) {
    int fd = raw_open(XOR("/proc/net/unix").c_str(), O_RDONLY);
    if (fd < 0) {
        LOGW("Failed to open /proc/net/unix: errno=%d", errno);
        if (pOutError) *pOutError = true;
        return false;
    }

    char buffer[4096];
    ssize_t bytesRead = 0;
    bool foundRootSocket = false;

    std::string socketSigs[] = {
        XOR("@magisk"),
        XOR("@zygisk"),
        XOR("@ksu"),
        XOR("@apatch")
    };
    const size_t numSigs = sizeof(socketSigs) / sizeof(socketSigs[0]);

    while ((bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1)) > 0) {
        buffer[bytesRead] = '\0';
        for (size_t i = 0; i < numSigs; ++i) {
            if (strstr(buffer, socketSigs[i].c_str()) != nullptr) {
                LOGW("Root abstract domain socket found");
                foundRootSocket = true;
                break;
            }
        }
        if (foundRootSocket) break;
    }

    if (bytesRead < 0) {
        LOGW("Failed reading /proc/net/unix: errno=%d", errno);
        if (pOutError) *pOutError = true;
    }

    raw_close(fd);
    return foundRootSocket;
}

// 5. Scan root binaries via direct raw syscalls
// Checks fstat(S_ISREG) and executable bits; never counts an opened directory as an su binary.
// Flags inaccessible paths (EACCES / EPERM) diagnostically without treating them as absent.
static bool check_root_binaries_raw(bool* pOutInaccessible) {
    std::string rootBinaries[] = {
        XOR("/system/bin/su"),
        XOR("/system/xbin/su"),
        XOR("/sbin/su"),
        XOR("/system/su"),
        XOR("/system/bin/failsafe/su"),
        XOR("/data/local/xbin/su"),
        XOR("/data/local/bin/su"),
        XOR("/data/local/su"),
        XOR("/system/sd/xbin/su"),
        XOR("/system/bin/.ext/.su"),
        XOR("/system/usr/we-need-root/su-backup")
    };
    const size_t binCount = sizeof(rootBinaries) / sizeof(rootBinaries[0]);

    for (size_t i = 0; i < binCount; ++i) {
        int fd = raw_open(rootBinaries[i].c_str(), O_RDONLY);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0) {
                // Must be a regular file AND executable by at least one entity
                if (S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0) {
                    raw_close(fd);
                    LOGW("Confirmed executable SU regular file found");
                    return true;
                }
            }
            raw_close(fd);
        } else {
            // EACCES or EPERM means path exists but access is blocked by kernel/DAC/SELinux
            if ((errno == EACCES || errno == EPERM) && pOutInaccessible) {
                *pOutInaccessible = true;
            }
        }
    }

    // Modern root directory / module paths
    std::string rootDirs[] = {
        XOR("/data/adb/magisk"),
        XOR("/data/adb/ksu"),
        XOR("/data/adb/apatch"),
        XOR("/data/adb/modules")
    };
    const size_t dirCount = sizeof(rootDirs) / sizeof(rootDirs[0]);

    for (size_t i = 0; i < dirCount; ++i) {
        int fd = raw_open(rootDirs[i].c_str(), O_RDONLY);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) {
                raw_close(fd);
                LOGW("Confirmed modern root directory found");
                return true;
            }
            raw_close(fd);
        } else {
            if ((errno == EACCES || errno == EPERM) && pOutInaccessible) {
                *pOutInaccessible = true;
            }
        }
    }

    return false;
}

// 6. Scan /proc/self/mounts for overlayfs and root mirrors
static bool check_overlay_mounts(bool* pOutError) {
    int fd = raw_open(XOR("/proc/self/mounts").c_str(), O_RDONLY);
    if (fd < 0) {
        LOGW("Failed to open /proc/self/mounts: errno=%d", errno);
        if (pOutError) *pOutError = true;
        return false;
    }

    char buffer[4096];
    ssize_t bytesRead = 0;
    bool foundOverlay = false;

    std::string mountSigs[] = {
        XOR("/.magisk"),
        XOR("/data/adb/modules"),
        XOR("/data/adb/ksu"),
        XOR("/data/adb/ap"),
        XOR("core/mirror"),
        XOR("core/img"),
        XOR("zygisk")
    };
    const size_t numSigs = sizeof(mountSigs) / sizeof(mountSigs[0]);

    while ((bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1)) > 0) {
        buffer[bytesRead] = '\0';
        for (size_t i = 0; i < numSigs; ++i) {
            if (strstr(buffer, mountSigs[i].c_str()) != nullptr) {
                LOGW("Root overlay mount found");
                foundOverlay = true;
                break;
            }
        }
        if (foundOverlay) break;
    }

    if (bytesRead < 0) {
        LOGW("Failed reading /proc/self/mounts: errno=%d", errno);
        if (pOutError) *pOutError = true;
    }

    raw_close(fd);
    return foundOverlay;
}

// 7. Probe local TCP listening ports with D-Bus handshake probe.
// Bounded non-blocking connect() with poll() and strict SO_ERROR check.
static bool probe_frida_dbus_port_ipv4(int port, int timeout_ms) {
    if (timeout_ms <= 0) return false;

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sock);
        return false;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    int res = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    if (res < 0) {
        if (errno != EINPROGRESS) {
            close(sock);
            return false;
        }

        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int poll_res = poll(&pfd, 1, timeout_ms);
        if (poll_res <= 0) {
            close(sock);
            return false;
        }

        if ((pfd.revents & POLLOUT) == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            close(sock);
            return false;
        }

        int so_error = 0;
        socklen_t len = sizeof(so_error);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0 || so_error != 0) {
            close(sock);
            return false;
        }
    }

    fcntl(sock, F_SETFL, flags);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = timeout_ms * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const char probe[] = "\0AUTH\r\n";
    ssize_t sent = send(sock, probe, sizeof(probe) - 1, 0);
    if (sent != (ssize_t)(sizeof(probe) - 1)) {
        close(sock);
        return false;
    }

    char response[64];
    memset(response, 0, sizeof(response));
    ssize_t received = recv(sock, response, sizeof(response) - 1, 0);
    close(sock);

    // Only treat as Frida detection if D-Bus explicitly responded with "REJECT"
    if (received > 0 && strstr(response, "REJECT") != nullptr) {
        LOGW("Confirmed Frida D-Bus server responded on port %d!", port);
        return true;
    }

    return false;
}

static bool probe_frida_dbus_port_ipv6(int port, int timeout_ms) {
    if (timeout_ms <= 0) return false;

    int sock = socket(AF_INET6, SOCK_STREAM, 0);
    if (sock < 0) return false;

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sock);
        return false;
    }

    struct sockaddr_in6 addr6;
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons((uint16_t)port);
    addr6.sin6_addr = in6addr_loopback;

    int res = connect(sock, (struct sockaddr*)&addr6, sizeof(addr6));
    if (res < 0) {
        if (errno != EINPROGRESS) {
            close(sock);
            return false;
        }

        struct pollfd pfd;
        pfd.fd = sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int poll_res = poll(&pfd, 1, timeout_ms);
        if (poll_res <= 0) {
            close(sock);
            return false;
        }

        if ((pfd.revents & POLLOUT) == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            close(sock);
            return false;
        }

        int so_error = 0;
        socklen_t len = sizeof(so_error);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0 || so_error != 0) {
            close(sock);
            return false;
        }
    }

    fcntl(sock, F_SETFL, flags);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = timeout_ms * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const char probe[] = "\0AUTH\r\n";
    ssize_t sent = send(sock, probe, sizeof(probe) - 1, 0);
    if (sent != (ssize_t)(sizeof(probe) - 1)) {
        close(sock);
        return false;
    }

    char response[64];
    memset(response, 0, sizeof(response));
    ssize_t received = recv(sock, response, sizeof(response) - 1, 0);
    close(sock);

    if (received > 0 && strstr(response, "REJECT") != nullptr) {
        LOGW("Confirmed Frida D-Bus server responded on IPv6 port %d!", port);
        return true;
    }

    return false;
}

// Target scan deadline in milliseconds for network D-Bus probing operations (~150-180ms)
static const int64_t TOTAL_SCAN_DEADLINE_MS = 160;

// Stream-reads /proc/net/tcp and /proc/net/tcp6 bounded by monotonic scan deadline
static bool scan_tcp_file(const char* path, bool is_ipv6, int64_t deadline_ms, bool* pOutError) {
    int fd = raw_open(path, O_RDONLY);
    if (fd < 0) {
        LOGW("Notice: could not open %s (errno: %d)", path, errno);
        if (pOutError) *pOutError = true;
        return false;
    }

    char chunk[2048];
    char line[512];
    size_t line_len = 0;
    ssize_t bytes_read = 0;
    bool is_header = true;

    while ((bytes_read = raw_read(fd, chunk, sizeof(chunk))) > 0) {
        for (ssize_t i = 0; i < bytes_read; ++i) {
            char c = chunk[i];
            if (c == '\n') {
                line[line_len] = '\0';
                if (!is_header && line_len > 0) {
                    int64_t remaining_ms = deadline_ms - get_monotonic_ms();
                    if (remaining_ms <= 0) {
                        // Scan deadline expired; terminate safely without leaking descriptor
                        raw_close(fd);
                        return false;
                    }
                    int socket_timeout = (remaining_ms < 25) ? (int)remaining_ms : 25;

                    if (is_ipv6) {
                        char local_addr[64];
                        unsigned int local_port = 0;
                        int state = 0;
                        // Format: sl: local_addr:local_port rem_addr:rem_port st ...
                        if (sscanf(line, "%*d: %63[^:]:%X %*s %X", local_addr, &local_port, &state) == 3) {
                            if (state == 0x0A && local_port > 0) {
                                bool is_loopback6 = (strcmp(local_addr, "00000000000000000000000001000000") == 0 ||
                                                     strcmp(local_addr, "00000000000000000000000000000001") == 0 ||
                                                     strcmp(local_addr, "00000000000000000000000000000000") == 0);
                                if (is_loopback6) {
                                    if (probe_frida_dbus_port_ipv6((int)local_port, socket_timeout)) {
                                        raw_close(fd);
                                        return true;
                                    }
                                }
                            }
                        }
                    } else {
                        unsigned int local_ip = 0, local_port = 0;
                        int state = 0;
                        // Format: sl: local_ip:local_port rem_ip:rem_port st ...
                        if (sscanf(line, "%*d: %X:%X %*s %X", &local_ip, &local_port, &state) == 3) {
                            // State 0A == TCP_LISTEN, 127.0.0.1 (0x0100007F) or 0.0.0.0 (0)
                            if (state == 0x0A && local_port > 0 && (local_ip == 0x0100007F || local_ip == 0)) {
                                if (probe_frida_dbus_port_ipv4((int)local_port, socket_timeout)) {
                                    raw_close(fd);
                                    return true;
                                }
                            }
                        }
                    }
                }
                is_header = false;
                line_len = 0;
            } else if (line_len < sizeof(line) - 1) {
                line[line_len++] = c;
            }
        }
    }

    if (bytes_read < 0) {
        LOGW("Read error encountered on %s (errno: %d)", path, errno);
        if (pOutError) *pOutError = true;
    }

    raw_close(fd);
    return false;
}

static bool check_frida_dbus_server(bool* pOutError) {
    int64_t deadline_ms = get_monotonic_ms() + TOTAL_SCAN_DEADLINE_MS;

    // 1. Prioritize known Frida default ports (27042, 27043) first
    int64_t rem = deadline_ms - get_monotonic_ms();
    if (rem <= 0) return false;
    int timeout = (rem < 30) ? (int)rem : 30;

    if (probe_frida_dbus_port_ipv4(27042, timeout) || probe_frida_dbus_port_ipv4(27043, timeout)) {
        return true;
    }
    rem = deadline_ms - get_monotonic_ms();
    if (rem <= 0) return false;
    timeout = (rem < 30) ? (int)rem : 30;

    if (probe_frida_dbus_port_ipv6(27042, timeout) || probe_frida_dbus_port_ipv6(27043, timeout)) {
        return true;
    }

    // 2. Stream-read /proc/net/tcp and /proc/net/tcp6 for non-standard listening ports
    bool tcp4_err = false;
    bool tcp6_err = false;

    if (scan_tcp_file(XOR("/proc/net/tcp").c_str(), false, deadline_ms, &tcp4_err)) {
        return true;
    }
    if (scan_tcp_file(XOR("/proc/net/tcp6").c_str(), true, deadline_ms, &tcp6_err)) {
        return true;
    }

    if (tcp4_err && tcp6_err) {
        LOGW("TCP listener inspection could not read /proc/net/tcp or /proc/net/tcp6 (errno: %d)", errno);
        if (pOutError) *pOutError = true;
    }

    return false;
}

// Full deep scan combining all native vectors
static int perform_native_scan(int* pOutErrorMask) {
    int threatMask = 0;
    int errorMask = ERROR_NONE;

    bool status_err = false;
    bool maps_err = false;
    bool task_err = false;
    bool mounts_err = false;
    bool unix_err = false;
    bool tcp_err = false;
    bool inaccessible_roots = false;

    if (check_tracer_pid(&status_err)) {
        threatMask |= THREAT_DEBUGGER_ATTACHED;
    }
    if (status_err) errorMask |= ERROR_STATUS_READ;

    // Note: THREAT_PTRACE_FAILED is intentionally deprecated and not set here;
    // active ptrace(PTRACE_TRACEME) was removed to prevent false positives and ART runtime interference.

    if (check_maps_for_injection(&maps_err)) {
        threatMask |= THREAT_FRIDA_MEMORY_INJECTED;
    }
    if (maps_err) errorMask |= ERROR_MAPS_READ;

    if (check_threads_for_frida(&task_err)) {
        threatMask |= THREAT_FRIDA_THREADS_RUNNING;
    }
    if (task_err) errorMask |= ERROR_TASK_READ;

    if (check_frida_dbus_server(&tcp_err)) {
        threatMask |= THREAT_FRIDA_DBUS_SERVER;
    }
    if (tcp_err) errorMask |= ERROR_TCP_READ;

    if (check_abstract_unix_sockets(&unix_err)) {
        threatMask |= THREAT_ROOT_ABSTRACT_SOCKET;
    }
    if (unix_err) errorMask |= ERROR_UNIX_READ;

    if (check_root_binaries_raw(&inaccessible_roots)) {
        threatMask |= THREAT_ROOT_BINARY_RAW_SYSCALL;
    }

    if (check_overlay_mounts(&mounts_err)) {
        threatMask |= THREAT_ROOT_OVERLAY_MOUNT;
    }
    if (mounts_err) errorMask |= ERROR_MOUNTS_READ;

    if (pOutErrorMask) {
        *pOutErrorMask = errorMask;
    }
    t_last_scan_errors = errorMask;
    t_has_scan_errors = true;
    g_last_scan_errors.store(errorMask);

    return threatMask;
}

// JNI Bindings
extern "C" {

JNIEXPORT jboolean JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativeInitSentinel(
        JNIEnv* /*env*/,
        jclass /*clazz*/) {
    LOGI("Native Security Sentinel initialized successfully.");
    return JNI_TRUE;
}

JNIEXPORT jlong JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativePerformDeepScan(
        JNIEnv* /*env*/,
        jclass /*clazz*/) {
    std::lock_guard<std::mutex> lock(g_scan_mutex);
    int errorMask = 0;
    // Threats are never suppressed even if some checks failed to read
    int threatMask = perform_native_scan(&errorMask);
    // Combine threat mask (lower 32 bits) and error mask (upper 32 bits) atomically
    jlong combined = ((jlong)(errorMask & 0xFFFFFFFFLL) << 32) | (jlong)(threatMask & 0xFFFFFFFFLL);
    return combined;
}

JNIEXPORT jint JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativeGetScanErrorMask(
        JNIEnv* /*env*/,
        jclass /*clazz*/) {
    // Thread-local lookup ensures the returned error mask belongs strictly to the scan executed on this thread
    if (t_has_scan_errors) {
        return t_last_scan_errors;
    }
    return g_last_scan_errors.load();
}

JNIEXPORT void JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativeHardKill(
        JNIEnv* /*env*/,
        jclass /*clazz*/,
        jstring /*jReason*/) {
    execute_hard_kill("Hard kill requested by Security Sentinel");
}

JNIEXPORT jboolean JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativeDenyDebuggerAttachment(
        JNIEnv* /*env*/,
        jclass /*clazz*/) {
    // Set PR_SET_DUMPABLE=0 to harden against non-root ptrace/gdb attachment and /proc/pid/mem access
    // without interfering with ART signal handling.
    int dumpableRes = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#ifdef PR_SET_PTRACER
    prctl(PR_SET_PTRACER, 0, 0, 0, 0);
#endif
    return (dumpableRes == 0) ? JNI_TRUE : JNI_FALSE;
}

} // extern "C"
