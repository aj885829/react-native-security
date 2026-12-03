#include <jni.h>
#include <string>
#include <vector>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <errno.h>
#include <dirent.h>
#include <sys/syscall.h>
#include <android/log.h>

#define TAG "NativeSecurity"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// Threat bitmask constants matching Kotlin
#define THREAT_DEBUGGER_ATTACHED         0x0001
#define THREAT_PTRACE_FAILED             0x0002
#define THREAT_FRIDA_MEMORY_INJECTED     0x0004
#define THREAT_FRIDA_THREADS_RUNNING     0x0008
#define THREAT_FRIDA_DBUS_SERVER         0x0010
#define THREAT_ROOT_ABSTRACT_SOCKET      0x0020
#define THREAT_ROOT_BINARY_RAW_SYSCALL   0x0040
#define THREAT_ROOT_OVERLAY_MOUNT        0x0080

// Direct syscall wrappers to bypass libc hooks (Frida Interceptor / PLT hooking)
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

static inline void raw_kill(pid_t pid, int sig) {
#if defined(__NR_kill)
    sys_call2(__NR_kill, (long)pid, (long)sig);
#else
    kill(pid, sig);
#endif
}

static inline void raw_exit_group(int status) {
#if defined(__NR_exit_group)
    sys_call1(__NR_exit_group, (long)status);
#else
    _exit(status);
#endif
}

// Unhookable process termination
static void execute_hard_kill(const char* reason) {
    LOGE("CRITICAL TAMPER DETECTED: %s. Executing immediate SIGKILL.", reason);
    pid_t pid = raw_getpid();
    raw_kill(pid, SIGKILL);
    raw_exit_group(137);
    __builtin_trap();
}

// Global state
static bool g_ptrace_initialized = false;
static bool g_ptrace_failed = false;
static pthread_t g_sentinel_thread;
static bool g_sentinel_running = false;

// 1. TracerPid check via raw syscall
static bool check_tracer_pid() {
    int fd = raw_open("/proc/self/status", O_RDONLY);
    if (fd < 0) return false;

    char buffer[2048];
    ssize_t bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1);
    raw_close(fd);

    if (bytesRead <= 0) return false;
    buffer[bytesRead] = '\0';

    const char* tracerTag = "TracerPid:\t";
    char* pos = strstr(buffer, tracerTag);
    if (pos) {
        int tracerPid = atoi(pos + strlen(tracerTag));
        if (tracerPid > 0) {
            LOGW("TracerPid detected: %d", tracerPid);
            return true;
        }
    }
    return false;
}

// 2. Anti-Debug: ptrace(PTRACE_TRACEME)
static bool init_ptrace_traceme() {
    if (!g_ptrace_initialized) {
        g_ptrace_initialized = true;
        errno = 0;
        long ret = ptrace(PTRACE_TRACEME, 0, 1, 0);
        if (ret < 0) {
            int err = errno;
            LOGW("ptrace(PTRACE_TRACEME) returned %ld, errno: %d (%s)", ret, err, strerror(err));
            // In Android, SELinux blocks ptrace for untrusted_app.
            // Only flag debugger attachment if an actual tracer process is attached (TracerPid > 0)
            if (check_tracer_pid()) {
                LOGW("Tracer process confirmed active via TracerPid.");
                g_ptrace_failed = true;
                return false;
            }
        }
    }
    return !g_ptrace_failed;
}

// 3. Scan /proc/self/maps for injected libraries and memory tampering
static bool check_maps_for_injection() {
    int fd = raw_open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return false;

    char buffer[4096];
    ssize_t bytesRead;
    bool violation = false;

    const char* signatures[] = {
        "frida-agent",
        "frida-gadget",
        "libgum",
        "gum-js-loop",
        "memfd:frida",
        "libxposed",
        "liblspd",
        "libsubstrate",
        "libsandhook",
        "libwhale",
        "libdobby",
        "libsandbox"
    };
    const size_t numSignatures = sizeof(signatures) / sizeof(signatures[0]);

    while ((bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1)) > 0) {
        buffer[bytesRead] = '\0';
        for (size_t i = 0; i < numSignatures; ++i) {
            if (strstr(buffer, signatures[i]) != nullptr) {
                LOGW("Injected library signature in maps: %s", signatures[i]);
                violation = true;
                break;
            }
        }
        if (violation) break;
    }

    raw_close(fd);
    return violation;
}

// 4. Scan /proc/self/task/ for Frida worker threads
static bool check_threads_for_frida() {
    DIR* dir = opendir("/proc/self/task");
    if (!dir) return false;

    struct dirent* entry;
    bool foundFridaThread = false;

    const char* suspiciousNames[] = {
        "gmain",
        "gum-js-loop",
        "pool-frida",
        "frida-",
        "gdbus"
    };
    const size_t numSuspicious = sizeof(suspiciousNames) / sizeof(suspiciousNames[0]);

    while ((entry = readdir(dir)) != nullptr) {
        if (entry->d_name[0] == '.') continue;

        char commPath[256];
        snprintf(commPath, sizeof(commPath), "/proc/self/task/%s/comm", entry->d_name);

        int fd = raw_open(commPath, O_RDONLY);
        if (fd >= 0) {
            char commBuf[64];
            ssize_t n = raw_read(fd, commBuf, sizeof(commBuf) - 1);
            raw_close(fd);
            if (n > 0) {
                commBuf[n] = '\0';
                // Trim trailing newline
                for (ssize_t k = 0; k < n; ++k) {
                    if (commBuf[k] == '\n' || commBuf[k] == '\r') {
                        commBuf[k] = '\0';
                        break;
                    }
                }
                for (size_t i = 0; i < numSuspicious; ++i) {
                    if (strstr(commBuf, suspiciousNames[i]) != nullptr) {
                        LOGW("Frida thread detected: %s (tid: %s)", commBuf, entry->d_name);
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

// 5. Scan /proc/net/unix for root and cloaking abstract sockets
static bool check_abstract_unix_sockets() {
    int fd = raw_open("/proc/net/unix", O_RDONLY);
    if (fd < 0) return false;

    char buffer[4096];
    ssize_t bytesRead;
    bool foundRootSocket = false;

    const char* socketSigs[] = {
        "@magisk",
        "@zygisk",
        "@ksu",
        "@apatch",
        "magisk",
        "zygisk"
    };
    const size_t numSigs = sizeof(socketSigs) / sizeof(socketSigs[0]);

    while ((bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1)) > 0) {
        buffer[bytesRead] = '\0';
        for (size_t i = 0; i < numSigs; ++i) {
            if (strstr(buffer, socketSigs[i]) != nullptr) {
                LOGW("Root abstract domain socket found: %s", socketSigs[i]);
                foundRootSocket = true;
                break;
            }
        }
        if (foundRootSocket) break;
    }

    raw_close(fd);
    return foundRootSocket;
}

// 6. Scan root binaries via direct raw syscalls (bypassing libc hooks)
static bool check_root_binaries_raw() {
    const char* rootPaths[] = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/su",
        "/system/bin/failsafe/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/data/local/su",
        "/system/sd/xbin/su",
        "/system/bin/.ext/.su",
        "/system/usr/we-need-root/su-backup",
        "/system/app/Superuser.apk",
        "/system/app/SuperSU.apk",
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/data/adb/apatch",
        "/data/adb/modules"
    };
    const size_t count = sizeof(rootPaths) / sizeof(rootPaths[0]);

    for (size_t i = 0; i < count; ++i) {
        int fd = raw_open(rootPaths[i], O_RDONLY);
        if (fd >= 0) {
            raw_close(fd);
            LOGW("Root binary found via raw syscall: %s", rootPaths[i]);
            return true;
        }
    }
    return false;
}

// 7. Scan /proc/self/mounts for overlayfs and root mirrors
static bool check_overlay_mounts() {
    int fd = raw_open("/proc/self/mounts", O_RDONLY);
    if (fd < 0) return false;

    char buffer[4096];
    ssize_t bytesRead;
    bool foundOverlay = false;

    const char* mountSigs[] = {
        "magisk",
        "core/mirror",
        "worker",
        "zygisk",
        "ksu",
        "apatch"
    };
    const size_t numSigs = sizeof(mountSigs) / sizeof(mountSigs[0]);

    while ((bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1)) > 0) {
        buffer[bytesRead] = '\0';
        for (size_t i = 0; i < numSigs; ++i) {
            if (strstr(buffer, mountSigs[i]) != nullptr) {
                LOGW("Root overlay mount found: %s", mountSigs[i]);
                foundOverlay = true;
                break;
            }
        }
        if (foundOverlay) break;
    }

    raw_close(fd);
    return foundOverlay;
}

// 8. Probe local TCP listening ports with D-Bus handshake probe
static bool probe_frida_dbus_port(int port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 40000; // 40ms timeout
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(sock);
        return false;
    }

    // D-Bus authentication probe
    const char probe[] = "\0AUTH\r\n";
    send(sock, probe, sizeof(probe) - 1, 0);

    char response[32];
    memset(response, 0, sizeof(response));
    ssize_t received = recv(sock, response, sizeof(response) - 1, 0);
    close(sock);

    if (received > 0 && strstr(response, "REJECT") != nullptr) {
        LOGW("Frida D-Bus service responded on port %d!", port);
        return true;
    }
    return false;
}

static bool check_frida_dbus_server() {
    int fd = raw_open("/proc/net/tcp", O_RDONLY);
    if (fd < 0) return false;

    char buffer[4096];
    ssize_t bytesRead = raw_read(fd, buffer, sizeof(buffer) - 1);
    raw_close(fd);

    if (bytesRead <= 0) return false;
    buffer[bytesRead] = '\0';

    char* line = strtok(buffer, "\n");
    // Skip header
    if (line) line = strtok(nullptr, "\n");

    while (line != nullptr) {
        int sl;
        unsigned int localIp, localPort;
        int state;
        if (sscanf(line, "%d: %X:%X %*X:%*X %X", &sl, &localIp, &localPort, &state) == 4) {
            // State 0A == TCP_LISTEN
            if (state == 0x0A && (localIp == 0x0100007F || localIp == 0)) { // 127.0.0.1 or 0.0.0.0
                if (probe_frida_dbus_port(localPort)) {
                    return true;
                }
            }
        }
        line = strtok(nullptr, "\n");
    }

    return false;
}

// Full deep scan combining all native vectors
static int perform_native_scan() {
    int threatMask = 0;

    if (check_tracer_pid()) {
        threatMask |= THREAT_DEBUGGER_ATTACHED;
    }
    if (g_ptrace_failed) {
        threatMask |= THREAT_PTRACE_FAILED;
    }
    if (check_maps_for_injection()) {
        threatMask |= THREAT_FRIDA_MEMORY_INJECTED;
    }
    if (check_threads_for_frida()) {
        threatMask |= THREAT_FRIDA_THREADS_RUNNING;
    }
    if (check_frida_dbus_server()) {
        threatMask |= THREAT_FRIDA_DBUS_SERVER;
    }
    if (check_abstract_unix_sockets()) {
        threatMask |= THREAT_ROOT_ABSTRACT_SOCKET;
    }
    if (check_root_binaries_raw()) {
        threatMask |= THREAT_ROOT_BINARY_RAW_SYSCALL;
    }
    if (check_overlay_mounts()) {
        threatMask |= THREAT_ROOT_OVERLAY_MOUNT;
    }

    return threatMask;
}

// Autonomous background Sentinel Thread
static void* sentinel_worker(void* /*arg*/) {
    LOGI("Autonomous Native Security Sentinel thread started.");
    while (g_sentinel_running) {
        usleep(1500000); // Check every 1.5s

        if (!g_sentinel_running) break;

        if (check_tracer_pid()) {
            execute_hard_kill("TracerPid attachment detected by Sentinel");
        }
        if (check_maps_for_injection()) {
            execute_hard_kill("Frida/Xposed in-memory injection detected by Sentinel");
        }
        if (check_threads_for_frida()) {
            execute_hard_kill("Frida worker thread active in process detected by Sentinel");
        }
        if (check_abstract_unix_sockets()) {
            LOGW("Sentinel detected root abstract socket active.");
        }
    }
    return nullptr;
}

// JNI Bindings
extern "C" {

JNIEXPORT jboolean JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativeInitSentinel(
        JNIEnv* /*env*/,
        jclass /*clazz*/) {
    init_ptrace_traceme();

    if (!g_sentinel_running) {
        g_sentinel_running = true;
        if (pthread_create(&g_sentinel_thread, nullptr, sentinel_worker, nullptr) != 0) {
            LOGE("Failed to spawn Sentinel thread!");
            g_sentinel_running = false;
            return JNI_FALSE;
        }
        pthread_detach(g_sentinel_thread);
    }
    return JNI_TRUE;
}

JNIEXPORT jint JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativePerformDeepScan(
        JNIEnv* /*env*/,
        jclass /*clazz*/) {
    return perform_native_scan();
}

JNIEXPORT void JNICALL
Java_com_ReactNativeSecurity_security_NativeSecuritySentinel_nativeHardKill(
        JNIEnv* /*env*/,
        jclass /*clazz*/,
        jstring jReason) {
    execute_hard_kill("Hard kill requested by Security Sentinel");
}

} // extern "C"

