package com.ReactNativeSecurity.security

import android.content.Context
import android.os.SystemClock
import android.util.Log

data class NativeScanResult(
    val isTampered: Boolean,
    val threatMask: Int,
    val details: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

object NativeSecuritySentinel {
    private const val TAG = "NativeSecuritySentinel"

    @Volatile
    private var isLoaded = false

    @Volatile
    private var isInitialized = false

    // Bitmask constants matching C++
    const val THREAT_DEBUGGER_ATTACHED       = 0x0001
    const val THREAT_PTRACE_FAILED           = 0x0002 // Deprecated: active ptrace removed to prevent false positives
    const val THREAT_FRIDA_MEMORY_INJECTED   = 0x0004
    const val THREAT_FRIDA_THREADS_RUNNING   = 0x0008
    const val THREAT_FRIDA_DBUS_SERVER       = 0x0010
    const val THREAT_ROOT_ABSTRACT_SOCKET    = 0x0020
    const val THREAT_ROOT_BINARY_RAW_SYSCALL = 0x0040
    const val THREAT_ROOT_OVERLAY_MOUNT      = 0x0080

    // Mask of confirmed actionable threats (excludes deprecated ptrace flag)
    const val ACTIVE_THREATS_MASK =
        THREAT_DEBUGGER_ATTACHED or
        THREAT_FRIDA_MEMORY_INJECTED or
        THREAT_FRIDA_THREADS_RUNNING or
        THREAT_FRIDA_DBUS_SERVER or
        THREAT_ROOT_ABSTRACT_SOCKET or
        THREAT_ROOT_BINARY_RAW_SYSCALL or
        THREAT_ROOT_OVERLAY_MOUNT

    // Mask of all recognized threats to detect unknown bits
    const val KNOWN_THREATS_MASK = ACTIVE_THREATS_MASK or THREAT_PTRACE_FAILED

    // Scan error bitmask constants matching C++
    const val ERROR_NONE         = 0x0000
    const val ERROR_STATUS_READ  = 0x0001
    const val ERROR_MAPS_READ    = 0x0002
    const val ERROR_TASK_READ    = 0x0004
    const val ERROR_MOUNTS_READ  = 0x0008
    const val ERROR_UNIX_READ    = 0x0010
    const val ERROR_TCP_READ     = 0x0020

    // Mask of essential native checks that invalidate scan completeness if failed
    const val ESSENTIAL_ERRORS_MASK = ERROR_STATUS_READ or ERROR_MAPS_READ or ERROR_MOUNTS_READ

    // Short-lived cache (2000ms) to ensure one consistent native scan per combined security assessment
    private const val SCAN_CACHE_TTL_MS = 2000L

    @Volatile
    private var lastScanTimeMs = 0L

    @Volatile
    private var cachedScanResult: NativeScanResult? = null

    init {
        try {
            System.loadLibrary("native_security")
            isLoaded = true
            Log.i(TAG, "libnative_security.so successfully loaded into memory")
        } catch (t: Throwable) {
            Log.e(TAG, "CRITICAL: Failed to load libnative_security.so", t)
            isLoaded = false
        }
    }

    @JvmStatic
    external fun nativeInitSentinel(): Boolean

    @JvmStatic
    external fun nativePerformDeepScan(): Long

    @JvmStatic
    external fun nativeGetScanErrorMask(): Int

    @JvmStatic
    external fun nativeHardKill(reason: String)

    @JvmStatic
    external fun nativeDenyDebuggerAttachment(): Boolean

    /**
     * Initializes the native sentinel core.
     * Thread-safe and idempotent.
     */
    @Synchronized
    fun initialize(context: Context? = null): Boolean {
        if (isInitialized) return true
        if (!isLoaded) {
            Log.e(TAG, "Cannot initialize native sentinel: library not loaded")
            return false
        }
        return try {
            val initialized = nativeInitSentinel()
            isInitialized = initialized
            Log.i(TAG, "Native Security Sentinel initialized: $initialized")
            initialized
        } catch (t: Throwable) {
            Log.e(TAG, "Exception during nativeInitSentinel", t)
            isInitialized = false
            false
        }
    }

    /**
     * Invalidate cached scan results so the next scan is guaranteed fresh.
     */
    @Synchronized
    fun invalidateCache() {
        cachedScanResult = null
        lastScanTimeMs = 0L
    }

    /**
     * Executes native deep scan with thread-safe synchronized cache access.
     * Uses SystemClock.elapsedRealtime() for monotonic time measurement immune to clock jumps.
     * Preserves confirmed threats even when certain files could not be read.
     * Does NOT mark failed scans as confirmed threats, but correctly marks scanStatus as FAILED/PARTIAL.
     */
    @Synchronized
    fun performDeepScan(forceFresh: Boolean = false): NativeScanResult {
        if (forceFresh) {
            invalidateCache()
        }
        val now = SystemClock.elapsedRealtime()
        if (!forceFresh) {
            val cached = cachedScanResult
            if (cached != null && (now - lastScanTimeMs < SCAN_CACHE_TTL_MS)) {
                return cached
            }
        }

        if (!isLoaded) {
            val failure = NativeScanResult(
                isTampered = false,
                threatMask = 0,
                details = listOf("Native security library failed to load"),
                scanStatus = "FAILED",
                scanSuccessful = false,
                failedChecks = listOf("NATIVE_LIBRARY_NOT_LOADED"),
                isIndeterminate = true
            )
            cachedScanResult = failure
            lastScanTimeMs = now
            return failure
        }

        // Initialization failure must prevent scan from being incorrectly marked successful
        if (!isInitialized && !initialize()) {
            val failure = NativeScanResult(
                isTampered = false,
                threatMask = 0,
                details = listOf("Native security sentinel initialization failed"),
                scanStatus = "FAILED",
                scanSuccessful = false,
                failedChecks = listOf("NATIVE_SENTINEL_INIT_FAILED"),
                isIndeterminate = true
            )
            cachedScanResult = failure
            lastScanTimeMs = now
            return failure
        }

        try {
            val combinedResult = nativePerformDeepScan()
            val mask = (combinedResult and 0xFFFFFFFFL).toInt()
            val errorMask = ((combinedResult ushr 32) and 0xFFFFFFFFL).toInt()
            val completionTime = SystemClock.elapsedRealtime()

            val violations = mutableListOf<String>()
            val failedChecks = mutableListOf<String>()

            // Threat checks
            if ((mask and THREAT_DEBUGGER_ATTACHED) != 0) {
                violations.add("TracerPid indicates active debugger/tracer attachment")
            }
            if ((mask and THREAT_PTRACE_FAILED) != 0) {
                // Deprecated diagnostic indicator only; does NOT trigger confirmed tamper
                violations.add("[DIAGNOSTIC] ptrace anti-debugging test indicator")
            }
            if ((mask and THREAT_FRIDA_MEMORY_INJECTED) != 0) {
                violations.add("Injected instrumentation modules found in /proc/self/maps")
            }
            if ((mask and THREAT_FRIDA_THREADS_RUNNING) != 0) {
                violations.add("Active instrumentation runtime thread detected")
            }
            if ((mask and THREAT_FRIDA_DBUS_SERVER) != 0) {
                violations.add("Frida D-Bus RPC listener discovered on localhost port")
            }
            if ((mask and THREAT_ROOT_ABSTRACT_SOCKET) != 0) {
                violations.add("Root cloaking abstract domain socket detected in /proc/net/unix")
            }
            if ((mask and THREAT_ROOT_BINARY_RAW_SYSCALL) != 0) {
                violations.add("Root binary accessible via direct Linux kernel syscall")
            }
            if ((mask and THREAT_ROOT_OVERLAY_MOUNT) != 0) {
                violations.add("Root overlay filesystem or mirror mount detected in mounts")
            }

            // Unknown threat bits reported diagnostically
            val unknownMask = mask and KNOWN_THREATS_MASK.inv()
            if (unknownMask != 0) {
                violations.add(String.format("Unknown native security indicator bitmask (0x%04X)", unknownMask))
            }

            // Map error flags into failedChecks
            if ((errorMask and ERROR_STATUS_READ) != 0) {
                failedChecks.add("NATIVE_STATUS_READ_FAILED")
            }
            if ((errorMask and ERROR_MAPS_READ) != 0) {
                failedChecks.add("NATIVE_MAPS_READ_FAILED")
            }
            if ((errorMask and ERROR_TASK_READ) != 0) {
                failedChecks.add("NATIVE_TASK_READ_FAILED")
            }
            if ((errorMask and ERROR_MOUNTS_READ) != 0) {
                failedChecks.add("NATIVE_MOUNTS_READ_FAILED")
            }
            if ((errorMask and ERROR_UNIX_READ) != 0) {
                failedChecks.add("NATIVE_UNIX_SOCKETS_READ_FAILED")
            }
            if ((errorMask and ERROR_TCP_READ) != 0) {
                failedChecks.add("NATIVE_TCP_PROBE_FAILED")
            }

            val hasEssentialFailure = (errorMask and ESSENTIAL_ERRORS_MASK) != 0
            val scanStatus = when {
                hasEssentialFailure -> "FAILED"
                failedChecks.isNotEmpty() -> "PARTIAL"
                else -> "SUCCESS"
            }
            val scanSuccessful = !hasEssentialFailure
            val isIndeterminate = hasEssentialFailure

            // Confirmed compromise requires active threat bits, ignoring deprecated ptrace or unknown bits
            val isTampered = (mask and ACTIVE_THREATS_MASK) != 0

            val result = NativeScanResult(
                isTampered = isTampered,
                threatMask = mask,
                details = violations,
                scanStatus = scanStatus,
                scanSuccessful = scanSuccessful,
                failedChecks = failedChecks,
                isIndeterminate = isIndeterminate
            )
            cachedScanResult = result
            lastScanTimeMs = completionTime
            return result
        } catch (t: Throwable) {
            Log.e(TAG, "Exception during nativePerformDeepScan", t)
            val failure = NativeScanResult(
                isTampered = false,
                threatMask = 0,
                details = listOf("Native scan execution failed: ${t.message}"),
                scanStatus = "FAILED",
                scanSuccessful = false,
                failedChecks = listOf("NATIVE_SCAN_EXCEPTION"),
                isIndeterminate = true
            )
            cachedScanResult = failure
            lastScanTimeMs = SystemClock.elapsedRealtime()
            return failure
        }
    }

    /**
     * Explicit hard termination. Invoked STRICTLY as an explicit action requested by application policy
     * (e.g. via terminateApp()), never automatically on weak indicators like VPN or Developer Options.
     */
    fun forceHardKill(reason: String) {
        Log.e(TAG, "Explicit application termination requested: $reason")
        if (isLoaded) {
            try {
                nativeHardKill(reason)
            } catch (t: Throwable) {
                Log.e(TAG, "Native hard kill fallback to process termination", t)
            }
        }
        android.os.Process.killProcess(android.os.Process.myPid())
        System.exit(137)
    }

    /**
     * Marks the process non-dumpable (PR_SET_DUMPABLE = 0) via native prctl
     * to block non-root ptrace / gdb attachment without breaking ART.
     */
    fun denyDebuggerAttachment(): Boolean {
        if (!isLoaded) return false
        return try {
            nativeDenyDebuggerAttachment()
        } catch (t: Throwable) {
            Log.e(TAG, "Exception during nativeDenyDebuggerAttachment", t)
            false
        }
    }
}
