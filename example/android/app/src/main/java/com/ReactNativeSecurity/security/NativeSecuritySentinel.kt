package com.ReactNativeSecurity.security

import android.content.Context
import android.util.Log

object NativeSecuritySentinel {
    private const val TAG = "NativeSecuritySentinel"
    private var isLoaded = false

    // Bitmask constants from C++
    const val THREAT_DEBUGGER_ATTACHED       = 0x0001
    const val THREAT_PTRACE_FAILED           = 0x0002
    const val THREAT_FRIDA_MEMORY_INJECTED   = 0x0004
    const val THREAT_FRIDA_THREADS_RUNNING   = 0x0008
    const val THREAT_FRIDA_DBUS_SERVER       = 0x0010
    const val THREAT_ROOT_ABSTRACT_SOCKET    = 0x0020
    const val THREAT_ROOT_BINARY_RAW_SYSCALL = 0x0040
    const val THREAT_ROOT_OVERLAY_MOUNT      = 0x0080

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
    external fun nativePerformDeepScan(): Int

    @JvmStatic
    external fun nativeHardKill(reason: String)

    fun initialize(context: Context): Boolean {
        if (!isLoaded) {
            Log.e(TAG, "Cannot initialize native sentinel: library not loaded")
            return false
        }
        return try {
            val initialized = nativeInitSentinel()
            Log.i(TAG, "Native Security Sentinel initialized: $initialized")
            initialized
        } catch (t: Throwable) {
            Log.e(TAG, "Exception during nativeInitSentinel", t)
            false
        }
    }

    fun performDeepScan(): NativeScanResult {
        if (!isLoaded) {
            return NativeScanResult(
                isTampered = true,
                threatMask = 0xFFFF,
                details = listOf("Native security library not loaded or tampered with")
            )
        }

        try {
            val mask = nativePerformDeepScan()
            val violations = mutableListOf<String>()

            if ((mask and THREAT_DEBUGGER_ATTACHED) != 0) {
                violations.add("TracerPid indicates active debugger/tracer attachment")
            }
            if ((mask and THREAT_PTRACE_FAILED) != 0) {
                violations.add("ptrace self-attachment failed: anti-debugging tripped")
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

            return NativeScanResult(
                isTampered = (mask != 0),
                threatMask = mask,
                details = violations
            )
        } catch (t: Throwable) {
            Log.e(TAG, "Exception during nativePerformDeepScan", t)
            return NativeScanResult(
                isTampered = true,
                threatMask = 0xFFFF,
                details = listOf("Native scan invocation intercepted or hooked: ${t.message}")
            )
        }
    }

    fun forceHardKill(reason: String) {
        if (isLoaded) {
            try {
                nativeHardKill(reason)
            } catch (_: Throwable) {}
        }
        android.os.Process.killProcess(android.os.Process.myPid())
        System.exit(137)
    }
}

data class NativeScanResult(
    val isTampered: Boolean,
    val threatMask: Int,
    val details: List<String>
)

