package com.ReactNativeSecurity.security

import android.content.Context
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

data class FridaCheckResult(
    val isFridaDetected: Boolean,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class FridaDetection(private val context: Context) {

    companion object {
        private const val TAG = "FridaDetection"
        private val FRIDA_DEFAULT_PORTS = intArrayOf(27042, 27043)
        private val SUSPICIOUS_LIBRARIES = arrayOf(
            "frida-agent",
            "frida-gadget",
            "libfrida",
            "libgadget",
            "linjector",
            "xposed",
            "edxposed",
            "substrate",
            "libgum",
            "gadget.so",
            "cydia",
            "memfd:frida"
        )
        // Generic thread names "gmain" and "gdbus" removed: they are standard in GLib/GStreamer OEM stacks
        private val SUSPICIOUS_THREAD_NAMES = arrayOf(
            "gum-js-loop",
            "pool-frida",
            "frida-agent",
            "frida-gadget",
            "frida-worker",
            "frida"
        )
        private val SUSPICIOUS_FILES = arrayOf(
            "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server",
            "/data/local/tmp/frida",
            "/data/local/tmp/frida-server-arm",
            "/data/local/tmp/frida-server-arm64",
            "/data/local/tmp/hluda-server",
            "/data/local/tmp/linjector"
        )
    }

    /**
     * Executes Frida dynamic instrumentation checks.
     * Completeness rule: Essential checks (/proc/self/maps reading and runtime thread enumeration)
     * must both complete successfully for scanSuccessful to be true.
     */
    fun checkFrida(): FridaCheckResult {
        val detectedIndicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()

        try {
            val portIndicators = checkFridaPorts(failedChecks)
            detectedIndicators.addAll(portIndicators)
        } catch (e: Exception) {
            Log.w(TAG, "Unexpected error in port scan", e)
            failedChecks.add("FRIDA_PORTS_INSPECTION_FAILED")
        }

        try {
            val mapIndicators = checkProcSelfMaps(failedChecks)
            detectedIndicators.addAll(mapIndicators)
        } catch (e: Exception) {
            Log.w(TAG, "Unexpected error in maps scan", e)
            failedChecks.add("PROC_MAPS_INSPECTION_FAILED")
        }

        try {
            val threadIndicators = checkSuspiciousThreads(failedChecks)
            detectedIndicators.addAll(threadIndicators)
        } catch (e: Exception) {
            Log.w(TAG, "Unexpected error in thread inspection", e)
            failedChecks.add("SUSPICIOUS_THREADS_INSPECTION_FAILED")
        }

        try {
            val fileIndicators = checkFridaFiles(failedChecks)
            detectedIndicators.addAll(fileIndicators)
        } catch (e: Exception) {
            Log.w(TAG, "Unexpected error in file check", e)
            failedChecks.add("FRIDA_FILES_INSPECTION_FAILED")
        }

        // Explicit completeness logic:
        // Memory maps and runtime thread inspection are the two essential detection vectors.
        val hasEssentialFailure = failedChecks.contains("PROC_MAPS_INSPECTION_FAILED") ||
            failedChecks.contains("SUSPICIOUS_THREADS_INSPECTION_FAILED")

        val scanStatus = when {
            hasEssentialFailure -> "FAILED"
            failedChecks.isNotEmpty() -> "PARTIAL"
            else -> "SUCCESS"
        }
        val scanSuccessful = !hasEssentialFailure
        val isIndeterminate = hasEssentialFailure

        return FridaCheckResult(
            isFridaDetected = detectedIndicators.isNotEmpty(),
            indicators = detectedIndicators,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate
        )
    }

    /**
     * Probes standard Frida D-Bus listening ports.
     * Distinguishes normal connection refusal (clean) from actual inspection errors (e.g. SecurityException).
     */
    private fun checkFridaPorts(failedChecks: MutableList<String>): List<String> {
        val detected = mutableListOf<String>()
        for (port in FRIDA_DEFAULT_PORTS) {
            var socket: Socket? = null
            try {
                socket = Socket()
                socket.connect(InetSocketAddress("127.0.0.1", port), 50)
                socket.soTimeout = 60
                try {
                    val os = socket.getOutputStream()
                    os.write(byteArrayOf(0))
                    os.write("AUTH\r\n".toByteArray(Charsets.US_ASCII))
                    os.flush()
                    val buffer = ByteArray(64)
                    val read = socket.getInputStream().read(buffer)
                    if (read > 0) {
                        val response = String(buffer, 0, read)
                        // Only confirmed D-Bus REJECT response is classified as Frida
                        if (response.contains("REJECT", ignoreCase = true)) {
                            detected.add("FRIDA_DBUS_SERVER_ACTIVE_$port")
                        }
                    }
                } catch (_: SocketTimeoutException) {
                    // Handshake timed out; not an active Frida D-Bus responder
                } catch (_: Exception) {
                    // Handshake failed or port is not Frida D-Bus.
                    // Generic connection resets or I/O errors are NOT classified as confirmed Frida.
                }
            } catch (_: ConnectException) {
                // Port closed / connection refused -> Normal, expected clean device behavior
            } catch (e: SecurityException) {
                if (!failedChecks.contains("FRIDA_PORTS_INSPECTION_FAILED")) {
                    failedChecks.add("FRIDA_PORTS_INSPECTION_FAILED")
                }
            } catch (_: Exception) {
                // Network unreachable or other socket exception
            } finally {
                try {
                    socket?.close()
                } catch (_: Exception) {}
            }
        }
        return detected
    }

    private fun checkProcSelfMaps(failedChecks: MutableList<String>): List<String> {
        val detected = mutableListOf<String>()
        val mapsFile = File("/proc/self/maps")
        if (!mapsFile.exists()) {
            failedChecks.add("PROC_MAPS_INSPECTION_FAILED")
            return detected
        }

        try {
            val reader = BufferedReader(InputStreamReader(FileInputStream(mapsFile)))
            try {
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val currentLine = line ?: continue
                    for (suspiciousLib in SUSPICIOUS_LIBRARIES) {
                        if (currentLine.contains(suspiciousLib, ignoreCase = true)) {
                            detected.add("MAPS_HOOK_LIB_$suspiciousLib")
                            break
                        }
                    }
                }
            } finally {
                reader.close()
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed reading /proc/self/maps", e)
            failedChecks.add("PROC_MAPS_INSPECTION_FAILED")
        }
        return detected.distinct()
    }

    private fun checkSuspiciousThreads(failedChecks: MutableList<String>): List<String> {
        val detected = mutableListOf<String>()
        try {
            val rootGroup = Thread.currentThread().threadGroup
            if (rootGroup == null) {
                failedChecks.add("SUSPICIOUS_THREADS_INSPECTION_FAILED")
                return detected
            }
            var parentGroup: ThreadGroup = rootGroup
            while (parentGroup.parent != null) {
                val parent = parentGroup.parent ?: break
                parentGroup = parent
            }

            val threads = arrayOfNulls<Thread>(parentGroup.activeCount() * 2)
            val count = parentGroup.enumerate(threads)

            for (i in 0 until count) {
                val thread = threads[i] ?: continue
                val threadName = thread.name
                for (suspiciousName in SUSPICIOUS_THREAD_NAMES) {
                    if (threadName.contains(suspiciousName, ignoreCase = true)) {
                        detected.add("FRIDA_THREAD_$threadName")
                        break
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed enumerating threads", e)
            failedChecks.add("SUSPICIOUS_THREADS_INSPECTION_FAILED")
        }
        return detected.distinct()
    }

    private fun checkFridaFiles(failedChecks: MutableList<String>): List<String> {
        val detected = mutableListOf<String>()
        for (filePath in SUSPICIOUS_FILES) {
            try {
                val file = File(filePath)
                if (file.exists()) {
                    detected.add("FRIDA_ARTIFACT_$filePath")
                }
            } catch (e: SecurityException) {
                Log.w(TAG, "SecurityException checking file $filePath", e)
                if (!failedChecks.contains("FRIDA_FILES_INSPECTION_FAILED")) {
                    failedChecks.add("FRIDA_FILES_INSPECTION_FAILED")
                }
            } catch (_: Exception) {}
        }
        return detected
    }
}
