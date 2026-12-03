package com.ReactNativeSecurity.security

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket

data class FridaCheckResult(
    val isFridaDetected: Boolean,
    val indicators: List<String>
)

class FridaDetection(private val context: Context) {

    companion object {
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
        private val SUSPICIOUS_THREAD_NAMES = arrayOf(
            "gmain",
            "gum-js-loop",
            "gdbus",
            "pool-frida",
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

    fun checkFrida(): FridaCheckResult {
        val detectedIndicators = mutableListOf<String>()

        val portIndicators = checkFridaPorts()
        if (portIndicators.isNotEmpty()) {
            detectedIndicators.addAll(portIndicators)
        }

        val mapIndicators = checkProcSelfMaps()
        if (mapIndicators.isNotEmpty()) {
            detectedIndicators.addAll(mapIndicators)
        }

        val threadIndicators = checkSuspiciousThreads()
        if (threadIndicators.isNotEmpty()) {
            detectedIndicators.addAll(threadIndicators)
        }

        val fileIndicators = checkFridaFiles()
        if (fileIndicators.isNotEmpty()) {
            detectedIndicators.addAll(fileIndicators)
        }

        return FridaCheckResult(
            isFridaDetected = detectedIndicators.isNotEmpty(),
            indicators = detectedIndicators
        )
    }

    private fun checkFridaPorts(): List<String> {
        val detected = mutableListOf<String>()
        for (port in FRIDA_DEFAULT_PORTS) {
            try {
                val socket = Socket()
                socket.connect(InetSocketAddress("127.0.0.1", port), 60)
                socket.soTimeout = 80
                try {
                    val os = socket.getOutputStream()
                    os.write(byteArrayOf(0))
                    os.write("AUTH\r\n".toByteArray(Charsets.US_ASCII))
                    os.flush()
                    val buffer = ByteArray(32)
                    val read = socket.getInputStream().read(buffer)
                    if (read > 0) {
                        val response = String(buffer, 0, read)
                        if (response.contains("REJECT", ignoreCase = true)) {
                            detected.add("FRIDA_DBUS_SERVER_ACTIVE_$port")
                        } else {
                            detected.add("FRIDA_SERVER_PORT_OPEN_$port")
                        }
                    } else {
                        detected.add("FRIDA_SERVER_PORT_OPEN_$port")
                    }
                } catch (e: Exception) {
                    detected.add("FRIDA_SERVER_PORT_OPEN_$port")
                } finally {
                    socket.close()
                }
            } catch (e: Exception) {
                // Connection failed / port closed -> good
            }
        }
        return detected
    }

    private fun checkProcSelfMaps(): List<String> {
        val detected = mutableListOf<String>()
        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists()) {
                val reader = BufferedReader(InputStreamReader(FileInputStream(mapsFile)))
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
                reader.close()
            }
        } catch (e: Exception) {
            // Error reading /proc/self/maps
        }
        return detected.distinct()
    }

    private fun checkSuspiciousThreads(): List<String> {
        val detected = mutableListOf<String>()
        try {
            val rootGroup = Thread.currentThread().threadGroup ?: return detected
            var parentGroup = rootGroup
            while (parentGroup.parent != null) {
                parentGroup = parentGroup.parent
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
            // Ignore
        }
        return detected.distinct()
    }

    private fun checkFridaFiles(): List<String> {
        val detected = mutableListOf<String>()
        for (filePath in SUSPICIOUS_FILES) {
            try {
                val file = File(filePath)
                if (file.exists()) {
                    detected.add("FRIDA_ARTIFACT_$filePath")
                }
            } catch (e: Exception) {
                // Ignore
            }
        }
        return detected
    }
}

