package com.ReactNativeSecurity.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader

data class DebuggerCheckResult(
    val isDebuggerAttached: Boolean,
    val isWaitingForDebugger: Boolean,
    val indicators: List<String>
)

class DebuggerDetection(private val context: Context) {

    fun checkDebugger(): DebuggerCheckResult {
        val detectedIndicators = mutableListOf<String>()

        val isConnected = Debug.isDebuggerConnected()
        if (isConnected) {
            detectedIndicators.add("DEBUGGER_CONNECTED")
        }

        val isWaiting = Debug.waitingForDebugger()
        if (isWaiting) {
            detectedIndicators.add("WAITING_FOR_DEBUGGER")
        }

        val tracerPid = getTracerPid()
        if (tracerPid > 0) {
            detectedIndicators.add("TRACER_PID_ATTACHED_$tracerPid")
        }

        if (isDebuggableBuild()) {
            detectedIndicators.add("APP_FLAG_DEBUGGABLE")
        }

        return DebuggerCheckResult(
            isDebuggerAttached = isConnected || isWaiting || tracerPid > 0,
            isWaitingForDebugger = isWaiting,
            indicators = detectedIndicators
        )
    }

    /**
     * Reads TracerPid from /proc/self/status to detect ptrace or native debuggers
     */
    private fun getTracerPid(): Int {
        try {
            val statusFile = File("/proc/self/status")
            if (statusFile.exists()) {
                val reader = BufferedReader(InputStreamReader(FileInputStream(statusFile)))
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val currentLine = line ?: continue
                    if (currentLine.startsWith("TracerPid:")) {
                        val pidStr = currentLine.substring("TracerPid:".length).trim()
                        reader.close()
                        return pidStr.toIntOrNull() ?: 0
                    }
                }
                reader.close()
            }
        } catch (e: Exception) {
            // Error reading /proc/self/status
        }
        return 0
    }

    private fun isDebuggableBuild(): Boolean {
        return (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }
}

