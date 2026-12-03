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
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class DebuggerDetection(private val context: Context) {

    fun checkDebugger(): DebuggerCheckResult {
        val detectedIndicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()

        val isConnected = Debug.isDebuggerConnected()
        if (isConnected) {
            detectedIndicators.add("DEBUGGER_CONNECTED")
        }

        val isWaiting = Debug.waitingForDebugger()
        if (isWaiting) {
            detectedIndicators.add("WAITING_FOR_DEBUGGER")
        }

        val tracerPid = getTracerPid(failedChecks)
        if (tracerPid > 0) {
            detectedIndicators.add("TRACER_PID_ATTACHED_$tracerPid")
        }

        if (isDebuggableBuild()) {
            detectedIndicators.add("APP_FLAG_DEBUGGABLE")
        }

        val hasEssentialFailure = failedChecks.contains("PROC_STATUS_READ_FAILED")
        val scanStatus = when {
            hasEssentialFailure -> "FAILED"
            failedChecks.isNotEmpty() -> "PARTIAL"
            else -> "SUCCESS"
        }
        val scanSuccessful = !hasEssentialFailure
        val isIndeterminate = hasEssentialFailure

        return DebuggerCheckResult(
            isDebuggerAttached = isConnected || isWaiting || tracerPid > 0,
            isWaitingForDebugger = isWaiting,
            indicators = detectedIndicators,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate
        )
    }

    /**
     * Reads TracerPid from /proc/self/status to detect ptrace or native debuggers
     */
    private fun getTracerPid(failedChecks: MutableList<String>): Int {
        try {
            val statusFile = File("/proc/self/status")
            if (!statusFile.exists()) {
                failedChecks.add("PROC_STATUS_READ_FAILED")
                return 0
            }
            val reader = BufferedReader(InputStreamReader(FileInputStream(statusFile)))
            try {
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val currentLine = line ?: continue
                    if (currentLine.startsWith("TracerPid:")) {
                        val pidStr = currentLine.substring("TracerPid:".length).trim()
                        return pidStr.toIntOrNull() ?: 0
                    }
                }
            } finally {
                reader.close()
            }
        } catch (e: Exception) {
            failedChecks.add("PROC_STATUS_READ_FAILED")
        }
        return 0
    }

    private fun isDebuggableBuild(): Boolean {
        return (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }
}
