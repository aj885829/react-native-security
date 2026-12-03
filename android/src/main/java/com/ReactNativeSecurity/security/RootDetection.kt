package com.ReactNativeSecurity.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class RootCheckResult(
    val isRooted: Boolean,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class RootDetection(private val context: Context) {

    companion object {
        private const val TAG = "RootDetection"

        private val SU_PATHS = arrayOf(
            "/data/local/",
            "/data/local/tmp/",
            "/data/local/bin/",
            "/data/local/xbin/",
            "/sbin/",
            "/su/bin/",
            "/system/bin/",
            "/system/bin/.ext/",
            "/system/bin/failsafe/",
            "/system/sd/xbin/",
            "/system/usr/we-need-root/",
            "/system/xbin/"
        )

        private val MODERN_ROOT_PATHS = arrayOf(
            "/data/adb/ksu",
            "/data/adb/ksud",
            "/system/bin/ksud",
            "/data/adb/ap",
            "/data/adb/apd",
            "/data/adb/magisk",
            "/data/adb/modules",
            "/system/xbin/busybox",
            "/system/bin/busybox",
            "/vendor/bin/busybox",
            "/sbin/busybox"
        )

        private val KNOWN_ROOT_PACKAGES = arrayOf(
            "com.noshufou.android.su",
            "com.noshufou.android.su.elite",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.topjohnwu.magisk",
            "com.kingroot.kinguser",
            "com.kingo.root",
            "com.smedialink.oneclickroot",
            "com.zhiqupk.root.global",
            "com.alephzain.framaroot",
            "com.koushikdutta.rommanager",
            "com.dimonvideo.luckypatcher",
            "com.chelpus.lackypatch",
            "com.ramdroid.appquarantine",
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer",
            "org.meowcat.edxposed.manager",
            "org.lsposed.manager",
            "io.github.vvb2060.magisk"
        )
    }

    /**
     * Executes multi-vector root detection with bounded timeouts and reliable scan status.
     * Completeness rule: Essential filesystem, mount, and su binary checks must complete.
     * Mere presence of a root manager app is treated as an advisory soft indicator, not definitive proof of root.
     */
    fun checkRoot(): RootCheckResult {
        val hardIndicators = mutableListOf<String>()
        val softIndicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()

        // 1. Binary checks (Hard - SU binary found; strictly verifies regular file + executable)
        try {
            val binaryPaths = checkSuBinaryPaths(failedChecks)
            if (binaryPaths.isNotEmpty()) {
                hardIndicators.addAll(binaryPaths)
            }
        } catch (e: Exception) {
            Log.w(TAG, "SU binary check error", e)
            failedChecks.add("SU_BINARY_CHECK_FAILED")
        }

        // 2. Which SU (Hard - verified executable path via bounded process execution)
        try {
            if (checkWhichSu()) {
                hardIndicators.add("SU_EXECUTABLE_FOUND")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Which SU check error", e)
            failedChecks.add("WHICH_SU_CHECK_FAILED")
        }

        // 3. Known Root Packages (Soft / Advisory - Mere presence of manager app is not conclusive proof of root)
        try {
            val detectedPackages = checkRootPackages(failedChecks)
            if (detectedPackages.isNotEmpty()) {
                softIndicators.addAll(detectedPackages)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Package manager root scan error", e)
            failedChecks.add("PACKAGE_VISIBILITY_RESTRICTED")
        }

        // 4. Modern Root Paths (KernelSU, APatch, Magisk: Hard binaries vs Soft directory artifacts)
        try {
            val (hardModern, softModern) = checkModernRootPaths(failedChecks)
            if (hardModern.isNotEmpty()) {
                hardIndicators.addAll(hardModern)
            }
            if (softModern.isNotEmpty()) {
                softIndicators.addAll(softModern)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Modern root paths scan error", e)
            failedChecks.add("MODERN_ROOT_PATHS_CHECK_FAILED")
        }

        // 5. Magisk/KSU Mounts (Hard - /.magisk or module overlays)
        try {
            if (checkMagiskMounts(failedChecks)) {
                hardIndicators.add("MAGISK_MOUNTS_DETECTED")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Mounts scan error", e)
            failedChecks.add("MAGISK_MOUNTS_CHECK_FAILED")
        }

        // 6. Writable System Directories (Hard - untrusted app can write to /system)
        try {
            if (checkWritableSystemDirectories(failedChecks)) {
                hardIndicators.add("SYSTEM_DIR_WRITABLE")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Writable directories check error", e)
            failedChecks.add("WRITABLE_SYSTEM_DIRS_CHECK_FAILED")
        }

        // 7. SELinux Permissive (Hard - kernel enforcement disabled)
        try {
            if (checkSELinuxPermissive()) {
                hardIndicators.add("SELINUX_PERMISSIVE_MODE")
            }
        } catch (e: Exception) {
            Log.w(TAG, "SELinux check error", e)
            failedChecks.add("SELINUX_CHECK_FAILED")
        }

        // 8. System Properties (ro.secure=0 is Hard; ro.debuggable=1 is Soft)
        try {
            val (propIndicators, hasHardProp) = checkDangerousProps(failedChecks)
            if (propIndicators.isNotEmpty()) {
                if (hasHardProp) {
                    hardIndicators.addAll(propIndicators.filter { it.contains("ro.secure=0") })
                }
                softIndicators.addAll(propIndicators.filter { !it.contains("ro.secure=0") })
            }
        } catch (e: Exception) {
            Log.w(TAG, "System properties check error", e)
            failedChecks.add("DANGEROUS_PROPS_CHECK_FAILED")
        }

        // 9. Build Tags (Soft - OEM test-keys on custom ROMs)
        try {
            if (checkBuildTags()) {
                softIndicators.add("BUILD_TAGS_TEST_KEYS")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Build tags check error", e)
            failedChecks.add("BUILD_TAGS_CHECK_FAILED")
        }

        val allIndicators = mutableListOf<String>()
        allIndicators.addAll(hardIndicators)
        allIndicators.addAll(softIndicators)

        // Device is marked rooted ONLY when definitive hard indicators are detected
        val isRooted = hardIndicators.isNotEmpty()

        // Essential checks rule:
        // Essential checks: SU binary paths, modern root paths, and mount table reading.
        // Inaccessible essential files (SecurityException/DAC) produce an indeterminate result.
        val hasEssentialFailure = failedChecks.contains("SU_BINARY_CHECK_FAILED") ||
            failedChecks.contains("SU_BINARY_ACCESS_RESTRICTED") ||
            failedChecks.contains("MODERN_ROOT_PATHS_CHECK_FAILED") ||
            failedChecks.contains("MODERN_ROOT_PATHS_ACCESS_RESTRICTED") ||
            failedChecks.contains("MAGISK_MOUNTS_CHECK_FAILED")

        val scanStatus = when {
            hasEssentialFailure -> "FAILED"
            failedChecks.isNotEmpty() -> "PARTIAL"
            else -> "SUCCESS"
        }
        val scanSuccessful = !hasEssentialFailure
        val isIndeterminate = hasEssentialFailure

        return RootCheckResult(
            isRooted = isRooted,
            indicators = allIndicators,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate
        )
    }

    private fun checkBuildTags(): Boolean {
        val buildTags = Build.TAGS
        return buildTags != null && buildTags.contains("test-keys")
    }

    private fun checkSuBinaryPaths(failedChecks: MutableList<String>): List<String> {
        val found = mutableListOf<String>()
        for (path in SU_PATHS) {
            try {
                val file = File(path, "su")
                if (file.exists() && file.isFile && file.canExecute()) {
                    found.add("SU_BINARY_AT_${file.absolutePath}")
                }
            } catch (e: SecurityException) {
                if (!failedChecks.contains("SU_BINARY_ACCESS_RESTRICTED")) {
                    failedChecks.add("SU_BINARY_ACCESS_RESTRICTED")
                }
            } catch (_: Exception) {}
        }
        return found
    }

    /**
     * Bounded process execution helper with explicit timeout and cleanup
     */
    private fun executeCommand(cmd: Array<String>, timeoutMs: Long = 800L): Pair<Int?, String?> {
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(cmd)
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val completed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            } else {
                val waiter = Thread {
                    try { process.waitFor() } catch (_: InterruptedException) {}
                }
                waiter.start()
                waiter.join(timeoutMs)
                !waiter.isAlive
            }

            if (completed) {
                val exitCode = process.exitValue()
                val line = reader.readLine()?.trim()
                reader.close()
                Pair(exitCode, line)
            } else {
                try { process.destroyForcibly() } catch (_: Exception) {}
                Pair(null, null)
            }
        } catch (_: Exception) {
            Pair(null, null)
        } finally {
            try { process?.destroy() } catch (_: Exception) {}
        }
    }

    private fun checkWhichSu(): Boolean {
        val (exitCode, output) = executeCommand(arrayOf("which", "su"), 800L)
        if (exitCode == 0 && !output.isNullOrEmpty() && output.startsWith("/")) {
            val file = File(output)
            return file.exists() && file.isFile && file.canExecute()
        }
        return false
    }

    private fun checkRootPackages(failedChecks: MutableList<String>): List<String> {
        val found = mutableListOf<String>()
        val pm = context.packageManager
        for (pkg in KNOWN_ROOT_PACKAGES) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                found.add("ROOT_PACKAGE_$pkg")
            } catch (_: PackageManager.NameNotFoundException) {
                // Not installed -> normal clean device state
            } catch (e: SecurityException) {
                if (!failedChecks.contains("PACKAGE_VISIBILITY_RESTRICTED")) {
                    failedChecks.add("PACKAGE_VISIBILITY_RESTRICTED")
                }
            } catch (_: Exception) {
                if (!failedChecks.contains("PACKAGE_VISIBILITY_RESTRICTED")) {
                    failedChecks.add("PACKAGE_VISIBILITY_RESTRICTED")
                }
            }
        }
        return found
    }

    private fun checkDangerousProps(failedChecks: MutableList<String>): Pair<List<String>, Boolean> {
        val found = mutableListOf<String>()
        var hasHardIndicator = false

        try {
            val roSecure = getSystemProperty("ro.secure")
            if (roSecure == null) {
                failedChecks.add("PROP_ro.secure_LOOKUP_FAILED")
            } else if (roSecure == "0") {
                found.add("PROP_ro.secure=0")
                hasHardIndicator = true
            }

            val roDebuggable = getSystemProperty("ro.debuggable")
            if (roDebuggable == "1") {
                found.add("PROP_ro.debuggable=1")
            }
        } catch (e: Exception) {
            failedChecks.add("DANGEROUS_PROPS_CHECK_FAILED")
        }

        return Pair(found, hasHardIndicator)
    }

    /**
     * Reads system property via reflection first, then falls back to bounded getprop.
     * Returns null if property lookup completely failed.
     */
    private fun getSystemProperty(name: String): String? {
        try {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java, String::class.java)
            val value = getMethod.invoke(null, name, "") as? String
            if (value != null) return value
        } catch (_: Exception) {}

        val (exitCode, output) = executeCommand(arrayOf("getprop", name), 500L)
        return if (exitCode == 0) output ?: "" else null
    }

    private fun checkMagiskMounts(failedChecks: MutableList<String>): Boolean {
        val mountsFile = File("/proc/self/mounts")
        if (!mountsFile.exists()) {
            failedChecks.add("MAGISK_MOUNTS_CHECK_FAILED")
            return false
        }
        return try {
            mountsFile.useLines { lines ->
                lines.any { line ->
                    line.contains("/.magisk", ignoreCase = true) ||
                    line.contains("/data/adb/modules", ignoreCase = true) ||
                    line.contains("/data/adb/ksu", ignoreCase = true) ||
                    line.contains("/data/adb/ap", ignoreCase = true) ||
                    line.contains("core/mirror", ignoreCase = true) ||
                    line.contains("core/img", ignoreCase = true) ||
                    line.contains("zygisk", ignoreCase = true)
                }
            }
        } catch (e: Exception) {
            failedChecks.add("MAGISK_MOUNTS_CHECK_FAILED")
            false
        }
    }

    private fun checkWritableSystemDirectories(failedChecks: MutableList<String>): Boolean {
        val paths = arrayOf("/system", "/system/bin", "/system/sbin", "/system/xbin", "/vendor/bin", "/sbin", "/etc")
        for (path in paths) {
            try {
                val dir = File(path)
                if (dir.exists() && dir.canWrite()) {
                    return true
                }
            } catch (e: SecurityException) {
                // Expected DAC protection
            } catch (_: Exception) {}
        }
        return false
    }

    private fun checkModernRootPaths(failedChecks: MutableList<String>): Pair<List<String>, List<String>> {
        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()
        for (path in MODERN_ROOT_PATHS) {
            try {
                val file = File(path)
                if (file.exists()) {
                    if (file.isFile && file.canExecute()) {
                        hard.add("MODERN_ROOT_BINARY_$path")
                    } else {
                        // Directory or non-executable artifact is an advisory soft indicator (not definitive proof alone)
                        soft.add("MODERN_ROOT_ARTIFACT_$path")
                    }
                }
            } catch (e: SecurityException) {
                if (!failedChecks.contains("MODERN_ROOT_PATHS_ACCESS_RESTRICTED")) {
                    failedChecks.add("MODERN_ROOT_PATHS_ACCESS_RESTRICTED")
                }
            } catch (_: Exception) {}
        }
        return Pair(hard, soft)
    }

    private fun checkSELinuxPermissive(): Boolean {
        val (exitCode, output) = executeCommand(arrayOf("getenforce"), 600L)
        return exitCode == 0 && "Permissive".equals(output, ignoreCase = true)
    }
}
