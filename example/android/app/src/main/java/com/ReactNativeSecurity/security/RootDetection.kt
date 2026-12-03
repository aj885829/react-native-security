package com.ReactNativeSecurity.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

data class RootCheckResult(
    val isRooted: Boolean,
    val indicators: List<String>
)

class RootDetection(private val context: Context) {

    companion object {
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
            "/system/xbin/",
            "/cache/",
            "/data/",
            "/dev/"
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

        private val DANGEROUS_SYSTEM_PROPERTIES = mapOf(
            "ro.debuggable" to "1",
            "ro.secure" to "0"
        )
    }

    fun checkRoot(): RootCheckResult {
        val detectedIndicators = mutableListOf<String>()

        if (checkBuildTags()) {
            detectedIndicators.add("BUILD_TAGS_TEST_KEYS")
        }

        val binaryPaths = checkSuBinaryPaths()
        if (binaryPaths.isNotEmpty()) {
            detectedIndicators.addAll(binaryPaths)
        }

        if (checkWhichSu()) {
            detectedIndicators.add("SU_EXECUTABLE_FOUND")
        }

        val detectedPackages = checkRootPackages()
        if (detectedPackages.isNotEmpty()) {
            detectedIndicators.addAll(detectedPackages)
        }

        val dangerousProps = checkDangerousProps()
        if (dangerousProps.isNotEmpty()) {
            detectedIndicators.addAll(dangerousProps)
        }

        if (checkMagiskMounts()) {
            detectedIndicators.add("MAGISK_MOUNTS_DETECTED")
        }

        if (checkWritableSystemDirectories()) {
            detectedIndicators.add("SYSTEM_DIR_WRITABLE")
        }

        val modernPaths = checkModernRootPaths()
        if (modernPaths.isNotEmpty()) {
            detectedIndicators.addAll(modernPaths)
        }

        if (checkSELinuxPermissive()) {
            detectedIndicators.add("SELINUX_PERMISSIVE_MODE")
        }

        return RootCheckResult(
            isRooted = detectedIndicators.isNotEmpty(),
            indicators = detectedIndicators
        )
    }

    private fun checkBuildTags(): Boolean {
        val buildTags = Build.TAGS
        return buildTags != null && buildTags.contains("test-keys")
    }

    private fun checkSuBinaryPaths(): List<String> {
        val found = mutableListOf<String>()
        for (path in SU_PATHS) {
            val file = File(path, "su")
            if (file.exists()) {
                found.add("SU_BINARY_AT_${file.absolutePath}")
            }
        }
        return found
    }

    private fun checkWhichSu(): Boolean {
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(arrayOf("which", "su"))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val line = reader.readLine()
            reader.close()
            line != null && line.isNotEmpty()
        } catch (e: Exception) {
            false
        } finally {
            process?.destroy()
        }
    }

    private fun checkRootPackages(): List<String> {
        val found = mutableListOf<String>()
        val pm = context.packageManager
        for (pkg in KNOWN_ROOT_PACKAGES) {
            try {
                pm.getPackageInfo(pkg, 0)
                found.add("ROOT_PACKAGE_$pkg")
            } catch (e: PackageManager.NameNotFoundException) {
                // Not found, normal device
            } catch (e: Exception) {
                // Permission or system error
            }
        }
        return found
    }

    private fun checkDangerousProps(): List<String> {
        val found = mutableListOf<String>()
        for ((propKey, dangerousValue) in DANGEROUS_SYSTEM_PROPERTIES) {
            val value = getSystemProperty(propKey)
            if (value == dangerousValue) {
                found.add("PROP_${propKey}=$value")
            }
        }
        return found
    }

    private fun getSystemProperty(name: String): String? {
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(arrayOf("getprop", name))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val line = reader.readLine()?.trim()
            reader.close()
            line
        } catch (e: Exception) {
            null
        } finally {
            process?.destroy()
        }
    }

    private fun checkMagiskMounts(): Boolean {
        return try {
            val mountsFile = File("/proc/self/mounts")
            if (mountsFile.exists()) {
                mountsFile.useLines { lines ->
                    lines.any { line ->
                        line.contains("magisk", ignoreCase = true) ||
                        line.contains("core/mirror", ignoreCase = true) ||
                        line.contains("core/img", ignoreCase = true)
                    }
                }
            } else {
                false
            }
        } catch (e: Exception) {
            false
        }
    }

    private fun checkWritableSystemDirectories(): Boolean {
        val paths = arrayOf("/system", "/system/bin", "/system/sbin", "/system/xbin", "/vendor/bin", "/sbin", "/etc")
        for (path in paths) {
            val dir = File(path)
            if (dir.exists() && dir.canWrite()) {
                return true
            }
        }
        return false
    }

    private fun checkModernRootPaths(): List<String> {
        val found = mutableListOf<String>()
        for (path in MODERN_ROOT_PATHS) {
            try {
                val file = File(path)
                if (file.exists()) {
                    found.add("MODERN_ROOT_ARTIFACT_$path")
                }
            } catch (e: Exception) {
                // Ignore
            }
        }
        return found
    }

    private fun checkSELinuxPermissive(): Boolean {
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(arrayOf("getenforce"))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val line = reader.readLine()?.trim()
            reader.close()
            line.equals("Permissive", ignoreCase = true)
        } catch (e: Exception) {
            false
        } finally {
            process?.destroy()
        }
    }
}

