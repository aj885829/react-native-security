package com.ReactNativeSecurity.security

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Build
import android.telephony.TelephonyManager
import android.util.Log
import java.io.File

/**
 * Result data class for emulator environment detection.
 * Note: [confidenceScore] represents a weighted heuristic risk score (range 0.0 to 1.0).
 */
data class EmulatorCheckResult(
    val isEmulator: Boolean,
    val confidenceScore: Float,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class EmulatorDetection(private val context: Context) {

    companion object {
        private const val TAG = "EmulatorDetection"

        private val QEMU_DRIVERS = arrayOf(
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/sys/qemu_trace",
            "/system/bin/nox-prop",
            "/system/bin/androVM-prop",
            "/system/lib/libc_malloc_debug_qemu.so"
        )
    }

    /**
     * Executes emulator and virtualized environment checks.
     * Completeness rule:
     * - Essential checks: Build properties, QEMU drivers, QEMU system properties.
     * - Secondary checks: SensorManager count, TelephonyManager.
     */
    fun checkEmulator(): EmulatorCheckResult {
        val detectedIndicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()
        var score = 0

        // 1. Build properties inspection (Essential check)
        try {
            // Check Build Fingerprint
            if (Build.FINGERPRINT.startsWith("generic") ||
                Build.FINGERPRINT.startsWith("unknown") ||
                Build.FINGERPRINT.contains("google_sdk") ||
                Build.FINGERPRINT.contains("Emulator") ||
                Build.FINGERPRINT.contains("Android SDK built for") ||
                Build.FINGERPRINT.contains("vbox86p")
            ) {
                detectedIndicators.add("FINGERPRINT_${Build.FINGERPRINT}")
                score += 30
            }

            // Check Build Model (strictly targets known emulators)
            if (Build.MODEL.contains("google_sdk") ||
                Build.MODEL.contains("Emulator") ||
                Build.MODEL.contains("Android SDK built for") ||
                Build.MODEL.contains("sdk_gphone") ||
                Build.MODEL.contains("Droid4X") ||
                Build.MODEL.contains("TIANMO")
            ) {
                detectedIndicators.add("MODEL_${Build.MODEL}")
                score += 25
            }

            // Check Hardware
            if (Build.HARDWARE.equals("goldfish", ignoreCase = true) ||
                Build.HARDWARE.equals("ranchu", ignoreCase = true) ||
                Build.HARDWARE.equals("vbox86", ignoreCase = true) ||
                Build.HARDWARE.equals("nox", ignoreCase = true) ||
                Build.HARDWARE.equals("ttVM_x86", ignoreCase = true)
            ) {
                detectedIndicators.add("HARDWARE_${Build.HARDWARE}")
                score += 35
            }

            // Check Manufacturer & Brand
            if (Build.MANUFACTURER.contains("Genymotion", ignoreCase = true) ||
                (Build.MANUFACTURER.contains("Google", ignoreCase = true) && Build.HARDWARE.contains("goldfish")) ||
                Build.BRAND.startsWith("generic") ||
                Build.DEVICE.startsWith("generic")
            ) {
                detectedIndicators.add("MANUFACTURER_${Build.MANUFACTURER}_BRAND_${Build.BRAND}")
                score += 20
            }

            // Check Product & Board
            if (Build.PRODUCT.startsWith("sdk_") ||
                Build.PRODUCT.startsWith("sdk") ||
                Build.PRODUCT.contains("google_sdk") ||
                Build.PRODUCT.contains("sdk_x86") ||
                Build.PRODUCT.contains("vbox86p") ||
                Build.PRODUCT.contains("emulator") ||
                Build.PRODUCT.contains("simulator") ||
                Build.BOARD.equals("unknown", ignoreCase = true) ||
                Build.BOARD.equals("goldfish", ignoreCase = true)
            ) {
                detectedIndicators.add("PRODUCT_${Build.PRODUCT}_BOARD_${Build.BOARD}")
                score += 20
            }
        } catch (e: Exception) {
            Log.w(TAG, "Build properties inspection error", e)
            failedChecks.add("BUILD_PROPERTIES_READ_FAILED")
        }

        // 2. QEMU and Emulator Pipes (Essential check)
        try {
            var driverAccessError = false
            for (driver in QEMU_DRIVERS) {
                try {
                    val file = File(driver)
                    if (file.exists()) {
                        detectedIndicators.add("QEMU_DRIVER_$driver")
                        score += 40
                    }
                } catch (e: SecurityException) {
                    driverAccessError = true
                } catch (_: Exception) {}
            }
            if (driverAccessError) {
                failedChecks.add("QEMU_DRIVER_ACCESS_RESTRICTED")
            }
        } catch (e: Exception) {
            Log.w(TAG, "QEMU driver pipe scan fatal error", e)
            failedChecks.add("QEMU_DRIVER_SCAN_FAILED")
        }

        // 3. QEMU system properties (Essential check)
        val qemuKernelProp = getSystemProperty("ro.kernel.qemu")
        val qemuBootProp = getSystemProperty("ro.boot.qemu")
        if (qemuKernelProp == null || qemuBootProp == null) {
            failedChecks.add("QEMU_PROPERTY_CHECK_FAILED")
        } else {
            if (qemuKernelProp == "1" || qemuBootProp == "1") {
                detectedIndicators.add("QEMU_PROPERTY_ENABLED")
                score += 40
            }
        }

        // 4. Check Sensor count (Secondary / Low weight: 15 points)
        try {
            val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
            if (sensorManager != null) {
                val sensorList = sensorManager.getSensorList(Sensor.TYPE_ALL)
                if (sensorList.size < 5) {
                    detectedIndicators.add("LOW_SENSOR_COUNT_${sensorList.size}")
                    score += 15
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "SensorManager inspection error", e)
            failedChecks.add("SENSOR_COUNT_CHECK")
        }

        // 5. Check Telephony operator (Secondary / Low weight: 15 points)
        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            if (tm != null) {
                val networkOperatorName = tm.networkOperatorName
                if (networkOperatorName.equals("Android", ignoreCase = true)) {
                    detectedIndicators.add("TELEPHONY_OPERATOR_ANDROID")
                    score += 15
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "TelephonyManager inspection error", e)
            failedChecks.add("TELEPHONY_OPERATOR_CHECK")
        }

        val normalizedScore = (score.coerceAtMost(100) / 100f)
        val isEmulator = score >= 50

        // Completeness logic
        val hasEssentialFailure = failedChecks.contains("BUILD_PROPERTIES_READ_FAILED") ||
            failedChecks.contains("QEMU_DRIVER_SCAN_FAILED") ||
            failedChecks.contains("QEMU_PROPERTY_CHECK_FAILED")

        val scanStatus = when {
            hasEssentialFailure -> "FAILED"
            failedChecks.isNotEmpty() -> "PARTIAL"
            else -> "SUCCESS"
        }
        val scanSuccessful = !hasEssentialFailure
        val isIndeterminate = hasEssentialFailure

        return EmulatorCheckResult(
            isEmulator = isEmulator,
            confidenceScore = normalizedScore,
            indicators = detectedIndicators,
            scanStatus = scanStatus,
            scanSuccessful = scanSuccessful,
            failedChecks = failedChecks,
            isIndeterminate = isIndeterminate
        )
    }

    private fun getSystemProperty(name: String): String? {
        return try {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java, String::class.java)
            getMethod.invoke(null, name, "") as? String ?: ""
        } catch (e: Exception) {
            Log.w(TAG, "SystemProperties lookup failed for $name", e)
            null
        }
    }
}
