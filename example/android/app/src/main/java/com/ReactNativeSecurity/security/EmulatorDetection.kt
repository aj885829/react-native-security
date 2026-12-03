package com.ReactNativeSecurity.security

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Build
import android.telephony.TelephonyManager
import android.util.Log
import java.io.File

data class EmulatorCheckResult(
    val isEmulator: Boolean,
    val confidenceScore: Float,
    val indicators: List<String>
)

class EmulatorDetection(private val context: Context) {

    companion object {
        private val QEMU_DRIVERS = arrayOf(
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/sys/qemu_trace",
            "/system/bin/nox-prop",
            "/system/bin/androVM-prop",
            "/system/lib/libc_malloc_debug_qemu.so"
        )
    }

    fun checkEmulator(): EmulatorCheckResult {
        val detectedIndicators = mutableListOf<String>()
        var score = 0

        // 1. Check Build Fingerprint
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

        // 2. Check Build Model
        if (Build.MODEL.contains("google_sdk") ||
            Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("Android SDK built for") ||
            Build.MODEL.contains("sdk_gphone") ||
            Build.MODEL.contains("Nexus One") ||
            Build.MODEL.contains("Droid4X") ||
            Build.MODEL.contains("TIANMO")
        ) {
            detectedIndicators.add("MODEL_${Build.MODEL}")
            score += 25
        }

        // 3. Check Hardware
        if (Build.HARDWARE.equals("goldfish", ignoreCase = true) ||
            Build.HARDWARE.equals("ranchu", ignoreCase = true) ||
            Build.HARDWARE.equals("vbox86", ignoreCase = true) ||
            Build.HARDWARE.equals("nox", ignoreCase = true) ||
            Build.HARDWARE.equals("ttVM_x86", ignoreCase = true)
        ) {
            detectedIndicators.add("HARDWARE_${Build.HARDWARE}")
            score += 35
        }

        // 4. Check Manufacturer & Brand
        if (Build.MANUFACTURER.contains("Genymotion", ignoreCase = true) ||
            Build.MANUFACTURER.contains("Google", ignoreCase = true) && Build.HARDWARE.contains("goldfish") ||
            Build.BRAND.startsWith("generic") ||
            Build.DEVICE.startsWith("generic")
        ) {
            detectedIndicators.add("MANUFACTURER_${Build.MANUFACTURER}_BRAND_${Build.BRAND}")
            score += 20
        }

        // 5. Check Product & Board
        if (Build.PRODUCT.contains("sdk") ||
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

        // 6. QEMU and Emulator Pipes
        for (driver in QEMU_DRIVERS) {
            if (File(driver).exists()) {
                detectedIndicators.add("QEMU_DRIVER_$driver")
                score += 40
            }
        }

        // 6b. QEMU system properties (set by the emulator, never on real hardware)
        if (systemProperty("ro.kernel.qemu") == "1" || systemProperty("ro.boot.qemu") == "1") {
            detectedIndicators.add("QEMU_PROPERTY_ENABLED")
            score += 40
        }

        // 7. Check Sensor count
        val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        if (sensorManager != null) {
            val sensorList = sensorManager.getSensorList(Sensor.TYPE_ALL)
            // Emulators typically have 0 or very few generic sensors
            if (sensorList.size < 5) {
                detectedIndicators.add("LOW_SENSOR_COUNT_${sensorList.size}")
                score += 15
            }
        }

        // 8. Check Telephony operator
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        if (tm != null) {
            val networkOperatorName = tm.networkOperatorName
            if (networkOperatorName.equals("Android", ignoreCase = true)) {
                detectedIndicators.add("TELEPHONY_OPERATOR_ANDROID")
                score += 15
            }
        }

        val normalizedScore = (score.coerceAtMost(100) / 100f)
        val isEmulator = score >= 50

        Log.d(
            "EmulatorDetection",
            "score=$score model=${Build.MODEL} product=${Build.PRODUCT} " +
                "hardware=${Build.HARDWARE} indicators=$detectedIndicators"
        )

        return EmulatorCheckResult(
            isEmulator = isEmulator,
            confidenceScore = normalizedScore,
            indicators = detectedIndicators
        )
    }

    private fun systemProperty(name: String): String {
        return try {
            val clazz = Class.forName("android.os.SystemProperties")
            clazz.getMethod("get", String::class.java, String::class.java)
                .invoke(null, name, "") as String
        } catch (e: Exception) {
            ""
        }
    }
}

