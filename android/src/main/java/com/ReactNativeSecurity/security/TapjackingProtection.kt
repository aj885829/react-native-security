package com.ReactNativeSecurity.security

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.View
import android.view.ViewGroup

data class TapjackingCheckResult(
    val hasOverlayDetected: Boolean,
    val activeOverlays: List<String>,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class TapjackingProtection(private val context: Context) {

    companion object {
        // High-risk auto-clickers, tap automation, and touch injection tools
        private val AUTO_CLICKER_PACKAGES = arrayOf(
            "com.autoclick.quicktap.automatic.swipe.touching",
            "com.tapassistant.autoclicker",
            "com.smewritings.autoswiper",
            "com.ghhan.gclicker",
            "com.auto.click.autoclick.autoclicker",
            "com.autoclicker",
            "com.autotouch.app",
            "com.dylan.dalle3.pro"
        )
    }

    /**
     * Enables tapjacking defenses on the current activity:
     * 1. Window.setHideOverlayWindows(true) on Android 12+ (API 31+) to hide non-system overlay windows.
     * 2. View.setFilterTouchesWhenObscured(true) recursively on all root views to drop obscured touches.
     */
    fun applyProtection(activity: Activity?): Boolean {
        if (activity == null) return false

        activity.runOnUiThread {
            try {
                // Android 12+ hide overlay windows
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    activity.window.setHideOverlayWindows(true)
                }

                // Recursively set filterTouchesWhenObscured on decor view
                val decorView = activity.window.decorView
                applyFilterTouchesRecursively(decorView)
            } catch (_: Exception) {}
        }
        return true
    }

    /**
     * Removes tapjacking protection
     */
    fun removeProtection(activity: Activity?): Boolean {
        if (activity == null) return false

        activity.runOnUiThread {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    activity.window.setHideOverlayWindows(false)
                }
                val decorView = activity.window.decorView
                removeFilterTouchesRecursively(decorView)
            } catch (_: Exception) {}
        }
        return true
    }

    /**
     * Checks if overlay permissions or dangerous overlay conditions exist
     */
    fun checkOverlays(): TapjackingCheckResult {
        val indicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()
        val overlays = mutableListOf<String>()

        try {
            // Check accessibility services enabled
            val enabledAccessibility = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            )
            if (!enabledAccessibility.isNullOrEmpty()) {
                indicators.add("ACCESSIBILITY_SERVICES_ACTIVE: $enabledAccessibility")
            }
        } catch (e: Exception) {
            failedChecks.add("ACCESSIBILITY_LOOKUP_FAILED")
        }

        // Check for installed auto-clickers and touch injection automation
        val pm = context.packageManager
        for (pkg in AUTO_CLICKER_PACKAGES) {
            try {
                pm.getPackageInfo(pkg, 0)
                overlays.add(pkg)
                indicators.add("AUTO_CLICKER_INSTALLED_$pkg")
            } catch (_: PackageManager.NameNotFoundException) {
            } catch (e: SecurityException) {
                if (!failedChecks.contains("PACKAGE_VISIBILITY_RESTRICTED")) {
                    failedChecks.add("PACKAGE_VISIBILITY_RESTRICTED")
                }
            } catch (_: Exception) {}
        }

        try {
            // Check if drawing overlays permission is granted
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                if (Settings.canDrawOverlays(context)) {
                    indicators.add("APP_HAS_SYSTEM_ALERT_WINDOW_PERMISSION")
                }
            }
        } catch (e: Exception) {
            failedChecks.add("OVERLAY_PERMISSION_LOOKUP_FAILED")
        }

        val scanStatus = if (failedChecks.isEmpty()) "SUCCESS" else "PARTIAL"

        return TapjackingCheckResult(
            hasOverlayDetected = indicators.isNotEmpty(),
            activeOverlays = overlays,
            indicators = indicators,
            scanStatus = scanStatus,
            scanSuccessful = true,
            failedChecks = failedChecks,
            isIndeterminate = false
        )
    }

    private fun applyFilterTouchesRecursively(view: View) {
        view.filterTouchesWhenObscured = true
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                applyFilterTouchesRecursively(view.getChildAt(i))
            }
        }
    }

    private fun removeFilterTouchesRecursively(view: View) {
        view.filterTouchesWhenObscured = false
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                removeFilterTouchesRecursively(view.getChildAt(i))
            }
        }
    }
}
