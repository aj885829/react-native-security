package com.ReactNativeSecurity.security

import android.app.Activity
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.view.Window

data class TapjackingCheckResult(
    val hasOverlayDetected: Boolean,
    val activeOverlays: List<String>,
    val indicators: List<String>
)

class TapjackingProtection(private val context: Context) {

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
            } catch (e: Exception) {
                // Log or handle exception
            }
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
            } catch (e: Exception) {
                // Log or handle exception
            }
        }
        return true
    }

    /**
     * Checks if overlay permissions or dangerous overlay conditions exist
     */
    fun checkOverlays(): TapjackingCheckResult {
        val indicators = mutableListOf<String>()
        val overlays = mutableListOf<String>()

        // Check accessibility services enabled (often abused for silent overlays)
        val enabledAccessibility = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        )
        if (!enabledAccessibility.isNullOrEmpty()) {
            indicators.add("ACCESSIBILITY_SERVICES_ACTIVE: $enabledAccessibility")
        }

        // Check if drawing overlays permission is granted
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            if (Settings.canDrawOverlays(context)) {
                indicators.add("APP_HAS_SYSTEM_ALERT_WINDOW_PERMISSION")
            }
        }

        return TapjackingCheckResult(
            hasOverlayDetected = indicators.isNotEmpty(),
            activeOverlays = overlays,
            indicators = indicators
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

