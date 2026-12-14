package com.ReactNativeSecurity.security

import android.app.Activity
import android.content.Context
import android.os.Build
import android.view.View
import android.view.ViewGroup

class TapjackingProtection(@Suppress("UNUSED_PARAMETER") private val context: Context) {

    @Volatile
    private var isProtectionEnabled = false

    /**
     * Enables silent OS-level tapjacking defenses on the current activity:
     * 1. Window.setHideOverlayWindows(true) on Android 12+ (API 31+) to hide non-system overlay windows.
     * 2. View.setFilterTouchesWhenObscured(true) recursively on all root views to drop obscured touches.
     */
    fun applyProtection(activity: Activity?): Boolean {
        isProtectionEnabled = true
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
     * Re-applies tapjacking protection on Activity resume/recreation if enabled.
     */
    fun reapplyIfEnabled(activity: Activity?) {
        if (isProtectionEnabled && activity != null) {
            applyProtection(activity)
        }
    }

    /**
     * Removes tapjacking protection
     */
    fun removeProtection(activity: Activity?): Boolean {
        isProtectionEnabled = false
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
