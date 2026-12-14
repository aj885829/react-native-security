package com.ReactNativeSecurity.security

import android.app.Activity
import android.content.Context
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.Display
import android.view.WindowManager

class ScreenProtection(private val context: Context) {

    private var displayListener: DisplayManager.DisplayListener? = null
    private var isMonitoring = false

    @Volatile
    private var isProtectionEnabled = false

    /**
     * Toggles FLAG_SECURE on current Activity window.
     * When active, screenshotting and screen recording produce a black screen,
     * and app thumbnail in task switcher is hidden.
     */
    fun setScreenProtection(activity: Activity?, enabled: Boolean): Boolean {
        isProtectionEnabled = enabled
        if (activity == null) return false

        activity.runOnUiThread {
            try {
                if (enabled) {
                    activity.window.setFlags(
                        WindowManager.LayoutParams.FLAG_SECURE,
                        WindowManager.LayoutParams.FLAG_SECURE
                    )
                } else {
                    activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            } catch (e: Exception) {
                // Ignore
            }
        }
        return true
    }

    /**
     * Re-applies FLAG_SECURE on Activity resume/recreation if protection was enabled.
     */
    fun reapplyIfEnabled(activity: Activity?) {
        if (isProtectionEnabled && activity != null) {
            setScreenProtection(activity, true)
        }
    }

    private var screenshotCallback: Activity.ScreenCaptureCallback? = null

    /**
     * Calls onScreenshot when the user takes a screenshot (Android 14+).
     */
    fun startScreenshotDetection(activity: Activity?, onScreenshot: () -> Unit) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE || activity == null) return
        stopScreenshotDetection(activity)
        val callback = Activity.ScreenCaptureCallback { onScreenshot() }
        try {
            activity.registerScreenCaptureCallback(activity.mainExecutor, callback)
            screenshotCallback = callback
        } catch (e: Exception) {
            // Permission or API unavailable
        }
    }

    fun stopScreenshotDetection(activity: Activity?) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE || activity == null) return
        screenshotCallback?.let {
            try {
                activity.unregisterScreenCaptureCallback(it)
            } catch (e: Exception) {
                // Ignore
            }
        }
        screenshotCallback = null
    }

    /**
     * Checks if any virtual or presentation display is currently attached (mirroring/recording)
     */
    fun isScreenMirroredOrRecorded(): Boolean {
        val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager ?: return false
        val displays = displayManager.displays
        for (display in displays) {
            if (display.displayId != Display.DEFAULT_DISPLAY) {
                // Secondary display, HDMI, or virtual recording display present
                val flags = display.flags
                val isPresentation = (flags and Display.FLAG_PRESENTATION) != 0
                val isPrivate = (flags and Display.FLAG_PRIVATE) != 0
                if (isPresentation || !isPrivate) {
                    return true
                }
            }
        }
        return false
    }

    /**
     * Listens for newly connected displays or virtual projection displays
     */
    fun startMonitoring(onCaptureStateChanged: (isCaptured: Boolean) -> Unit) {
        if (isMonitoring) return

        val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager ?: return
        displayListener = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) {
                onCaptureStateChanged(isScreenMirroredOrRecorded())
            }

            override fun onDisplayRemoved(displayId: Int) {
                onCaptureStateChanged(isScreenMirroredOrRecorded())
            }

            override fun onDisplayChanged(displayId: Int) {
                onCaptureStateChanged(isScreenMirroredOrRecorded())
            }
        }

        displayManager.registerDisplayListener(displayListener, Handler(Looper.getMainLooper()))
        isMonitoring = true
    }

    fun stopMonitoring() {
        if (!isMonitoring) return
        val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager ?: return
        displayListener?.let {
            displayManager.unregisterDisplayListener(it)
        }
        displayListener = null
        isMonitoring = false
    }
}

