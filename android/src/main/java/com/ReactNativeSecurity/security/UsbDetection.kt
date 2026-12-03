package com.ReactNativeSecurity.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log

enum class SignalState {
    ENABLED,
    DISABLED,
    UNKNOWN
}

data class UsbCheckResult(
    val isUsbDebuggingEnabled: Boolean,
    val isWirelessDebuggingEnabled: Boolean,
    val isUsbConnected: Boolean,
    val isDeveloperOptionsEnabled: Boolean,
    val isDebugEnvironmentDetected: Boolean,
    val developerOptionsState: SignalState,
    val usbDebuggingState: SignalState,
    val wirelessDebuggingState: SignalState,
    val detectionConfidence: String,
    val lastCheckedAt: Long,
    val indicators: List<String>,
    val scanStatus: String = "SUCCESS",
    val scanSuccessful: Boolean = true,
    val failedChecks: List<String> = emptyList(),
    val isIndeterminate: Boolean = false
)

class UsbDetection(private val context: Context) {

    private var usbReceiver: BroadcastReceiver? = null
    private var settingsObserver: ContentObserver? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private var debounceRunnable: Runnable? = null
    private var lastMonitoredSignature: String? = null
    private val monitoringLock = Any()

    fun checkUsb(): UsbCheckResult {
        val indicators = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()

        // 1. Evaluate each debugging/developer condition independently without conflating signals
        val usbDebuggingState = evaluateUsbDebuggingState(indicators)
        if (usbDebuggingState == SignalState.ENABLED) {
            indicators.add("ADB_USB_DEBUGGING_ENABLED")
        }

        val wirelessDebuggingState = evaluateWirelessDebuggingState(indicators)
        if (wirelessDebuggingState == SignalState.ENABLED) {
            indicators.add("ADB_WIRELESS_DEBUGGING_ENABLED")
        }

        val developerOptionsState = evaluateDeveloperOptionsState(indicators)
        if (developerOptionsState == SignalState.ENABLED) {
            indicators.add("DEVELOPER_OPTIONS_ENABLED")
        }

        val isUsbPlugged = isUsbConnected(failedChecks, indicators)
        if (isUsbPlugged) {
            indicators.add("USB_CABLE_CONNECTED")
        }

        val isDevEnabled = developerOptionsState == SignalState.ENABLED
        val isUsbAdbEnabled = usbDebuggingState == SignalState.ENABLED
        val isWirelessAdbEnabled = wirelessDebuggingState == SignalState.ENABLED
        val isDebugEnv = isDevEnabled || isUsbAdbEnabled || isWirelessAdbEnabled

        val states = listOf(developerOptionsState, usbDebuggingState, wirelessDebuggingState)
        val unknownCount = states.count { it == SignalState.UNKNOWN }
        val detectionConfidence = when {
            unknownCount == 0 -> "high"
            unknownCount < states.size -> "partial"
            else -> "unknown"
        }

        val scanStatus = if (failedChecks.isEmpty()) "SUCCESS" else "PARTIAL"

        return UsbCheckResult(
            isUsbDebuggingEnabled = isUsbAdbEnabled,
            isWirelessDebuggingEnabled = isWirelessAdbEnabled,
            isUsbConnected = isUsbPlugged,
            isDeveloperOptionsEnabled = isDevEnabled,
            isDebugEnvironmentDetected = isDebugEnv,
            developerOptionsState = developerOptionsState,
            usbDebuggingState = usbDebuggingState,
            wirelessDebuggingState = wirelessDebuggingState,
            detectionConfidence = detectionConfidence,
            lastCheckedAt = System.currentTimeMillis(),
            indicators = indicators.distinct(),
            scanStatus = scanStatus,
            scanSuccessful = true,
            failedChecks = failedChecks,
            isIndeterminate = false
        )
    }

    /**
     * Real-time USB and Developer Settings Live Monitoring
     * Triggers re-evaluation on USB connection broadcasts and Settings changes,
     * emitting only when state actually transitions.
     */
    fun startMonitoring(listener: (UsbCheckResult) -> Unit) {
        synchronized(monitoringLock) {
            stopMonitoring()

            val initial = checkUsb()
            lastMonitoredSignature = buildSignature(initial)

            // 1. Live USB connection state receiver (without noisy battery level broadcasts)
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_POWER_CONNECTED)
                addAction(Intent.ACTION_POWER_DISCONNECTED)
                addAction("android.hardware.usb.action.USB_STATE")
            }

            usbReceiver = object : BroadcastReceiver() {
                override fun onReceive(c: Context?, intent: Intent?) {
                    scheduleCheck(listener)
                }
            }

            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.registerReceiver(usbReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    context.registerReceiver(usbReceiver, filter)
                }
            } catch (e: Exception) {
                Log.e("UsbDetection", "Failed to register usbReceiver: ${e.message}")
            }

            // 2. ContentObserver used as a re-evaluation signal (never treated as authoritative proof alone)
            try {
                settingsObserver = object : ContentObserver(mainHandler) {
                    override fun onChange(selfChange: Boolean, uri: Uri?) {
                        super.onChange(selfChange, uri)
                        scheduleCheck(listener)
                    }
                }

                context.contentResolver.registerContentObserver(
                    Settings.Global.getUriFor(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
                    false,
                    settingsObserver!!
                )
                context.contentResolver.registerContentObserver(
                    Settings.Global.getUriFor(Settings.Global.ADB_ENABLED),
                    false,
                    settingsObserver!!
                )
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val wifiUri = Settings.Global.getUriFor("adb_wifi_enabled")
                    if (wifiUri != null) {
                        context.contentResolver.registerContentObserver(wifiUri, false, settingsObserver!!)
                    }
                }
            } catch (e: Exception) {
                Log.e("UsbDetection", "Failed to register settingsObserver: ${e.message}")
            }
        }
    }

    private fun buildSignature(res: UsbCheckResult): String {
        return "${res.developerOptionsState}:${res.usbDebuggingState}:${res.wirelessDebuggingState}:${res.isUsbConnected}"
    }

    private fun scheduleCheck(listener: (UsbCheckResult) -> Unit) {
        debounceRunnable?.let { mainHandler.removeCallbacks(it) }
        debounceRunnable = Runnable {
            try {
                val res = checkUsb()
                val sig = buildSignature(res)
                if (sig != lastMonitoredSignature) {
                    lastMonitoredSignature = sig
                    listener(res)
                }
            } catch (e: Exception) {
                Log.e("UsbDetection", "scheduleCheck error: ${e.message}")
            }
        }
        mainHandler.postDelayed(debounceRunnable!!, 200)
    }

    fun stopMonitoring() {
        synchronized(monitoringLock) {
            debounceRunnable?.let { mainHandler.removeCallbacks(it) }
            debounceRunnable = null
            lastMonitoredSignature = null

            usbReceiver?.let {
                try {
                    context.unregisterReceiver(it)
                } catch (_: Exception) {}
                usbReceiver = null
            }

            settingsObserver?.let {
                try {
                    context.contentResolver.unregisterContentObserver(it)
                } catch (_: Exception) {}
                settingsObserver = null
            }
        }
    }

    /**
     * Reads a Settings.Global / Settings.Secure key with tri-state accuracy.
     * On Android 17+ (API 37+), redacted settings return "0" to third-party apps;
     * report UNKNOWN rather than falsely claiming CONFIRMED DISABLED.
     */
    private fun readDeveloperSettingSignal(settingKey: String): SignalState {
        return try {
            val rawValue: String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                Settings.Global.getString(context.contentResolver, settingKey)
            } else {
                @Suppress("DEPRECATION")
                Settings.Secure.getString(context.contentResolver, settingKey)
            }

            when {
                rawValue == null -> SignalState.UNKNOWN
                rawValue == "1" || rawValue.equals("true", ignoreCase = true) -> SignalState.ENABLED
                rawValue == "0" || rawValue.equals("false", ignoreCase = true) -> {
                    // Android 17 (API 37+) redacts ADB_ENABLED, DEVELOPMENT_SETTINGS_ENABLED,
                    // and adb_wifi_enabled to "0" for non-system third-party callers.
                    if (Build.VERSION.SDK_INT >= 37) SignalState.UNKNOWN else SignalState.DISABLED
                }
                else -> SignalState.UNKNOWN
            }
        } catch (e: Exception) {
            Log.d("UsbDetection", "readDeveloperSettingSignal($settingKey) error: ${e.message}")
            SignalState.UNKNOWN
        }
    }

    private fun evaluateDeveloperOptionsState(indicators: MutableList<String>): SignalState {
        val state = readDeveloperSettingSignal(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        if (state == SignalState.ENABLED) {
            indicators.add("DEV_OPTIONS_GLOBAL_ENABLED")
        }
        return state
    }

    private fun evaluateWirelessDebuggingState(indicators: MutableList<String>): SignalState {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return SignalState.DISABLED
        }
        val state = readDeveloperSettingSignal("adb_wifi_enabled")
        if (state == SignalState.ENABLED) {
            indicators.add("ADB_WIFI_SETTING_SET")
        }
        return state
    }

    private fun evaluateUsbDebuggingState(indicators: MutableList<String>): SignalState {
        // 1. Best-effort Settings.Global check
        val settingState = readDeveloperSettingSignal(Settings.Global.ADB_ENABLED)
        if (settingState == SignalState.ENABLED) {
            indicators.add("ADB_GLOBAL_FLAG_SET")
            return SignalState.ENABLED
        }

        // 2. Sticky USB_STATE broadcast: detects active ADB-over-USB connection even when Settings.Global is redacted
        try {
            val usbStateIntent = context.registerReceiver(null, IntentFilter("android.hardware.usb.action.USB_STATE"))
            if (usbStateIntent != null) {
                val connected = usbStateIntent.getBooleanExtra("connected", false)
                val adbExtra = usbStateIntent.getBooleanExtra("adb", false)
                if (connected && adbExtra) {
                    indicators.add("ADB_USB_STATE_ACTIVE")
                    return SignalState.ENABLED
                }
            }
        } catch (e: Exception) {
            Log.d("UsbDetection", "evaluateUsbDebuggingState USB_STATE error: ${e.message}")
        }

        // Preserve UNKNOWN when Settings.Global could not confirm disabled (e.g. Android 17 redaction)
        return settingState
    }

    private fun isUsbConnected(
        failedChecks: MutableList<String>,
        indicators: MutableList<String>
    ): Boolean {
        // 1. Android sticky broadcast USB_STATE check (instant hardware state)
        try {
            val usbStateIntent = context.registerReceiver(null, IntentFilter("android.hardware.usb.action.USB_STATE"))
            if (usbStateIntent != null) {
                val isConnected = usbStateIntent.getBooleanExtra("connected", false)
                if (isConnected) {
                    indicators.add("USB_HARDWARE_CONNECTED")
                    return true
                }
            }
        } catch (e: Exception) {
            Log.d("UsbDetection", "USB_STATE receiver check error: ${e.message}")
        }

        // 2. UsbManager attached devices check
        try {
            val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            if (usbManager != null && usbManager.deviceList.isNotEmpty()) {
                indicators.add("USB_DEVICE_ATTACHED")
                return true
            }
        } catch (e: Exception) {
            Log.d("UsbDetection", "UsbManager check error: ${e.message}")
        }

        // 3. On-demand battery charging status check (BATTERY_PLUGGED_USB)
        return try {
            val intentFilter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            val batteryStatus: Intent? = context.registerReceiver(null, intentFilter)
            val chargePlug = batteryStatus?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1
            val isPluggedUsb = chargePlug == BatteryManager.BATTERY_PLUGGED_USB
            if (isPluggedUsb) {
                indicators.add("BATTERY_PLUGGED_USB")
            }
            isPluggedUsb
        } catch (e: Exception) {
            failedChecks.add("USB_BATTERY_STATE_FAILED")
            false
        }
    }
}
