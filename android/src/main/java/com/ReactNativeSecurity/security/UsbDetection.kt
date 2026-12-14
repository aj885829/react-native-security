package com.ReactNativeSecurity.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.hardware.usb.UsbManager
import android.net.Uri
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

            // 1. Live USB connection & function-mode receiver (without noisy battery level broadcasts)
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_POWER_CONNECTED)
                addAction(Intent.ACTION_POWER_DISCONNECTED)
                addAction("android.hardware.usb.action.USB_STATE")
                addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
                addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
                addAction(UsbManager.ACTION_USB_ACCESSORY_ATTACHED)
                addAction(UsbManager.ACTION_USB_ACCESSORY_DETACHED)
            }

            usbReceiver = object : BroadcastReceiver() {
                override fun onReceive(c: Context?, intent: Intent?) {
                    scheduleCheck(listener)
                }
            }

            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.registerReceiver(usbReceiver, filter, Context.RECEIVER_EXPORTED)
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
        mainHandler.postDelayed(debounceRunnable!!, 50)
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
            val globalVal: String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                Settings.Global.getString(context.contentResolver, settingKey)?.trim()
            } else {
                null
            }
            @Suppress("DEPRECATION")
            val rawValue: String? = if (globalVal == "1" || globalVal.equals("true", ignoreCase = true)) {
                globalVal
            } else {
                val secureVal = Settings.Secure.getString(context.contentResolver, settingKey)?.trim()
                if (secureVal == "1" || secureVal.equals("true", ignoreCase = true)) secureVal else globalVal ?: secureVal
            }

            val isAndroid17OrPreview = Build.VERSION.SDK_INT >= 37 ||
                (Build.VERSION.SDK_INT == 36 && Build.VERSION.PREVIEW_SDK_INT > 0)

            when {
                rawValue == null -> SignalState.UNKNOWN
                rawValue == "1" || rawValue.equals("true", ignoreCase = true) -> SignalState.ENABLED
                rawValue == "0" || rawValue.equals("false", ignoreCase = true) -> {
                    // Android 17+ (API 37+ / Baklava preview) redacts ADB_ENABLED and DEVELOPMENT_SETTINGS_ENABLED
                    // to "0" for non-system third-party callers.
                    if (isAndroid17OrPreview) SignalState.UNKNOWN else SignalState.DISABLED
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

    /**
     * Evaluates whether a non-charging USB connection is active (data transfer, tethering,
     * MIDI, accessory, USB host/OTG peripheral, or ADB over USB).
     * Pure charging mode (wall AC, wireless, or USB "Charging only / No data transfer") returns false.
     */
    private fun isUsbConnected(
        failedChecks: MutableList<String>,
        indicators: MutableList<String>
    ): Boolean {
        var hasDataOrPeripheralMode = false

        // 1. Inspect USB_STATE sticky broadcast for active data/peripheral/debug functions
        try {
            val usbStateIntent = context.registerReceiver(null, IntentFilter("android.hardware.usb.action.USB_STATE"))
            if (usbStateIntent != null) {
                val connected = usbStateIntent.getBooleanExtra("connected", false)
                val hostConnected = usbStateIntent.getBooleanExtra("host_connected", false)
                val mtp = usbStateIntent.getBooleanExtra("mtp", false)
                val ptp = usbStateIntent.getBooleanExtra("ptp", false)
                val rndis = usbStateIntent.getBooleanExtra("rndis", false)
                val ncm = usbStateIntent.getBooleanExtra("ncm", false)
                val midi = usbStateIntent.getBooleanExtra("midi", false)
                val uvc = usbStateIntent.getBooleanExtra("uvc", false)
                val accessory = usbStateIntent.getBooleanExtra("accessory", false)
                val adb = usbStateIntent.getBooleanExtra("adb", false)

                if (connected) {
                    if (mtp) {
                        indicators.add("USB_DATA_MTP_ACTIVE")
                        hasDataOrPeripheralMode = true
                    }
                    if (ptp) {
                        indicators.add("USB_DATA_PTP_ACTIVE")
                        hasDataOrPeripheralMode = true
                    }
                    if (rndis || ncm) {
                        indicators.add("USB_DATA_TETHERING_ACTIVE")
                        hasDataOrPeripheralMode = true
                    }
                    if (midi) {
                        indicators.add("USB_DATA_MIDI_ACTIVE")
                        hasDataOrPeripheralMode = true
                    }
                    if (uvc) {
                        indicators.add("USB_DATA_WEBCAM_ACTIVE")
                        hasDataOrPeripheralMode = true
                    }
                    if (accessory) {
                        indicators.add("USB_ACCESSORY_CONNECTED")
                        hasDataOrPeripheralMode = true
                    }
                    if (adb) {
                        indicators.add("ADB_USB_STATE_ACTIVE")
                        hasDataOrPeripheralMode = true
                    }
                }

                if (hostConnected) {
                    indicators.add("USB_HOST_CONNECTED")
                    hasDataOrPeripheralMode = true
                }
            }
        } catch (e: Exception) {
            failedChecks.add("USB_STATE_CHECK_FAILED")
            Log.d("UsbDetection", "USB_STATE receiver check error: ${e.message}")
        }

        // 2. UsbManager attached USB host devices / OTG peripherals & accessories
        try {
            val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            if (usbManager != null) {
                if (usbManager.deviceList.isNotEmpty()) {
                    indicators.add("USB_DEVICE_ATTACHED")
                    hasDataOrPeripheralMode = true
                }
                @Suppress("DEPRECATION")
                val accessories = usbManager.accessoryList
                if (!accessories.isNullOrEmpty()) {
                    indicators.add("USB_ACCESSORY_ATTACHED")
                    hasDataOrPeripheralMode = true
                }
            }
        } catch (e: Exception) {
            failedChecks.add("USB_MANAGER_CHECK_FAILED")
            Log.d("UsbDetection", "UsbManager check error: ${e.message}")
        }

        // Pure charging-only (AC, wireless, or USB "No data transfer") does NOT trigger restriction
        return hasDataOrPeripheralMode
    }
}
