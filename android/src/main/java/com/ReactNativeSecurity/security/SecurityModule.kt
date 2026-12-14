package com.ReactNativeSecurity.security

import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.util.Log
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.LifecycleEventListener
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableArray
import com.facebook.react.bridge.WritableMap
import com.facebook.react.modules.core.DeviceEventManagerModule
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class SecurityModule(private val reactContext: ReactApplicationContext) :
    ReactContextBaseJavaModule(reactContext), LifecycleEventListener {

    companion object {
        const val NAME = "SecurityModule"
    }

    private val rootDetection = RootDetection(reactContext)
    private val fridaDetection = FridaDetection(reactContext)
    private val emulatorDetection = EmulatorDetection(reactContext)
    private val debuggerDetection = DebuggerDetection(reactContext)
    private val tapjackingProtection = TapjackingProtection(reactContext)
    private val integrityChecker = IntegrityChecker(reactContext)
    private val screenProtection = ScreenProtection(reactContext)
    private val usbDetection = UsbDetection(reactContext)
    private val sslPinning = SslPinning()
    private val vpnDetection = VpnDetection(reactContext)
    private val remoteAccessDetection = RemoteAccessDetection(reactContext)

    // Bounded thread pools with explicit queue limits to protect system resources
    private val workerExecutor = ThreadPoolExecutor(
        4, 8, 30L, TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(64)
    )

    private val secureRequestExecutor = ThreadPoolExecutor(
        2, 4, 30L, TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(64)
    )

    init {
        NativeSecuritySentinel.initialize(reactContext)
        SslPinning.installGlobalSecurityClient(debuggerDetection.isDebuggableBuild())
        reactContext.addLifecycleEventListener(this)
        screenProtection.startMonitoring { isCaptured ->
            val params = Arguments.createMap().apply {
                putBoolean("isCaptured", isCaptured)
            }
            sendEvent("onScreenCaptureStatusChanged", params)
        }
        // USB monitoring disabled: onUsbStatusChanged event not supported on iOS
        // Use checkUsbDebugging() instead for explicit USB debugging checks
        // usbDetection.startMonitoring { result ->
        //     val hasRisk = result.isDebugEnvironmentDetected || result.isUsbConnected
        //     sendEvent("onUsbStatusChanged", usbCheckResultToMap(result, hasRisk))
        // }
    }

    private fun usbCheckResultToMap(result: UsbCheckResult, hasRisk: Boolean): WritableMap {
        return Arguments.createMap().apply {
            putBoolean("isCompromised", false)
            putBoolean("isRuntimeRisk", hasRisk)
            putBoolean("isUsbDebuggingEnabled", result.isUsbDebuggingEnabled)
            putBoolean("isWirelessDebuggingEnabled", result.isWirelessDebuggingEnabled)
            putBoolean("isUsbConnected", result.isUsbConnected)
            putBoolean("isDeveloperOptionsEnabled", result.isDeveloperOptionsEnabled)
            putBoolean("isDebugEnvironmentDetected", result.isDebugEnvironmentDetected)
            putString("developerOptionsState", result.developerOptionsState.name)
            putString("usbDebuggingState", result.usbDebuggingState.name)
            putString("wirelessDebuggingState", result.wirelessDebuggingState.name)
            putString("detectionConfidence", result.detectionConfidence)
            putDouble("lastCheckedAt", result.lastCheckedAt.toDouble())
            putString("threatLevel", if (hasRisk) "LOW" else "NONE")
            putArray("indicators", listToWritableArray(result.indicators))
            putString("scanStatus", result.scanStatus)
            putBoolean("scanSuccessful", result.scanSuccessful)
            putArray("failedChecks", listToWritableArray(result.failedChecks))
            putBoolean("isIndeterminate", result.isIndeterminate)
        }
    }

    override fun getName(): String = NAME

    /**
     * Thread-safe, atomic Promise wrapper guaranteeing single settlement across all
     * execution, cancellation, timeout, error, and shutdown paths.
     * Prevents race conditions between concurrent worker completions and module invalidation.
     */
    private class SafeSettledPromise(private val target: Promise) : Promise by target {
        private val isSettled = AtomicBoolean(false)

        fun isSettled(): Boolean = isSettled.get()

        override fun resolve(value: Any?) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.resolve(value)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, message: String?) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, message)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, throwable: Throwable?) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, throwable)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, message: String?, throwable: Throwable?) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, message, throwable)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(throwable: Throwable) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(throwable)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(throwable: Throwable, userInfo: WritableMap) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(throwable, userInfo)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, userInfo: WritableMap) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, userInfo)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, throwable: Throwable?, userInfo: WritableMap) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, throwable, userInfo)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, message: String?, userInfo: WritableMap) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, message, userInfo)
                } catch (_: Throwable) {}
            }
        }

        override fun reject(code: String?, message: String?, throwable: Throwable?, userInfo: WritableMap?) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(code, message, throwable, userInfo)
                } catch (_: Throwable) {}
            }
        }

        @Deprecated("Prefer passing code and message")
        override fun reject(message: String) {
            if (isSettled.compareAndSet(false, true)) {
                try {
                    target.reject(message)
                } catch (_: Throwable) {}
            }
        }
    }

    private class PromiseTask(
        val safePromise: SafeSettledPromise,
        private val block: (SafeSettledPromise) -> Unit
    ) : Runnable {
        override fun run() {
            if (safePromise.isSettled()) return
            try {
                if (Thread.currentThread().isInterrupted) {
                    safePromise.reject("TASK_CANCELLED", "Worker thread interrupted before task execution")
                    return
                }
                block(safePromise)
                if (!safePromise.isSettled()) {
                    safePromise.reject("INCOMPLETE_EXECUTION", "Task completed without settling promise")
                }
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                safePromise.reject("TASK_CANCELLED", "Task interrupted during execution", e)
            } catch (e: Throwable) {
                safePromise.reject("EXECUTION_ERROR", e.message, e)
            }
        }

        fun cancelDueToShutdown() {
            safePromise.reject("TASK_CANCELLED", "Security module is being invalidated or executor is shut down", null)
        }
    }

    private fun executeOnWorker(rawPromise: Promise, block: (SafeSettledPromise) -> Unit) {
        val safePromise = (rawPromise as? SafeSettledPromise) ?: SafeSettledPromise(rawPromise)
        if (workerExecutor.isShutdown || workerExecutor.isTerminating) {
            safePromise.reject("TASK_REJECTED", "Worker thread pool is shut down")
            return
        }
        val task = PromiseTask(safePromise, block)
        try {
            workerExecutor.execute(task)
        } catch (e: RejectedExecutionException) {
            task.cancelDueToShutdown()
        }
    }

    @ReactMethod
    fun checkRoot(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = rootDetection.checkRoot()
            val nativeResult = NativeSecuritySentinel.performDeepScan()

            val isNativeRoot = (nativeResult.threatMask and (
                NativeSecuritySentinel.THREAT_ROOT_ABSTRACT_SOCKET or
                NativeSecuritySentinel.THREAT_ROOT_BINARY_RAW_SYSCALL or
                NativeSecuritySentinel.THREAT_ROOT_OVERLAY_MOUNT
            )) != 0

            val combinedCompromised = result.isRooted || isNativeRoot
            val combinedIndicators = mutableListOf<String>()
            combinedIndicators.addAll(result.indicators)
            if (isNativeRoot) {
                nativeResult.details.forEach {
                    if (it.contains("Root", ignoreCase = true) ||
                        it.contains("mount", ignoreCase = true) ||
                        it.contains("socket", ignoreCase = true)
                    ) {
                        combinedIndicators.add("[NATIVE CORE] $it")
                    }
                }
            }

            val combinedFailedChecks = mutableListOf<String>()
            combinedFailedChecks.addAll(result.failedChecks)
            combinedFailedChecks.addAll(nativeResult.failedChecks)

            val hasEssentialFailure = result.isIndeterminate || nativeResult.isIndeterminate
            val scanStatus = when {
                hasEssentialFailure -> "FAILED"
                combinedFailedChecks.isNotEmpty() -> "PARTIAL"
                else -> "SUCCESS"
            }
            val scanSuccessful = !hasEssentialFailure
            val isIndeterminate = hasEssentialFailure

            val map = Arguments.createMap().apply {
                putBoolean("isCompromised", combinedCompromised)
                putBoolean("isRootedOrJailbroken", combinedCompromised)
                putString("threatLevel", if (combinedCompromised) "CRITICAL" else "NONE")
                putArray("indicators", listToWritableArray(combinedIndicators))
                putString("scanStatus", scanStatus)
                putBoolean("scanSuccessful", scanSuccessful)
                putArray("failedChecks", listToWritableArray(combinedFailedChecks))
                putBoolean("isIndeterminate", isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun checkFrida(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = fridaDetection.checkFrida()
            val nativeResult = NativeSecuritySentinel.performDeepScan()

            val isNativeFrida = (nativeResult.threatMask and (
                NativeSecuritySentinel.THREAT_FRIDA_MEMORY_INJECTED or
                NativeSecuritySentinel.THREAT_FRIDA_THREADS_RUNNING or
                NativeSecuritySentinel.THREAT_FRIDA_DBUS_SERVER
            )) != 0

            val combinedCompromised = result.isFridaDetected || isNativeFrida
            val combinedIndicators = mutableListOf<String>()
            combinedIndicators.addAll(result.indicators)
            if (isNativeFrida) {
                nativeResult.details.forEach {
                    if (it.contains("Frida", ignoreCase = true) ||
                        it.contains("instrumentation", ignoreCase = true) ||
                        it.contains("maps", ignoreCase = true)
                    ) {
                        combinedIndicators.add("[NATIVE CORE] $it")
                    }
                }
            }

            val combinedFailedChecks = mutableListOf<String>()
            combinedFailedChecks.addAll(result.failedChecks)
            combinedFailedChecks.addAll(nativeResult.failedChecks)

            val hasEssentialFailure = result.isIndeterminate || nativeResult.isIndeterminate
            val scanStatus = when {
                hasEssentialFailure -> "FAILED"
                combinedFailedChecks.isNotEmpty() -> "PARTIAL"
                else -> "SUCCESS"
            }
            val scanSuccessful = !hasEssentialFailure
            val isIndeterminate = hasEssentialFailure

            val map = Arguments.createMap().apply {
                putBoolean("isCompromised", combinedCompromised)
                putBoolean("isFridaDetected", combinedCompromised)
                putString("threatLevel", if (combinedCompromised) "CRITICAL" else "NONE")
                putArray("indicators", listToWritableArray(combinedIndicators))
                putString("scanStatus", scanStatus)
                putBoolean("scanSuccessful", scanSuccessful)
                putArray("failedChecks", listToWritableArray(combinedFailedChecks))
                putBoolean("isIndeterminate", isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun checkEmulator(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = emulatorDetection.checkEmulator()
            val map = Arguments.createMap().apply {
                // Emulators represent environment risk, NOT device compromise
                putBoolean("isCompromised", false)
                putBoolean("isEnvironmentRisk", result.isEmulator)
                putBoolean("isEmulator", result.isEmulator)
                putDouble("confidenceScore", result.confidenceScore.toDouble())
                putString("threatLevel", if (result.isEmulator) "MEDIUM" else "NONE")
                putArray("indicators", listToWritableArray(result.indicators))
                putString("scanStatus", result.scanStatus)
                putBoolean("scanSuccessful", result.scanSuccessful)
                putArray("failedChecks", listToWritableArray(result.failedChecks))
                putBoolean("isIndeterminate", result.isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun checkDebugger(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = debuggerDetection.checkDebugger()
            val nativeResult = NativeSecuritySentinel.performDeepScan()

            // Crucial: do NOT classify deprecated THREAT_PTRACE_FAILED as active debugger
            val isNativeDebug = (nativeResult.threatMask and NativeSecuritySentinel.THREAT_DEBUGGER_ATTACHED) != 0

            val combinedCompromised = result.isDebuggerAttached || isNativeDebug
            val combinedIndicators = mutableListOf<String>()
            combinedIndicators.addAll(result.indicators)
            if (isNativeDebug) {
                nativeResult.details.forEach {
                    if (it.contains("TracerPid", ignoreCase = true) || it.contains("debugger", ignoreCase = true)) {
                        combinedIndicators.add("[NATIVE CORE] $it")
                    }
                }
            }

            val combinedFailedChecks = mutableListOf<String>()
            combinedFailedChecks.addAll(result.failedChecks)
            combinedFailedChecks.addAll(nativeResult.failedChecks)

            val hasEssentialFailure = result.isIndeterminate || nativeResult.isIndeterminate
            val scanStatus = when {
                hasEssentialFailure -> "FAILED"
                combinedFailedChecks.isNotEmpty() -> "PARTIAL"
                else -> "SUCCESS"
            }
            val scanSuccessful = !hasEssentialFailure
            val isIndeterminate = hasEssentialFailure

            val map = Arguments.createMap().apply {
                putBoolean("isCompromised", combinedCompromised)
                putBoolean("isDebuggerAttached", combinedCompromised)
                putBoolean("isWaitingForDebugger", result.isWaitingForDebugger)
                putString("threatLevel", if (combinedCompromised) "HIGH" else "NONE")
                putArray("indicators", listToWritableArray(combinedIndicators))
                putString("scanStatus", scanStatus)
                putBoolean("scanSuccessful", scanSuccessful)
                putArray("failedChecks", listToWritableArray(combinedFailedChecks))
                putBoolean("isIndeterminate", isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun denyDebuggerAttachment(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            // Never harden ptrace/dumpable in debuggable builds so local Android Studio debugging continues to work.
            if (debuggerDetection.isDebuggableBuild()) {
                promise.resolve(false)
                return@executeOnWorker
            }
            val denied = NativeSecuritySentinel.denyDebuggerAttachment()
            promise.resolve(denied)
        }
    }

    @ReactMethod
    fun checkNativeSecurity(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val nativeResult = NativeSecuritySentinel.performDeepScan()
            val map = Arguments.createMap().apply {
                putBoolean("isCompromised", nativeResult.isTampered)
                putBoolean("scanSuccessful", nativeResult.scanSuccessful)
                putInt("threatMask", nativeResult.threatMask)
                // Failed scan is NOT classified as confirmed compromise
                putString("threatLevel", if (nativeResult.isTampered) "CRITICAL" else "NONE")
                putArray("indicators", listToWritableArray(nativeResult.details))
                putString("scanStatus", nativeResult.scanStatus)
                putArray("failedChecks", listToWritableArray(nativeResult.failedChecks))
                putBoolean("isIndeterminate", nativeResult.isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun enableTapjackingProtection(enabled: Boolean, rawPromise: Promise) {
        val promise = (rawPromise as? SafeSettledPromise) ?: SafeSettledPromise(rawPromise)
        try {
            val currentActivity = reactContext.currentActivity
            val success = if (enabled) {
                tapjackingProtection.applyProtection(currentActivity)
            } else {
                tapjackingProtection.removeProtection(currentActivity)
            }
            promise.resolve(success)
        } catch (e: Exception) {
            promise.reject("TAPJACKING_TOGGLE_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun checkIntegrity(
        expectedSignature: String?,
        expectedPackageName: String?,
        allowedInstallersArray: ReadableArray?,
        rawPromise: Promise
    ) {
        val options = Arguments.createMap().apply {
            putString("expectedSignature", expectedSignature)
            putString("expectedPackageName", expectedPackageName)
            if (allowedInstallersArray != null) {
                putArray("allowedInstallers", allowedInstallersArray)
            }
        }
        checkIntegrityWithOptions(options, rawPromise)
    }

    @ReactMethod
    fun checkIntegrityWithOptions(options: ReadableMap?, rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val expectedSignature = options?.getString("expectedSignature")
            val expectedPackageName = options?.getString("expectedPackageName")
            val expectedBundleChecksum = options?.getString("expectedBundleChecksum")
            val allowDebugKey = if (options?.hasKey("allowDebugKey") == true) options.getBoolean("allowDebugKey") else false
            val allowedList = if (options?.hasKey("allowedInstallers") == true) {
                options.getArray("allowedInstallers")?.toArrayList()?.mapNotNull { it?.toString() }
            } else null

            val result = integrityChecker.verifyIntegrity(
                expectedSignatureHash = expectedSignature,
                expectedPackageName = expectedPackageName,
                allowedInstallers = allowedList,
                expectedBundleChecksum = expectedBundleChecksum,
                allowDebugKey = allowDebugKey
            )

            val hasCriticalViolation = result.violations.any {
                it.startsWith("SIGNATURE_MISMATCH") ||
                it.startsWith("PACKAGE_NAME_MISMATCH") ||
                it.startsWith("BUNDLE_HASH_MISMATCH") ||
                it.startsWith("BUNDLE_TAMPERED") ||
                it.startsWith("REPACKAGED_WITH_DEBUG_KEY")
            }
            val hasMediumViolation = result.violations.any {
                it.contains("UNAUTHORIZED_INSTALLER: null")
            }
            val calculatedLevel = when {
                !result.isValid && hasCriticalViolation -> "CRITICAL"
                !result.isValid && hasMediumViolation -> "MEDIUM"
                !result.isValid -> "LOW"
                else -> "NONE"
            }

            val map = Arguments.createMap().apply {
                putBoolean("isCompromised", !result.isValid && hasCriticalViolation)
                putBoolean("isValid", result.isValid)
                putString("signatureHash", result.signatureHash)
                putString("installerPackage", result.installerPackage ?: "")
                putString("bundleChecksum", result.bundleChecksum)
                putBoolean("isDebugSigned", result.isDebugSigned)
                putString("threatLevel", calculatedLevel)
                putArray("violations", listToWritableArray(result.violations))
                putArray("indicators", listToWritableArray(result.violations))
                putString("scanStatus", result.scanStatus)
                putBoolean("scanSuccessful", result.scanSuccessful)
                putArray("failedChecks", listToWritableArray(result.failedChecks))
                putBoolean("isIndeterminate", result.isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun getBundleChecksum(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val checksum = integrityChecker.getBundleChecksum()
            promise.resolve(checksum)
        }
    }

    @ReactMethod
    fun setScreenProtection(enabled: Boolean, rawPromise: Promise) {
        val promise = (rawPromise as? SafeSettledPromise) ?: SafeSettledPromise(rawPromise)
        try {
            val success = screenProtection.setScreenProtection(reactContext.currentActivity, enabled)
            promise.resolve(success)
        } catch (e: Exception) {
            promise.reject("SCREEN_PROTECTION_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun openDeveloperSettings(promise: Promise) {
        try {
            val intent = Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            reactContext.startActivity(intent)
            promise.resolve(true)
        } catch (e: Exception) {
            try {
                val intent = Intent(Settings.ACTION_SETTINGS).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK
                }
                reactContext.startActivity(intent)
                promise.resolve(true)
            } catch (e2: Exception) {
                promise.reject("OPEN_SETTINGS_ERROR", e2.message, e2)
            }
        }
    }

    @ReactMethod
    fun checkUsbDebugging(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = usbDetection.checkUsb()
            val hasRisk = result.isDebugEnvironmentDetected
            promise.resolve(usbCheckResultToMap(result, hasRisk))
        }
    }

    @ReactMethod
    fun checkSslPinning(hostname: String, pins: ReadableArray, rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val pinList = pins.toArrayList().mapNotNull { it?.toString() }
            val result = sslPinning.verifyPinning(hostname, pinList)
            val map = Arguments.createMap().apply {
                putBoolean("isPinValid", result.isPinValid)
                putBoolean("isCompromised", false)
                putBoolean("isNetworkRisk", !result.isPinValid)
                putString("hostname", result.hostname)
                putString("matchedPin", result.matchedPin ?: "")
                putArray("serverPins", listToWritableArray(result.serverPins))
                putString("threatLevel", if (result.isPinValid) "NONE" else "CRITICAL")
                putArray("indicators", listToWritableArray(result.indicators))
                putString("scanStatus", result.scanStatus)
                putBoolean("scanSuccessful", result.scanSuccessful)
                putArray("failedChecks", listToWritableArray(result.failedChecks))
                putBoolean("isIndeterminate", result.isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun setupSslPinning(domainPinsMap: ReadableMap, rawPromise: Promise) {
        val promise = (rawPromise as? SafeSettledPromise) ?: SafeSettledPromise(rawPromise)
        try {
            val map = mutableMapOf<String, List<String>>()
            val iterator = domainPinsMap.keySetIterator()
            while (iterator.hasNextKey()) {
                val key = iterator.nextKey()
                val arr = domainPinsMap.getArray(key)
                if (arr != null) {
                    val list = arr.toArrayList().mapNotNull { it?.toString() }
                    map[key] = list
                }
            }
            val success = SslPinning.setupGlobalPinning(map)
            promise.resolve(success)
        } catch (e: Exception) {
            promise.reject("SSL_SETUP_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun setNetworkBlocked(blocked: Boolean, allowedTelemetryHost: String?, rawPromise: Promise) {
        val promise = (rawPromise as? SafeSettledPromise) ?: SafeSettledPromise(rawPromise)
        try {
            SslPinning.setNetworkBlocked(
                blocked = blocked,
                telemetryHost = allowedTelemetryHost,
                isDebuggable = debuggerDetection.isDebuggableBuild()
            )
            promise.resolve(true)
        } catch (e: Exception) {
            promise.reject("NETWORK_BLOCK_ERROR", e.message, e)
        }
    }

    @ReactMethod
    fun executeSecureRequest(
        urlString: String,
        method: String,
        headers: ReadableMap?,
        body: String?,
        rawPromise: Promise
    ) {
        val promise = (rawPromise as? SafeSettledPromise) ?: SafeSettledPromise(rawPromise)
        if (secureRequestExecutor.isShutdown || secureRequestExecutor.isTerminating) {
            promise.reject("SECURE_REQUEST_QUEUE_FULL", "Secure request queue is shut down")
            return
        }
        val task = PromiseTask(promise) { p ->
            try {
                val headerMap = mutableMapOf<String, String>()
                headers?.let {
                    val itKey = it.keySetIterator()
                    while (itKey.hasNextKey()) {
                        val k = itKey.nextKey()
                        headerMap[k] = it.getString(k) ?: ""
                    }
                }
                val secureResp = sslPinning.executePinnedRequest(urlString, method, headerMap, body)
                val headersMap = Arguments.createMap()
                secureResp.headers.forEach { (k, v) ->
                    headersMap.putString(k, v)
                }
                val map = Arguments.createMap().apply {
                    putInt("statusCode", secureResp.statusCode)
                    putString("data", secureResp.body)
                    putMap("headers", headersMap)
                    putBoolean("isSecure", true)
                }
                p.resolve(map)
            } catch (e: Exception) {
                p.reject("SECURE_REQUEST_ERROR", e.message, e)
            }
        }
        try {
            secureRequestExecutor.execute(task)
        } catch (e: RejectedExecutionException) {
            task.cancelDueToShutdown()
        }
    }

    // VPN detection deprecated as of v1.2.0 - moved to Play Integrity API + App Attest
    // Use platform-level attestation APIs for authoritative VPN status
    /*
    @ReactMethod
    fun checkVpn(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = vpnDetection.checkVpn()
            val map = Arguments.createMap().apply {
                // VPN & Network inspection: flags VPNs, proxies, captive portals, and firewall blocked TLS
                val hasNetworkRisk = result.isVpnActive || result.isProxyActive || result.isSecureConnectionBlocked || result.isCaptivePortal
                putBoolean("isCompromised", false)
                putBoolean("isNetworkRisk", hasNetworkRisk)
                putBoolean("isVpnActive", result.isVpnActive)
                putString("vpnInterface", result.vpnInterface ?: "")
                putBoolean("isProxyActive", result.isProxyActive)
                putBoolean("isCorporateWifi", result.isCorporateWifi)
                putBoolean("isCaptivePortal", result.isCaptivePortal)
                putBoolean("isSecureConnectionBlocked", result.isSecureConnectionBlocked)
                putBoolean("scanSuccessful", result.scanSuccessful)
                val calculatedLevel = when {
                    result.isSecureConnectionBlocked -> "HIGH"
                    result.isVpnActive || result.isProxyActive || result.isCaptivePortal -> "LOW"
                    else -> "NONE"
                }
                putString("threatLevel", calculatedLevel)
                putArray("indicators", listToWritableArray(result.indicators))
                putString("scanStatus", result.scanStatus)
                putArray("failedChecks", listToWritableArray(result.failedChecks))
                putBoolean("isIndeterminate", result.isIndeterminate)
            }
            promise.resolve(map)
        }
    }
    */

    @ReactMethod
    fun checkRemoteAccess(rawPromise: Promise) {
        executeOnWorker(rawPromise) { promise ->
            val result = remoteAccessDetection.checkRemoteAccess()
            val map = Arguments.createMap().apply {
                putBoolean("isCompromised", false)
                putBoolean("isRuntimeRisk", result.isRemoteAccessDetected)
                putBoolean("isRemoteAccessDetected", result.isRemoteAccessDetected)
                putBoolean("isScreenSharing", result.isScreenSharing)
                putArray("activePackages", listToWritableArray(result.activePackages))
                putString("threatLevel", if (result.isRemoteAccessDetected) "CRITICAL" else "NONE")
                putArray("indicators", listToWritableArray(result.indicators))
                putString("scanStatus", result.scanStatus)
                putBoolean("scanSuccessful", result.scanSuccessful)
                putArray("failedChecks", listToWritableArray(result.failedChecks))
                putBoolean("isIndeterminate", result.isIndeterminate)
            }
            promise.resolve(map)
        }
    }

    @ReactMethod
    fun terminateApp() {
        try {
            reactContext.currentActivity?.finishAffinity()
        } catch (_: Exception) {}
        NativeSecuritySentinel.forceHardKill("React Native terminateApp invoked")
    }

    private fun sendEvent(eventName: String, params: WritableMap?) {
        if (reactContext.hasActiveReactInstance()) {
            reactContext
                .getJSModule(DeviceEventManagerModule.RCTDeviceEventEmitter::class.java)
                ?.emit(eventName, params)
        }
    }

    private fun listToWritableArray(list: List<String>): WritableArray {
        val array = Arguments.createArray()
        for (item in list) {
            array.pushString(item)
        }
        return array
    }

    override fun onHostResume() {
        val activity = reactContext.currentActivity
        screenProtection.reapplyIfEnabled(activity)
        tapjackingProtection.reapplyIfEnabled(activity)
        screenProtection.startScreenshotDetection(activity) {
            sendEvent("onScreenshotAttempted", Arguments.createMap())
        }
    }

    override fun onHostPause() {
        screenProtection.stopScreenshotDetection(reactContext.currentActivity)
    }

    override fun onHostDestroy() {
        screenProtection.stopMonitoring()
        usbDetection.stopMonitoring()
    }

    override fun invalidate() {
        screenProtection.stopMonitoring()
        screenProtection.stopScreenshotDetection(reactContext.currentActivity)
        usbDetection.stopMonitoring()
        try {
            reactContext.removeLifecycleEventListener(this)
        } catch (_: Exception) {}
        try {
            val unexecutedWorkerTasks = workerExecutor.shutdownNow()
            for (task in unexecutedWorkerTasks) {
                if (task is PromiseTask) {
                    task.cancelDueToShutdown()
                }
            }
        } catch (_: Exception) {}
        try {
            val unexecutedSecureTasks = secureRequestExecutor.shutdownNow()
            for (task in unexecutedSecureTasks) {
                if (task is PromiseTask) {
                    task.cancelDueToShutdown()
                }
            }
        } catch (_: Exception) {}
        super.invalidate()
    }
}
