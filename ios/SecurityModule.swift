import Foundation
import React
import Darwin

@objc(SecurityModule)
public class SecurityModule: RCTEventEmitter {

    private var hasListeners = false

    public override init() {
        super.init()
        ScreenCaptureProtection.shared.setCaptureChangeCallback { [weak self] isCaptured in
            guard let self = self, self.hasListeners else { return }
            self.sendEvent(withName: "onScreenCaptureStatusChanged", body: ["isCaptured": isCaptured])
        }

        ScreenCaptureProtection.shared.setScreenshotCallback { [weak self] in
            guard let self = self, self.hasListeners else { return }
            self.sendEvent(withName: "onScreenshotAttempted", body: [:])
        }
    }

    public override static func requiresMainQueueSetup() -> Bool {
        return true
    }

    public override func supportedEvents() -> [String]! {
        return [
            "onScreenCaptureStatusChanged",
            "onSecurityThreatDetected",
            "onSecurityScanCompleted",
            "onScreenshotAttempted",
            "onUsbStatusChanged"
        ]
    }

    public override func startObserving() {
        hasListeners = true
    }

    public override func stopObserving() {
        hasListeners = false
    }

    @objc(checkJailbreak:rejecter:)
    public func checkJailbreak(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let result = JailbreakDetection.checkJailbreak()
        let response: [String: Any] = [
            "isCompromised": result.isJailbroken,
            "isRootedOrJailbroken": result.isJailbroken,
            "threatLevel": result.isJailbroken ? "CRITICAL" : "NONE",
            "indicators": result.indicators,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false
        ]
        resolve(response)
    }

    @objc(checkFrida:rejecter:)
    public func checkFrida(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let result = FridaDetection.checkFrida()
        let response: [String: Any] = [
            "isCompromised": result.isFridaDetected,
            "isFridaDetected": result.isFridaDetected,
            "threatLevel": result.isFridaDetected ? "CRITICAL" : "NONE",
            "indicators": result.indicators,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false
        ]
        resolve(response)
    }

    @objc(checkDebugger:rejecter:)
    public func checkDebugger(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let result = DebuggerDetection.checkDebugger()
        let response: [String: Any] = [
            "isCompromised": result.isDebuggerAttached,
            "isDebuggerAttached": result.isDebuggerAttached,
            "isWaitingForDebugger": false,
            "threatLevel": result.isDebuggerAttached ? "HIGH" : "NONE",
            "indicators": result.indicators,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false
        ]
        resolve(response)
    }

    @objc(denyDebuggerAttachment:rejecter:)
    public func denyDebuggerAttachment(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        DebuggerDetection.denyDebuggerAttachment()
        resolve(true)
    }

    @objc(checkIntegrity:resolver:rejecter:)
    public func checkIntegrity(
        _ expectedBundleId: String?,
        resolver resolve: @escaping RCTPromiseResolveBlock,
        rejecter reject: @escaping RCTPromiseRejectBlock
    ) {
        let result = IntegrityChecker.verifyIntegrity(expectedBundleId: expectedBundleId)
        let response: [String: Any] = [
            "isCompromised": !result.isValid,
            "isValid": result.isValid,
            "bundleIdentifier": result.bundleIdentifier,
            "threatLevel": !result.isValid ? "CRITICAL" : "NONE",
            "violations": result.violations,
            "indicators": result.violations,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false
        ]
        resolve(response)
    }

    @objc(checkEmulator:rejecter:)
    public func checkEmulator(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        var isSim = false
        var score: Double = 0.0
        var indicators = [String]()

        // 1. Compile-time simulator target check (most reliable)
        #if targetEnvironment(simulator)
        isSim = true
        score = 1.0
        indicators.append("SIMULATOR_TARGET_ENVIRONMENT")
        #endif

        // 2. Runtime environment variable check
        if ProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != nil {
            isSim = true
            score = 1.0
            indicators.append("SIMULATOR_ENV_DEVICE_NAME")
        }

        // 3. CPU architecture check (x86/x86_64 indicates simulator on Intel Mac, i386 on older simulators)
        var systemInfo = utsname()
        uname(&systemInfo)
        let machine = withUnsafePointer(to: &systemInfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) {
                String(validatingUTF8: $0) ?? ""
            }
        }
        if machine == "x86_64" || machine == "i386" {
            isSim = true
            score = 1.0
            indicators.append("SIMULATOR_CPU_ARCH_\(machine)")
        }

        // 4. Device model check for "Simulator" string
        let model = UIDevice.current.model
        if model.contains("Simulator") {
            isSim = true
            score = 1.0
            indicators.append("SIMULATOR_DEVICE_MODEL")
        }

        // 5. Bundle ID path check - real devices don't use simulator bundle paths
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        if bundleID.contains("iphonesimulator") {
            isSim = true
            score = 1.0
            indicators.append("SIMULATOR_BUNDLE_PATH")
        }

        let response: [String: Any] = [
            "isCompromised": false,
            "isEnvironmentRisk": isSim,
            "isEmulator": isSim,
            "confidenceScore": score,
            "threatLevel": isSim ? "MEDIUM" : "NONE",
            "indicators": indicators,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false
        ]
        resolve(response)
    }

    @objc(setScreenProtection:resolver:rejecter:)
    public func setScreenProtection(
        _ enabled: Bool,
        resolver resolve: @escaping RCTPromiseResolveBlock,
        rejecter reject: @escaping RCTPromiseRejectBlock
    ) {
        if enabled {
            ScreenCaptureProtection.shared.enableProtection()
        } else {
            ScreenCaptureProtection.shared.disableProtection()
        }
        resolve(true)
    }

    @objc(isScreenRecording:rejecter:)
    public func isScreenRecording(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let isCaptured = ScreenCaptureProtection.shared.isScreenCaptured()
        resolve(isCaptured)
    }

    @objc(checkSslPinning:pins:resolver:rejecter:)
    public func checkSslPinning(
        _ hostname: String,
        pins: [String],
        resolver resolve: @escaping RCTPromiseResolveBlock,
        rejecter reject: @escaping RCTPromiseRejectBlock
    ) {
        SslPinning.shared.verifyPinning(hostname: hostname, pins: pins) { result in
            let isThreat = !result.isPinValid && !result.isIndeterminate
            let response: [String: Any] = [
                "isPinValid": result.isPinValid,
                "isCompromised": isThreat,
                "isNetworkRisk": isThreat,
                "hostname": result.hostname,
                "matchedPin": result.matchedPin ?? "",
                "serverPins": result.serverPins,
                "threatLevel": isThreat ? "CRITICAL" : "NONE",
                "indicators": result.indicators,
                "scanStatus": result.isIndeterminate ? "FAILED" : "SUCCESS",
                "scanSuccessful": !result.isIndeterminate,
                "failedChecks": result.failedChecks,
                "isIndeterminate": result.isIndeterminate
            ]
            resolve(response)
        }
    }

    @objc(setupSslPinning:resolver:rejecter:)
    public func setupSslPinning(
        _ domainPins: [String: [String]],
        resolver resolve: @escaping RCTPromiseResolveBlock,
        rejecter reject: @escaping RCTPromiseRejectBlock
    ) {
        let success = SslPinning.shared.setupGlobalPinning(domainPins: domainPins)
        resolve(success)
    }

    // VPN detection deprecated as of v1.2.0 - moved to Play Integrity API + App Attest
    // Use platform-level attestation APIs for authoritative VPN status
    /*
    @objc(checkVpn:rejecter:)
    public func checkVpn(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let result = VpnDetection.checkVpn()
        let hasNetworkRisk = result.isVpnActive || result.isProxyActive || result.isSecureConnectionBlocked || result.isCaptivePortal
        let response: [String: Any] = [
            "isCompromised": false,
            "isNetworkRisk": hasNetworkRisk,
            "isVpnActive": result.isVpnActive,
            "vpnInterface": result.vpnInterface ?? "",
            "isProxyActive": result.isProxyActive,
            "isCorporateWifi": result.isCorporateWifi,
            "isCaptivePortal": result.isCaptivePortal,
            "isSecureConnectionBlocked": result.isSecureConnectionBlocked,
            "threatLevel": (result.isVpnActive || result.isProxyActive) ? "LOW" : "NONE",
            "scanStatus": result.scanSuccessful ? "SUCCESS" : "FAILED",
            "scanSuccessful": result.scanSuccessful,
            "failedChecks": result.failedChecks,
            "isIndeterminate": !result.scanSuccessful,
            "indicators": result.indicators
        ]
        resolve(response)
    }
    */

    @objc(checkRemoteAccess:rejecter:)
    public func checkRemoteAccess(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let result = RemoteAccessDetection.checkRemoteAccess()
        let response: [String: Any] = [
            "isCompromised": false,
            "isRuntimeRisk": result.isRemoteAccessDetected,
            "isRemoteAccessDetected": result.isRemoteAccessDetected,
            "isScreenSharing": result.isScreenSharing,
            "activePackages": result.activePackages,
            "threatLevel": result.isRemoteAccessDetected ? "CRITICAL" : "NONE",
            "indicators": result.indicators,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false
        ]
        resolve(response)
    }

    @objc(checkNativeSecurity:rejecter:)
    public func checkNativeSecurity(_ resolve: @escaping RCTPromiseResolveBlock, rejecter reject: @escaping RCTPromiseRejectBlock) {
        let response: [String: Any] = [
            "isCompromised": false,
            "scanStatus": "SUCCESS",
            "scanSuccessful": true,
            "failedChecks": [String](),
            "isIndeterminate": false,
            "threatMask": 0,
            "threatLevel": "NONE",
            "indicators": [String]()
        ]
        resolve(response)
    }

    @objc(terminateApp)
    public func terminateApp() {
        exit(0)
    }
}
