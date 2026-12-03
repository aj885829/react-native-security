/**
 * SecurityService.ts
 * Unified entrypoint and coordinator for all security detections and mitigations.
 */

import { NativeModules, Platform, BackHandler, Alert, Linking } from 'react-native';
import {
  SecurityConfigOptions,
  SecurityDetectionSummary,
  SecurityThreat,
  ThreatLevel,
  SecurityCheckCategory,
  ScanStatus,
  RootJailbreakResult,
  FridaDetectionResult,
  EmulatorDetectionResult,
  DebuggerDetectionResult,
  TapjackingResult,
  IntegrityCheckResult,
  ScreenProtectionResult,
  UsbDetectionResult,
  SslPinningResult,
  VpnCheckResult,
  RemoteAccessResult,
  NativeSecurityResult,
  SecureFetchOptions,
  SecureFetchResponse,
  IntegrityExpectations,
  SecurityThreatListener,
  SecurityScanCompletedListener,
  ScreenCaptureListener,
  DeepPartial,
} from './SecurityTypes';
import {
  DEFAULT_SECURITY_CONFIG,
  resolveSecurityConfig,
  THREAT_LEVEL_WEIGHT,
} from './SecurityConfig';
import { SecurityEvents, EventSubscription } from './SecurityEvents';
import { SecurityReporter, ReportSink } from './SecurityReporter';

const NativeSecurityModule = NativeModules.SecurityModule;

export class SecurityService {
  private static instance: SecurityService;
  private config: SecurityConfigOptions;
  private reporter: SecurityReporter;
  private periodicTimer: ReturnType<typeof setInterval> | null = null;
  private threatExitTimer: ReturnType<typeof setTimeout> | null = null;
  private isInitialized: boolean = false;
  private isScanning: boolean = false;
  private currentScanPromise: Promise<SecurityDetectionSummary> | null = null;

  private constructor() {
    this.config = { ...DEFAULT_SECURITY_CONFIG };
    this.reporter = new SecurityReporter(this.config.reporting);
  }

  public static getInstance(): SecurityService {
    if (!SecurityService.instance) {
      SecurityService.instance = new SecurityService();
    }
    return SecurityService.instance;
  }

  /**
   * Initializes the security service with custom configuration options
   */
  public async initialize(customConfig?: DeepPartial<SecurityConfigOptions>): Promise<SecurityDetectionSummary> {
    this.config = resolveSecurityConfig(customConfig);
    this.reporter.updateConfig(this.config.reporting);

    // Apply auto-actions
    const shouldEnableScreenProtection =
      this.config.enabledChecks.screenProtection !== false &&
      Boolean(this.config.actions.autoEnableScreenProtection);
    await this.setScreenProtection(shouldEnableScreenProtection);

    if (Platform.OS === 'android') {
      const shouldEnableTapjacking =
        this.config.enabledChecks.tapjacking !== false &&
        Boolean(this.config.actions.autoEnableTapjackingProtection);
      await this.enableTapjackingProtection(shouldEnableTapjacking);
    }

    // Apply SSL Pinning if configured
    if (this.config.sslDomains && Object.keys(this.config.sslDomains).length > 0) {
      await this.setupSslPinning(this.config.sslDomains);
    }

    // Start periodic background checks if enabled
    if (this.config.periodicCheck.enabled) {
      this.startPeriodicChecks(this.config.periodicCheck.intervalMs);
    }

    this.isInitialized = true;

    // Run initial security scan
    return await this.runAllChecks();
  }

  /**
   * Runs all enabled security checks and produces an aggregated summary.
   * Prevents concurrent scan overlap.
   */
  public async runAllChecks(): Promise<SecurityDetectionSummary> {
    if (this.isScanning && this.currentScanPromise) {
      return this.currentScanPromise;
    }

    this.isScanning = true;
    this.currentScanPromise = this.executeScanInternal().finally(() => {
      this.isScanning = false;
      this.currentScanPromise = null;
    });

    return this.currentScanPromise;
  }

  private async executeScanInternal(): Promise<SecurityDetectionSummary> {
    const threats: SecurityThreat[] = [];
    const checksExecuted: SecurityCheckCategory[] = [];
    const rawResults: SecurityDetectionSummary['rawResults'] = {};
    const allFailedChecks: string[] = [];

    // 1. Root / Jailbreak check (Category 1: Device Compromise)
    if (this.config.enabledChecks.rootJailbreak) {
      checksExecuted.push(SecurityCheckCategory.ROOT_JAILBREAK);
      const rootRes = await this.checkRootOrJailbreak();
      rawResults.rootJailbreak = rootRes;
      allFailedChecks.push(...rootRes.failedChecks);
      if (rootRes.isRootedOrJailbroken) {
        threats.push({
          id: `root_jb_${Date.now()}`,
          category: SecurityCheckCategory.ROOT_JAILBREAK,
          name: Platform.OS === 'ios' ? 'Jailbroken Device Detected' : 'Rooted Android Detected',
          threatLevel: ThreatLevel.CRITICAL,
          details: 'Device privilege escalation detected via system binaries or access rights.',
          indicators: rootRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 2. Frida & Dynamic Hooking check (Category 1: Device Compromise)
    if (this.config.enabledChecks.frida) {
      checksExecuted.push(SecurityCheckCategory.FRIDA_HOOKING);
      const fridaRes = await this.checkFrida();
      rawResults.frida = fridaRes;
      allFailedChecks.push(...fridaRes.failedChecks);
      if (fridaRes.isFridaDetected) {
        threats.push({
          id: `frida_${Date.now()}`,
          category: SecurityCheckCategory.FRIDA_HOOKING,
          name: 'Dynamic Instrumentation Framework Detected',
          threatLevel: ThreatLevel.CRITICAL,
          details: 'Frida, Xposed, Substrate, or memory hooks active in the application process.',
          indicators: fridaRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 3. Emulator check (Category 2: Environment Risk)
    if (this.config.enabledChecks.emulator) {
      checksExecuted.push(SecurityCheckCategory.EMULATOR);
      const emuRes = await this.checkEmulator();
      rawResults.emulator = emuRes;
      allFailedChecks.push(...emuRes.failedChecks);
      if (emuRes.isEmulator) {
        threats.push({
          id: `emu_${Date.now()}`,
          category: SecurityCheckCategory.EMULATOR,
          name: 'Emulator / Virtual Device Detected',
          threatLevel: this.config.sensitivity.strictEmulatorCheck
            ? ThreatLevel.HIGH
            : ThreatLevel.MEDIUM,
          details: 'Application is running inside a virtualized or simulated environment.',
          indicators: emuRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 4. Debugger check (Category 1: Device Compromise)
    if (this.config.enabledChecks.debugger) {
      checksExecuted.push(SecurityCheckCategory.DEBUGGER);
      const debugRes = await this.checkDebugger();
      rawResults.debugger = debugRes;
      allFailedChecks.push(...debugRes.failedChecks);
      if (debugRes.isDebuggerAttached) {
        threats.push({
          id: `debug_${Date.now()}`,
          category: SecurityCheckCategory.DEBUGGER,
          name: 'Debugger Attached',
          threatLevel: ThreatLevel.HIGH,
          details: 'Active debugger or tracer (ptrace/lldb/gdb) attached to application process.',
          indicators: debugRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 5. Tapjacking protection check (Category 3: Runtime Interaction Risk - Android only)
    if (Platform.OS === 'android' && this.config.enabledChecks.tapjacking) {
      checksExecuted.push(SecurityCheckCategory.TAPJACKING);
      const tapRes = await this.checkTapjacking();
      rawResults.tapjacking = tapRes;
      allFailedChecks.push(...tapRes.failedChecks);
      if (tapRes.hasOverlayDetected) {
        threats.push({
          id: `tap_${Date.now()}`,
          category: SecurityCheckCategory.TAPJACKING,
          name: 'Screen Overlay / Tapjacking Threat',
          threatLevel: ThreatLevel.HIGH,
          details: 'An unauthorized overlay window is obscuring touch interactions.',
          indicators: tapRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 6. Binary & Certificate Integrity check (Category 1: Device Compromise)
    if (this.config.enabledChecks.integrity) {
      checksExecuted.push(SecurityCheckCategory.INTEGRITY);
      const integrityRes = await this.checkIntegrity(this.config.integrity);
      rawResults.integrity = integrityRes;
      allFailedChecks.push(...integrityRes.failedChecks);
      if (!integrityRes.isValid) {
        const isCriticalTampering = integrityRes.violations.some(
          (v) =>
            v.startsWith('SIGNATURE_MISMATCH') ||
            v.startsWith('PACKAGE_NAME_MISMATCH') ||
            v.startsWith('BUNDLE_HASH_MISMATCH') ||
            v.startsWith('BUNDLE_TAMPERED') ||
            v.startsWith('REPACKAGED_WITH_DEBUG_KEY')
        );
        const isSideloaded = integrityRes.violations.some(
          (v) => v.includes('UNAUTHORIZED_INSTALLER: null')
        );
        const threatLevel = isCriticalTampering
          ? ThreatLevel.CRITICAL
          : isSideloaded
            ? ThreatLevel.MEDIUM
            : ThreatLevel.LOW;

        threats.push({
          id: `integrity_${Date.now()}`,
          category: SecurityCheckCategory.INTEGRITY,
          name: isCriticalTampering
            ? 'App Integrity Violation / Tampering'
            : isSideloaded
              ? 'Sideloaded Application Package'
              : 'Unverified Installer Source',
          threatLevel,
          details: isCriticalTampering
            ? 'Application signature, package ID, bundle hash, or debug keystore mismatch detected (tampering).'
            : 'Application was installed via developer bridge or unauthorized distribution source.',
          indicators: integrityRes.violations,
          timestamp: Date.now(),
        });
      }
    }

    // 7. USB Debugging & Developer Mode check (Category 3: Runtime Interaction Risk - Android only)
    const checkUsb = this.config.enabledChecks.usbDebugging;
    const checkDevMode = this.config.enabledChecks.developerMode ?? true;
    const checkWired = this.config.enabledChecks.restrictWiredConnection ?? false;
    if (Platform.OS === 'android' && (checkUsb || checkDevMode || checkWired)) {
      if (checkDevMode) checksExecuted.push(SecurityCheckCategory.DEVELOPER_MODE);
      if (checkUsb || checkWired) checksExecuted.push(SecurityCheckCategory.USB_DEBUGGING);

      const usbRes = await this.checkUsbDebugging();
      rawResults.usb = usbRes;
      allFailedChecks.push(...usbRes.failedChecks);

      if (checkDevMode && usbRes.isDeveloperOptionsEnabled) {
        const devIndicators = usbRes.indicators.filter((i) => i.includes('DEVELOPER') || i.includes('DEV_OPTIONS'));
        threats.push({
          id: `devmode_${Date.now()}`,
          category: SecurityCheckCategory.DEVELOPER_MODE,
          name: 'Developer Mode Enabled',
          threatLevel: ThreatLevel.LOW,
          details: 'Developer Options is enabled in device settings.',
          indicators: devIndicators.length > 0 ? devIndicators : ['DEVELOPER_OPTIONS_ENABLED'],
          timestamp: Date.now(),
        });
      }

      if (checkUsb && usbRes.isUsbDebuggingEnabled) {
        const adbIndicators = usbRes.indicators.filter(
          (i) => i.includes('ADB') && !i.includes('WIRELESS') && !i.includes('WIFI')
        );
        threats.push({
          id: `usb_${Date.now()}`,
          category: SecurityCheckCategory.USB_DEBUGGING,
          name: 'USB Debugging Enabled',
          threatLevel: ThreatLevel.LOW,
          details: 'ADB debugging over USB is enabled on the device.',
          indicators: adbIndicators.length > 0 ? adbIndicators : ['ADB_USB_DEBUGGING_ENABLED'],
          timestamp: Date.now(),
        });
      }

      if (checkUsb && usbRes.isWirelessDebuggingEnabled) {
        const wirelessIndicators = usbRes.indicators.filter(
          (i) => i.includes('WIRELESS') || i.includes('WIFI')
        );
        threats.push({
          id: `wireless_usb_${Date.now()}`,
          category: SecurityCheckCategory.USB_DEBUGGING,
          name: 'Wireless Debugging Enabled',
          threatLevel: ThreatLevel.LOW,
          details: 'ADB debugging over Wi-Fi is enabled on the device.',
          indicators:
            wirelessIndicators.length > 0
              ? wirelessIndicators
              : ['ADB_WIRELESS_DEBUGGING_ENABLED'],
          timestamp: Date.now(),
        });
      }

      if (checkWired && usbRes.isUsbConnected) {
        const wiredIndicators = usbRes.indicators.filter(
          (i) => (i.includes('USB') || i.includes('BATTERY')) && !i.includes('ADB')
        );
        threats.push({
          id: `wired_${Date.now()}`,
          category: SecurityCheckCategory.USB_DEBUGGING,
          name: 'Wired Connection Restricted',
          threatLevel: ThreatLevel.MEDIUM,
          details: 'A wired USB connection is active. Security policy restricts using this application while connected via cable.',
          indicators: wiredIndicators.length > 0 ? wiredIndicators : ['USB_CABLE_CONNECTED'],
          timestamp: Date.now(),
        });
      }
    }

    // 8. SSL Pinning verification (Category 4: Network Risk)
    if (this.config.enabledChecks.sslPinning && this.config.sslDomains) {
      checksExecuted.push(SecurityCheckCategory.SSL_PINNING);
      for (const [domain, pins] of Object.entries(this.config.sslDomains)) {
        const pinRes = await this.checkSslPinning(domain, pins);
        rawResults.sslPinning = pinRes;
        allFailedChecks.push(...pinRes.failedChecks);
        if (!pinRes.isPinValid) {
          threats.push({
            id: `ssl_pin_${Date.now()}`,
            category: SecurityCheckCategory.SSL_PINNING,
            name: 'SSL Pinning Verification Failed',
            threatLevel: ThreatLevel.CRITICAL,
            details: `Certificate mismatch on ${domain}. Potential MITM proxy or untrusted CA detected.`,
            indicators: pinRes.indicators,
            timestamp: Date.now(),
          });
        }
      }
    }

    // 9. VPN & Proxy Tunnel detection (Category 4: Network Risk)
    if (this.config.enabledChecks.vpn) {
      checksExecuted.push(SecurityCheckCategory.VPN_DETECTED);
      const vpnRes = await this.checkVpn();
      rawResults.vpn = vpnRes;
      allFailedChecks.push(...vpnRes.failedChecks);
      if (vpnRes.isSecureConnectionBlocked) {
        threats.push({
          id: `net_blocked_${Date.now()}`,
          category: SecurityCheckCategory.VPN_DETECTED,
          name: 'Secure Connection Blocked',
          threatLevel: ThreatLevel.HIGH,
          details: 'Network firewall or corporate proxy is actively blocking or intercepting encrypted TLS connections. Switch to mobile data.',
          indicators: vpnRes.indicators.filter((i) => i.startsWith('SECURE_CONNECTION_BLOCKED')),
          timestamp: Date.now(),
        });
      } else if (vpnRes.isCaptivePortal) {
        threats.push({
          id: `captive_${Date.now()}`,
          category: SecurityCheckCategory.VPN_DETECTED,
          name: 'Captive Portal Wi-Fi Active',
          threatLevel: ThreatLevel.LOW,
          details: 'Wi-Fi network is gated behind a captive login portal with restricted egress.',
          indicators: vpnRes.indicators.filter((i) => i === 'CAPTIVE_PORTAL_ACTIVE'),
          timestamp: Date.now(),
        });
      } else if (vpnRes.isVpnActive || vpnRes.isProxyActive) {
        threats.push({
          id: `vpn_${Date.now()}`,
          category: SecurityCheckCategory.VPN_DETECTED,
          name: vpnRes.isProxyActive ? 'HTTP Proxy Active' : 'VPN Active',
          threatLevel: vpnRes.isProxyActive ? ThreatLevel.HIGH : ThreatLevel.LOW,
          details: vpnRes.isProxyActive
            ? 'Active network proxy detected intercepting app traffic.'
            : vpnRes.vpnInterface
              ? `Active VPN virtual tunnel detected on ${vpnRes.vpnInterface}.`
              : 'Active network proxy or VPN service detected.',
          indicators: vpnRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 10. Remote Screen Sharing & Remote Access App detection (Category 3: Runtime Interaction Risk)
    if (this.config.enabledChecks.remoteAccess) {
      checksExecuted.push(SecurityCheckCategory.REMOTE_ACCESS);
      const remoteRes = await this.checkRemoteAccess();
      rawResults.remoteAccess = remoteRes;
      allFailedChecks.push(...remoteRes.failedChecks);
      if (remoteRes.isRemoteAccessDetected) {
        const isSmsForwarder = remoteRes.activePackages.some((pkg) =>
          pkg.includes('smsforward') || pkg.includes('forwarder') || pkg.includes('ssj')
        );

        let threatName = 'Remote Access / Screen Sharing Detected';
        let threatDetails = remoteRes.activePackages.length > 0
          ? `High-risk remote desktop software detected (${remoteRes.activePackages.join(', ')}). Potential social engineering scam.`
          : 'Active screen sharing or virtual display projection detected.';

        if (isSmsForwarder) {
          threatName = 'SMS / OTP Forwarder Detected';
          threatDetails = `High-risk SMS/notification forwarding application detected (${remoteRes.activePackages.join(', ')}). Potential OTP interception / banking fraud.`;
        }

        threats.push({
          id: `remote_${Date.now()}`,
          category: SecurityCheckCategory.REMOTE_ACCESS,
          name: threatName,
          threatLevel: remoteRes.activePackages.length > 0 ? ThreatLevel.CRITICAL : ThreatLevel.HIGH,
          details: threatDetails,
          indicators: remoteRes.indicators,
          timestamp: Date.now(),
        });
      }
    }

    // 11. Native Sentinel Deep Scan (Android only)
    if (Platform.OS === 'android') {
      const nativeRes = await this.checkNativeSecurity();
      rawResults.nativeSecurity = nativeRes;
      allFailedChecks.push(...nativeRes.failedChecks);
      if (nativeRes.isCompromised) {
        threats.push({
          id: `native_${Date.now()}`,
          category: SecurityCheckCategory.ROOT_JAILBREAK,
          name: 'Native Core Integrity Violation',
          threatLevel: ThreatLevel.CRITICAL,
          details: 'Direct kernel syscalls or native memory inspection detected root, frida, or debugger tampering.',
          indicators: nativeRes.indicators,
          timestamp: Date.now(),
        });
      }
      // Note: nativeRes scan failures are recorded in failedChecks and scanStatus, NOT classified as threats
    }

    // Calculate aggregated scan completeness and indeterminate state
    const hasEssentialFailure = Object.values(rawResults).some(
      (r) => r && (r as any).isIndeterminate === true
    );
    const hasPartialFailure = Object.values(rawResults).some(
      (r) => r && (r as any).scanStatus === 'PARTIAL'
    );

    const scanStatus: ScanStatus = hasEssentialFailure
      ? 'FAILED'
      : hasPartialFailure || allFailedChecks.length > 0
        ? 'PARTIAL'
        : 'SUCCESS';
    const isIndeterminate = hasEssentialFailure;

    // Calculate highest threat level
    let highestThreat = ThreatLevel.NONE;
    for (const threat of threats) {
      if (THREAT_LEVEL_WEIGHT[threat.threatLevel] > THREAT_LEVEL_WEIGHT[highestThreat]) {
        highestThreat = threat.threatLevel;
      }
      await this.reporter.reportThreat(threat);
      SecurityEvents.emitThreat(threat);
    }

    const hasConfirmedThreat = threats.some(
      (t) => t.threatLevel === ThreatLevel.HIGH || t.threatLevel === ThreatLevel.CRITICAL
    );
    const hasDeviceCompromise = [
      rawResults.rootJailbreak?.isCompromised,
      rawResults.frida?.isCompromised,
      rawResults.debugger?.isCompromised,
      rawResults.integrity?.isCompromised,
      rawResults.nativeSecurity?.isCompromised,
    ].some(Boolean);

    // Fail-safe: isSecure is true ONLY if zero threats detected and scan is not indeterminate
    const isSecure = threats.length === 0 && !isIndeterminate;

    const summary: SecurityDetectionSummary = {
      timestamp: Date.now(),
      isSecure,
      isIndeterminate,
      scanStatus,
      failedChecks: Array.from(new Set(allFailedChecks)),
      highestThreatLevel: highestThreat,
      threats,
      platform: Platform.OS === 'android' ? 'android' : Platform.OS === 'ios' ? 'ios' : 'unknown',
      checksExecuted,
      rawResults,
    };

    SecurityEvents.emitScanCompleted(summary);
    await this.reporter.reportScanSummary(summary);

    this.handleThreatPolicy(summary);

    return summary;
  }

  /**
   * Root / Jailbreak check
   */
  public async checkRootOrJailbreak(): Promise<RootJailbreakResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isRootedOrJailbroken: false,
        threatLevel: ThreatLevel.NONE,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      if (Platform.OS === 'android') {
        return await NativeSecurityModule.checkRoot();
      } else if (Platform.OS === 'ios') {
        return await NativeSecurityModule.checkJailbreak();
      }
      return {
        isCompromised: false,
        isRootedOrJailbroken: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };
    } catch (err) {
      console.error('[SecurityService] Root/Jailbreak check failed:', err);
      return {
        isCompromised: false,
        isRootedOrJailbroken: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['ROOT_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Frida & Dynamic Hooking check
   */
  public async checkFrida(): Promise<FridaDetectionResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isFridaDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      return await NativeSecurityModule.checkFrida();
    } catch (err) {
      console.error('[SecurityService] Frida check failed:', err);
      return {
        isCompromised: false,
        isFridaDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['FRIDA_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Emulator / Simulator check
   */
  public async checkEmulator(): Promise<EmulatorDetectionResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isEnvironmentRisk: false,
        isEmulator: false,
        threatLevel: ThreatLevel.NONE,
        confidenceScore: 0.0,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      return await NativeSecurityModule.checkEmulator();
    } catch (err) {
      console.error('[SecurityService] Emulator check failed:', err);
      return {
        isCompromised: false,
        isEnvironmentRisk: false,
        isEmulator: false,
        threatLevel: ThreatLevel.NONE,
        confidenceScore: 0.0,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['EMULATOR_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Debugger attached check
   */
  public async checkDebugger(): Promise<DebuggerDetectionResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isDebuggerAttached: false,
        threatLevel: ThreatLevel.NONE,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      return await NativeSecurityModule.checkDebugger();
    } catch (err) {
      console.error('[SecurityService] Debugger check failed:', err);
      return {
        isCompromised: false,
        isDebuggerAttached: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['DEBUGGER_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Prevents debuggers from attaching (iOS PT_DENY_ATTACH)
   */
  public async denyDebuggerAttachment(): Promise<boolean> {
    if (!NativeSecurityModule || Platform.OS !== 'ios') {
      return false;
    }

    try {
      if (typeof NativeSecurityModule.denyDebuggerAttachment === 'function') {
        return await NativeSecurityModule.denyDebuggerAttachment();
      }
    } catch (err) {
      console.error('[SecurityService] denyDebuggerAttachment failed:', err);
    }
    return false;
  }

  /**
   * Integrity check (signature hash, bundle ID/package name, installer)
   */
  public async checkIntegrity(expectations?: IntegrityExpectations): Promise<IntegrityCheckResult> {
    const merged = { ...this.config.integrity, ...expectations };

    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isValid: false,
        threatLevel: ThreatLevel.NONE,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        violations: ['NATIVE_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      if (Platform.OS === 'android') {
        if (typeof NativeSecurityModule.checkIntegrityWithOptions === 'function') {
          return await NativeSecurityModule.checkIntegrityWithOptions({
            expectedSignature: merged.expectedSignatureHash || null,
            expectedPackageName: merged.expectedPackageName || null,
            allowedInstallers: merged.allowedInstallers || [],
            expectedBundleChecksum: merged.expectedBundleChecksum || null,
            allowDebugKey: Boolean(merged.allowDebugKey),
          });
        }
        return await NativeSecurityModule.checkIntegrity(
          merged.expectedSignatureHash || null,
          merged.expectedPackageName || null,
          merged.allowedInstallers || []
        );
      } else if (Platform.OS === 'ios') {
        return await NativeSecurityModule.checkIntegrity(
          merged.expectedBundleId || null
        );
      }
      return {
        isCompromised: false,
        isValid: true,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        violations: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };
    } catch (err) {
      console.error('[SecurityService] Integrity check failed:', err);
      return {
        isCompromised: false,
        isValid: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        violations: ['INTEGRITY_CHECK_EXCEPTION'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['INTEGRITY_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Retrieves the SHA-256 cryptographic checksum of assets/index.android.bundle
   */
  public async getBundleChecksum(): Promise<string> {
    if (Platform.OS === 'android' && NativeSecurityModule && typeof NativeSecurityModule.getBundleChecksum === 'function') {
      try {
        return await NativeSecurityModule.getBundleChecksum();
      } catch (err) {
        console.error('[SecurityService] Failed to get bundle checksum:', err);
      }
    }
    return '';
  }

  /**
   * Screen Protection (Anti-Screenshot, Anti-Screen Recording)
   */
  public async setScreenProtection(enabled: boolean): Promise<boolean> {
    if (!NativeSecurityModule) {
      return false;
    }

    try {
      return await NativeSecurityModule.setScreenProtection(enabled);
    } catch (err) {
      console.error('[SecurityService] Failed to set screen protection:', err);
      return false;
    }
  }

  /**
   * Tapjacking Protection (Android)
   */
  public async enableTapjackingProtection(enabled: boolean): Promise<boolean> {
    if (Platform.OS !== 'android' || !NativeSecurityModule) {
      return false;
    }

    try {
      return await NativeSecurityModule.enableTapjackingProtection(enabled);
    } catch (err) {
      console.error('[SecurityService] Failed to toggle tapjacking protection:', err);
      return false;
    }
  }

  /**
   * Tapjacking overlay check (Android)
   */
  public async checkTapjacking(): Promise<TapjackingResult> {
    if (Platform.OS !== 'android') {
      return {
        isCompromised: false,
        hasOverlayDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        activeOverlays: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };
    }

    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        hasOverlayDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        activeOverlays: [],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      return await NativeSecurityModule.checkTapjacking();
    } catch (err) {
      console.error('[SecurityService] Tapjacking check failed:', err);
      return {
        isCompromised: false,
        hasOverlayDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        activeOverlays: [],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['TAPJACKING_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * USB Debugging Check (Android)
   */
  public async checkUsbDebugging(): Promise<UsbDetectionResult> {
    if (Platform.OS !== 'android') {
      return {
        isCompromised: false,
        isUsbDebuggingEnabled: false,
        isWirelessDebuggingEnabled: false,
        isUsbConnected: false,
        isDeveloperOptionsEnabled: false,
        isDebugEnvironmentDetected: false,
        developerOptionsState: 'DISABLED',
        usbDebuggingState: 'DISABLED',
        wirelessDebuggingState: 'DISABLED',
        detectionConfidence: 'high',
        lastCheckedAt: Date.now(),
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };
    }

    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isUsbDebuggingEnabled: false,
        isWirelessDebuggingEnabled: false,
        isUsbConnected: false,
        isDeveloperOptionsEnabled: false,
        isDebugEnvironmentDetected: false,
        developerOptionsState: 'UNKNOWN',
        usbDebuggingState: 'UNKNOWN',
        wirelessDebuggingState: 'UNKNOWN',
        detectionConfidence: 'unknown',
        lastCheckedAt: Date.now(),
        threatLevel: ThreatLevel.NONE,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      return await NativeSecurityModule.checkUsbDebugging();
    } catch (err) {
      console.error('[SecurityService] USB check failed:', err);
      return {
        isCompromised: false,
        isUsbDebuggingEnabled: false,
        isWirelessDebuggingEnabled: false,
        isUsbConnected: false,
        isDeveloperOptionsEnabled: false,
        isDebugEnvironmentDetected: false,
        developerOptionsState: 'UNKNOWN',
        usbDebuggingState: 'UNKNOWN',
        wirelessDebuggingState: 'UNKNOWN',
        detectionConfidence: 'unknown',
        lastCheckedAt: Date.now(),
        threatLevel: ThreatLevel.NONE,
        indicators: [`NATIVE_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['USB_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Check if Developer Mode / Developer Options is enabled (Android)
   */
  public async checkDeveloperMode(): Promise<boolean> {
    const res = await this.checkUsbDebugging();
    return res.isDeveloperOptionsEnabled;
  }

  /**
   * Opens Android Developer Options in device settings directly
   */
  public async openDeveloperSettings(): Promise<boolean> {
    try {
      if (NativeSecurityModule?.openDeveloperSettings) {
        return await NativeSecurityModule.openDeveloperSettings();
      }
    } catch (_) { }

    if (Platform.OS === 'android') {
      try {
        await Linking.sendIntent('android.settings.APPLICATION_DEVELOPMENT_SETTINGS');
        return true;
      } catch (_) { }
    }

    try {
      await Linking.openSettings();
      return true;
    } catch (_) {
      return false;
    }
  }

  /**
   * Verifies SSL Pinning against a domain with expected SHA-256 SPKI pins
   */
  public async checkSslPinning(hostname: string, pins: string[]): Promise<SslPinningResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isPinValid: false,
        threatLevel: ThreatLevel.NONE,
        hostname,
        serverPins: [],
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
      };
    }

    try {
      return await NativeSecurityModule.checkSslPinning(hostname, pins);
    } catch (err) {
      console.error('[SecurityService] SSL Pinning verification failed:', err);
      return {
        isCompromised: false,
        isPinValid: false,
        threatLevel: ThreatLevel.CRITICAL,
        hostname,
        serverPins: [],
        indicators: [`SSL_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['SSL_CHECK_EXECUTION_FAILURE'],
        isIndeterminate: true,
      };
    }
  }

  /**
   * Applies SSL Pinning to all network requests globally (fetch, XMLHttpRequest, Axios)
   */
  public async setupSslPinning(domainPins: Record<string, string[]>): Promise<boolean> {
    if (!NativeSecurityModule) {
      return false;
    }

    try {
      return await NativeSecurityModule.setupSslPinning(domainPins);
    } catch (err) {
      console.error('[SecurityService] Failed to setup global SSL pinning:', err);
      return false;
    }
  }

  /**
   * Performs an HTTPS request with native certificate pinning enforced.
   *
   * PLATFORM AVAILABILITY & BEHAVIOR:
   * - Android: Fully supported. Requests are executed via the native OkHttp CertificatePinner layer.
   * - iOS: NOT supported for data transport. While iOS supports diagnostic TLS handshake
   *   verification via checkSslPinning(), native request-level pinned execution (executeSecureRequest)
   *   is an Android-only implementation.
   * - FAILS CLOSED: Never falls back to unpinned fetch() on any platform.
   *   On iOS or when native pinning is unavailable, throws an explicit SECURE_FETCH_UNAVAILABLE error.
   */
  public async secureFetch(url: string, options?: SecureFetchOptions): Promise<SecureFetchResponse> {
    const trimmedUrl = (url || '').trim();
    if (!trimmedUrl.toLowerCase().startsWith('https://')) {
      throw new Error(`Insecure URL: only HTTPS is permitted for secureFetch (${trimmedUrl})`);
    }

    if (Platform.OS === 'ios') {
      throw new Error(
        'SECURE_FETCH_UNAVAILABLE: secureFetch is supported exclusively on Android via OkHttp CertificatePinner. ' +
        'On iOS, native request-level pinning via executeSecureRequest is not implemented. ' +
        'Request blocked to fail closed. Use checkSslPinning() for iOS certificate verification.'
      );
    }

    if (!NativeSecurityModule || Platform.OS !== 'android') {
      throw new Error(
        'SECURE_FETCH_UNAVAILABLE: Native certificate pinning is unavailable. Request blocked to fail closed.'
      );
    }

    try {
      return await NativeSecurityModule.executeSecureRequest(
        trimmedUrl,
        options?.method || 'GET',
        options?.headers || null,
        options?.body || null
      );
    } catch (err) {
      console.error('[SecurityService] Secure fetch request failed:', err);
      throw err;
    }
  }

  /**
   * Checks if an active VPN tunnel or HTTP proxy is routing network traffic
   */
  public async checkVpn(): Promise<VpnCheckResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isVpnActive: false,
        threatLevel: ThreatLevel.NONE,
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
      };
    }

    try {
      return await NativeSecurityModule.checkVpn();
    } catch (err) {
      console.error('[SecurityService] VPN check failed:', err);
      return {
        isCompromised: false,
        isVpnActive: false,
        threatLevel: ThreatLevel.NONE,
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_VPN_EXECUTION_FAILURE'],
        isIndeterminate: true,
        indicators: [`VPN_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
      };
    }
  }

  /**
   * Checks if screen sharing or remote desktop software (AnyDesk, TeamViewer) is active or installed
   */
  public async checkRemoteAccess(): Promise<RemoteAccessResult> {
    if (!NativeSecurityModule) {
      return {
        isCompromised: false,
        isRemoteAccessDetected: false,
        isScreenSharing: false,
        activePackages: [],
        threatLevel: ThreatLevel.NONE,
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['NATIVE_MODULE_UNAVAILABLE'],
        isIndeterminate: true,
        indicators: ['SECURITY_MODULE_UNAVAILABLE'],
      };
    }

    try {
      return await NativeSecurityModule.checkRemoteAccess();
    } catch (err) {
      console.error('[SecurityService] Remote access check failed:', err);
      return {
        isCompromised: false,
        isRemoteAccessDetected: false,
        isScreenSharing: false,
        activePackages: [],
        threatLevel: ThreatLevel.NONE,
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['REMOTE_ACCESS_EXECUTION_FAILURE'],
        isIndeterminate: true,
        indicators: [`REMOTE_ACCESS_CHECK_ERROR: ${err instanceof Error ? err.message : String(err)}`],
      };
    }
  }

  /**
   * Executes deep native C++ kernel/memory sentinel scan (Android)
   */
  public async checkNativeSecurity(): Promise<NativeSecurityResult> {
    if (!NativeSecurityModule || Platform.OS !== 'android') {
      return {
        isCompromised: false,
        scanSuccessful: true,
        threatMask: 0,
        threatLevel: ThreatLevel.NONE,
        scanStatus: 'SUCCESS',
        failedChecks: [],
        isIndeterminate: false,
        indicators: [],
      };
    }

    try {
      return await NativeSecurityModule.checkNativeSecurity();
    } catch (err) {
      console.error('[SecurityService] Native security scan failed:', err);
      return {
        isCompromised: false,
        scanSuccessful: false,
        threatMask: 0,
        threatLevel: ThreatLevel.NONE,
        scanStatus: 'FAILED',
        failedChecks: ['NATIVE_SCAN_EXECUTION_FAILURE'],
        isIndeterminate: true,
        indicators: [`NATIVE_SCAN_ERROR: ${err instanceof Error ? err.message : String(err)}`],
      };
    }
  }

  /**
   * Starts recurring periodic scans in background
   */
  public startPeriodicChecks(intervalMs: number = 30000): void {
    this.stopPeriodicChecks();
    this.periodicTimer = setInterval(async () => {
      try {
        await this.runAllChecks();
      } catch (err) {
        console.error('[SecurityService] Periodic security check error:', err);
      }
    }, intervalMs);
  }

  /**
   * Stops recurring background scans
   */
  public stopPeriodicChecks(): void {
    if (this.periodicTimer) {
      clearInterval(this.periodicTimer);
      this.periodicTimer = null;
    }
  }

  /**
   * Subscribe to threat detection events
   */
  public addThreatListener(listener: SecurityThreatListener): EventSubscription {
    return SecurityEvents.onThreatDetected(listener);
  }

  /**
   * Subscribe to full scan completion events
   */
  public addScanListener(listener: SecurityScanCompletedListener): EventSubscription {
    return SecurityEvents.onScanCompleted(listener);
  }

  /**
   * Subscribe to screen capture / recording changes
   */
  public addScreenCaptureListener(listener: ScreenCaptureListener): EventSubscription {
    return SecurityEvents.onScreenCaptureChanged(listener);
  }

  /**
   * Subscribe to screenshot attempts (Android 14+)
   */
  public addScreenshotListener(listener: () => void): EventSubscription {
    return SecurityEvents.onScreenshotAttempted(listener);
  }

  /**
   * Subscribe to real-time USB and Developer Mode status changes (Android)
   */
  public addUsbStatusListener(listener: (status: any) => void): EventSubscription {
    return SecurityEvents.onUsbStatusChanged(listener);
  }

  /**
   * Adds custom telemetry destination
   */
  public addReportSink(sink: ReportSink): void {
    this.reporter.addSink(sink);
  }

  /**
   * Evaluates security policy and executes termination or alert if necessary.
   * STRICT POLICY RULE:
   * - If exitOnCritical is enabled and any CRITICAL threat is detected, terminates app after killGracePeriodMs.
   */
  private clearThreatExitTimer(): void {
    if (this.threatExitTimer) {
      clearTimeout(this.threatExitTimer);
      this.threatExitTimer = null;
    }
  }

  private handleThreatPolicy(summary: SecurityDetectionSummary): void {
    if (summary.isSecure) {
      this.clearThreatExitTimer();
      return;
    }
    const isExitOnCritical = this.config.actions.exitOnCritical;
    const isExitOnAnyThreat = this.config.actions.exitOnAnyThreat ?? false;
    if (!isExitOnCritical && !isExitOnAnyThreat) {
      this.clearThreatExitTimer();
      return;
    }

    // Check if any detected threat is CRITICAL or if exitOnAnyThreat is configured
    const hasCriticalThreat = summary.threats.some((t) => t.threatLevel === ThreatLevel.CRITICAL);
    const shouldExit = (isExitOnCritical && hasCriticalThreat) || (isExitOnAnyThreat && summary.threats.length > 0);

    if (!shouldExit) {
      this.clearThreatExitTimer();
      return;
    }

    // Preserve active countdown rather than scheduling duplicate overlapping timers
    if (this.threatExitTimer) {
      return;
    }

    const gracePeriod = Math.max(0, this.config.actions.killGracePeriodMs ?? 1000);
    console.warn(`[SecurityService] Security threat detected. Exiting app in ${gracePeriod}ms...`);
    this.threatExitTimer = setTimeout(() => {
      this.threatExitTimer = null;
      this.terminateApp();
    }, gracePeriod);
  }

  /**
   * Terminate app safely or force exit
   */
  public terminateApp(): void {
    this.clearThreatExitTimer();
    if (NativeSecurityModule?.terminateApp) {
      NativeSecurityModule.terminateApp();
    } else if (Platform.OS === 'android') {
      BackHandler.exitApp();
    }
  }

  /**
   * Dynamically toggles Exit on Critical threat policy
   */
  public setExitOnCritical(enabled: boolean): void {
    this.config.actions.exitOnCritical = enabled;
  }

  public isExitOnCritical(): boolean {
    return this.config.actions.exitOnCritical;
  }

  public destroy(): void {
    this.clearThreatExitTimer();
    this.stopPeriodicChecks();
    SecurityEvents.cleanup();
  }
}

export const Security = SecurityService.getInstance();
export default Security;
