/**
 * SecurityService.ts
 * Unified entrypoint and coordinator for all security detections and mitigations.
 */

import { NativeModules, Platform, BackHandler, Alert, Linking, AppState } from 'react-native';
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
import { SecurityReporter, ReportSink, ThreatTypeReportPayload, TelemetryReportPayload } from './SecurityReporter';

const NativeSecurityModule = NativeModules.SecurityModule;

export class SecurityService {
  private static instance: SecurityService;
  private static readonly MAX_PINS_PER_DOMAIN = 3;
  private config: SecurityConfigOptions;
  private reporter: SecurityReporter;
  private periodicTimer: ReturnType<typeof setInterval> | null = null;
  private threatExitTimer: ReturnType<typeof setTimeout> | null = null;
  private isInitialized: boolean = false;
  private isScanning: boolean = false;
  private currentScanPromise: Promise<SecurityDetectionSummary> | null = null;
  private isApiLocked: boolean = false;
  private networkGuardInstalled: boolean = false;
  private originalFetch: ((...args: any[]) => Promise<any>) | null = null;
  private configuredSslDomains: Record<string, string[]> = {};
  private sslPinCache: Map<string, { isValid: boolean; checkedAt: number }> = new Map();
  private sslInFlightChecks: Map<string, Promise<SslPinningResult>> = new Map();
  private static readonly SSL_CACHE_TTL_MS = 30000;

  private constructor() {
    this.config = { ...DEFAULT_SECURITY_CONFIG };
    this.reporter = new SecurityReporter(this.config.reporting);
  }

  private extractHost(rawUrl: string): string {
    const match = (rawUrl || '').trim().match(/^https?:\/\/([^/:?#]+)/i);
    return match ? match[1].toLowerCase() : '';
  }

  private isLocalDevMetroRequest(rawUrl: string): boolean {
    if (!Boolean((globalThis as any).__DEV__)) return false;
    const host = this.extractHost(rawUrl);
    return host === 'localhost' || host === '127.0.0.1' || host === '10.0.2.2';
  }

  private isRequestAllowedWhileLocked(rawUrl: string): boolean {
    const url = (rawUrl || '').trim();
    if (!url) return false;
    if (this.config.reporting.endpointUrl && url === this.config.reporting.endpointUrl) {
      return true;
    }
    // Allow local Metro bundler / symbolicate requests only during __DEV__ development
    return this.isLocalDevMetroRequest(url);
  }

  /**
   * Registers an HTTPS-only telemetry endpoint at runtime (call from .ts/.tsx so Babel obfuscates it,
   * keeping security.config.json free of URLs). Only this exact URL is permitted during API lockdown,
   * and SSL pinning remains enforced on it.
   */
  public setTelemetryEndpoint(url: string): void {
    const trimmed = (url || '').trim();
    if (!trimmed.toLowerCase().startsWith('https://')) {
      throw new Error('INVALID_TELEMETRY_URL: Telemetry endpoint must use HTTPS.');
    }
    this.config.reporting.endpointUrl = trimmed;
    if (this.isApiLocked && NativeSecurityModule && typeof NativeSecurityModule.setNetworkBlocked === 'function') {
      const telemetryHost = this.extractHost(trimmed) || null;
      Promise.resolve(NativeSecurityModule.setNetworkBlocked(true, telemetryHost)).catch(() => { });
    }
  }

  private getPinsForHost(hostname: string): string[] | null {
    const host = (hostname || '').trim().replace(/\.+$/, '').toLowerCase();
    if (!host) return null;
    if (this.configuredSslDomains[host]) {
      return this.configuredSslDomains[host];
    }
    for (const pattern of Object.keys(this.configuredSslDomains)) {
      if (pattern.startsWith('*.')) {
        const root = pattern.slice(2);
        if (host.endsWith(`.${root}`) || host === root) {
          return this.configuredSslDomains[pattern];
        }
      }
    }
    return null;
  }

  private async verifyPinForInterceptor(rawUrl: string): Promise<void> {
    const url = (rawUrl || '').trim();
    if (!url.toLowerCase().startsWith('https://')) return;
    const host = this.extractHost(url);
    if (!host) return;
    if (this.isLocalDevMetroRequest(url)) return;

    const pins = this.getPinsForHost(host);
    if (!pins || pins.length === 0) return;

    const cached = this.sslPinCache.get(host);
    const now = Date.now();
    if (cached && now - cached.checkedAt < SecurityService.SSL_CACHE_TTL_MS) {
      if (!cached.isValid) {
        throw new Error(`SSL_PINNING_BLOCKED: Certificate pinning failed for ${host}.`);
      }
      return;
    }

    let checkPromise = this.sslInFlightChecks.get(host);
    if (!checkPromise) {
      checkPromise = this.checkSslPinning(host, pins).finally(() => {
        this.sslInFlightChecks.delete(host);
      });
      this.sslInFlightChecks.set(host, checkPromise);
    }

    const res = await checkPromise;
    if (!res.isIndeterminate) {
      this.sslPinCache.set(host, { isValid: res.isPinValid, checkedAt: Date.now() });
    }

    if (!res.isPinValid && !res.isIndeterminate) {
      const threat: SecurityThreat = {
        id: `ssl_pin_${Date.now()}`,
        category: SecurityCheckCategory.SSL_PINNING,
        name: 'SSL Pinning Verification Failed',
        threatLevel: ThreatLevel.CRITICAL,
        details: `Certificate mismatch on ${host}. Potential MITM proxy or untrusted CA detected.`,
        indicators: res.indicators,
        timestamp: Date.now(),
      };
      SecurityEvents.emitThreat(threat);
      void this.reporter.reportThreat(threat);
      if (this.config.actions.blockNetworkOnThreat !== false) {
        void this.setApiLockdown(true);
      }
      throw new Error(`SSL_PINNING_BLOCKED: Certificate pinning failed for ${host}.`);
    }
  }

  private installJsNetworkGuard(): void {
    if (this.networkGuardInstalled) return;
    this.networkGuardInstalled = true;

    const service = this;

    // 1. Guard global fetch()
    const g: any = globalThis;
    if (typeof g.fetch === 'function') {
      this.originalFetch = g.fetch.bind(g);
      g.fetch = async function (input: any, init?: any) {
        const url = typeof input === 'string' ? input : input?.url || '';
        if (service.isApiLocked && !service.isRequestAllowedWhileLocked(url)) {
          throw new Error(
            'SECURITY_POLICY_BLOCKED: API calls are disabled while security verification is active or blocked.'
          );
        }
        await service.verifyPinForInterceptor(url);
        return service.originalFetch!(input, init);
      };
    }

    // 2. Guard global XMLHttpRequest (covers Axios & XHR clients on Android + iOS)
    if (typeof g.XMLHttpRequest === 'function' && g.XMLHttpRequest.prototype) {
      const XhrProto = g.XMLHttpRequest.prototype;
      const origOpen = XhrProto.open;
      const origSend = XhrProto.send;
      const origAbort = XhrProto.abort;

      if (typeof origOpen === 'function' && typeof origSend === 'function') {
        XhrProto.open = function (_method: string, url: string) {
          (this as any).__secShieldUrl = typeof url === 'string' ? url : String(url || '');
          (this as any).__secShieldAborted = false;
          return origOpen.apply(this, arguments);
        };

        if (typeof origAbort === 'function') {
          XhrProto.abort = function () {
            (this as any).__secShieldAborted = true;
            return origAbort.apply(this, arguments);
          };
        }

        const rejectXhr = (xhr: any, blockError: Error) => {
          Promise.resolve().then(() => {
            try {
              if (typeof xhr.onerror === 'function') {
                xhr.onerror(blockError);
              } else if (typeof xhr.dispatchEvent === 'function') {
                xhr.dispatchEvent({ type: 'error', error: blockError });
              }
              if (typeof xhr.onloadend === 'function') {
                xhr.onloadend();
              }
            } catch (_) { }
          });
        };

        XhrProto.send = function () {
          const xhr = this;
          const sendArgs = arguments;
          const url = (xhr as any).__secShieldUrl || '';

          if (service.isApiLocked && !service.isRequestAllowedWhileLocked(url)) {
            rejectXhr(
              xhr,
              new Error(
                'SECURITY_POLICY_BLOCKED: API calls are disabled while security verification is active or blocked.'
              )
            );
            return;
          }

          const host = url.toLowerCase().startsWith('https://') ? service.extractHost(url) : '';
          const pins = host && !service.isLocalDevMetroRequest(url) ? service.getPinsForHost(host) : null;
          if (pins && pins.length > 0) {
            const cached = service.sslPinCache.get(host);
            if (cached && Date.now() - cached.checkedAt < SecurityService.SSL_CACHE_TTL_MS) {
              if (!cached.isValid) {
                rejectXhr(xhr, new Error(`SSL_PINNING_BLOCKED: Certificate pinning failed for ${host}.`));
                return;
              }
              return origSend.apply(xhr, sendArgs);
            }

            service.verifyPinForInterceptor(url).then(
              () => {
                if ((xhr as any).__secShieldAborted) return;
                origSend.apply(xhr, sendArgs);
              },
              (err) => {
                if ((xhr as any).__secShieldAborted) return;
                rejectXhr(xhr, err instanceof Error ? err : new Error(String(err)));
              }
            );
            return;
          }

          return origSend.apply(xhr, sendArgs);
        };
      }
    }
  }

  /**
   * Controls whether outbound app API traffic (fetch, XHR/Axios, secureFetch, OkHttp) is quarantined.
   */
  public async setApiLockdown(blocked: boolean): Promise<void> {
    this.isApiLocked = blocked;
    if (blocked) {
      this.installJsNetworkGuard();
    }
    const telemetryHost = this.config.reporting.endpointUrl
      ? this.extractHost(this.config.reporting.endpointUrl)
      : null;
    if (NativeSecurityModule && typeof NativeSecurityModule.setNetworkBlocked === 'function') {
      try {
        await NativeSecurityModule.setNetworkBlocked(blocked, telemetryHost);
      } catch (_) { }
    }
  }

  public isNetworkBlocked(): boolean {
    return this.isApiLocked;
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

    // Fail-closed during initial boot scan: block outbound app APIs until security scan passes
    if (this.config.actions.blockNetworkOnThreat !== false) {
      await this.setApiLockdown(true);
    } else {
      await this.setApiLockdown(false);
    }

    // Apply auto-actions
    const shouldEnableScreenProtection =
      this.config.enabledChecks.screenProtection !== false &&
      Boolean(this.config.actions.autoEnableScreenProtection);
    await this.setScreenProtection(shouldEnableScreenProtection);

    if (Platform.OS === 'android') {
      await this.enableTapjackingProtection(
        Boolean(this.config.actions.autoEnableTapjackingProtection)
      );
    }

    if (
      this.config.enabledChecks.debugger !== false &&
      Boolean(this.config.actions.autoBlockDebuggerAttachment)
    ) {
      await this.denyDebuggerAttachment();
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

    const checkUsb = this.config.enabledChecks.usbDebugging;
    const checkDevMode = this.config.enabledChecks.developerMode ?? true;
    const checkWired = this.config.enabledChecks.restrictWiredConnection ?? false;
    const shouldCheckUsb = Platform.OS === 'android' && (checkUsb || checkDevMode || checkWired);
    const sslEntries =
      this.config.enabledChecks.sslPinning && this.config.sslDomains
        ? Object.entries(this.config.sslDomains)
        : [];

    // Execute all enabled checks in parallel so startup and foreground detection stay sub-second
    const [
      rootRes,
      fridaRes,
      emuRes,
      debugRes,
      integrityRes,
      usbRes,
      sslResults,
      vpnRes,
      remoteRes,
      nativeRes,
    ] = await Promise.all([
      this.config.enabledChecks.rootJailbreak ? this.checkRootOrJailbreak() : Promise.resolve(null),
      this.config.enabledChecks.frida ? this.checkFrida() : Promise.resolve(null),
      this.config.enabledChecks.emulator ? this.checkEmulator() : Promise.resolve(null),
      this.config.enabledChecks.debugger ? this.checkDebugger() : Promise.resolve(null),
      this.config.enabledChecks.integrity ? this.checkIntegrity(this.config.integrity) : Promise.resolve(null),
      shouldCheckUsb ? this.checkUsbDebugging() : Promise.resolve(null),
      sslEntries.length > 0
        ? Promise.all(
          sslEntries.map(async ([domain, pins]) => ({
            domain,
            res: await this.checkSslPinning(domain, pins),
          }))
        )
        : Promise.resolve([]),
      this.config.enabledChecks.vpn ? this.checkVpn() : Promise.resolve(null),
      this.config.enabledChecks.remoteAccess ? this.checkRemoteAccess() : Promise.resolve(null),
      Platform.OS === 'android' ? this.checkNativeSecurity() : Promise.resolve(null),
    ]);

    // 1. Root / Jailbreak check (Category 1: Device Compromise)
    if (rootRes) {
      checksExecuted.push(SecurityCheckCategory.ROOT_JAILBREAK);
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
    if (fridaRes) {
      checksExecuted.push(SecurityCheckCategory.FRIDA_HOOKING);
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
    if (emuRes) {
      checksExecuted.push(SecurityCheckCategory.EMULATOR);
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
    if (debugRes) {
      checksExecuted.push(SecurityCheckCategory.DEBUGGER);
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

    // 6. Binary & Certificate Integrity check (Category 1: Device Compromise)
    if (integrityRes) {
      checksExecuted.push(SecurityCheckCategory.INTEGRITY);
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
    if (usbRes) {
      if (checkDevMode) checksExecuted.push(SecurityCheckCategory.DEVELOPER_MODE);
      if (checkUsb || checkWired) checksExecuted.push(SecurityCheckCategory.USB_DEBUGGING);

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
        const alreadyReportedAdbOnly = checkUsb && usbRes.isUsbDebuggingEnabled && wiredIndicators.length === 0;
        if (!alreadyReportedAdbOnly) {
          threats.push({
            id: `wired_${Date.now()}`,
            category: SecurityCheckCategory.USB_DEBUGGING,
            name: 'Wired Connection Restricted',
            threatLevel: ThreatLevel.MEDIUM,
            details:
              'A non-charging USB data or peripheral connection is active. Only Charging-only mode is permitted.',
            indicators: wiredIndicators.length > 0 ? wiredIndicators : ['USB_DATA_CONNECTION_ACTIVE'],
            timestamp: Date.now(),
          });
        }
      }
    }

    // 8. SSL Pinning verification (Category 4: Network Risk)
    if (sslResults.length > 0) {
      checksExecuted.push(SecurityCheckCategory.SSL_PINNING);
      for (const { domain, res: pinRes } of sslResults) {
        rawResults.sslPinning = pinRes;
        allFailedChecks.push(...pinRes.failedChecks);
        if (!pinRes.isPinValid && !pinRes.isIndeterminate) {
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
    if (vpnRes) {
      checksExecuted.push(SecurityCheckCategory.VPN_DETECTED);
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
    if (remoteRes) {
      checksExecuted.push(SecurityCheckCategory.REMOTE_ACCESS);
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
    if (nativeRes) {
      rawResults.nativeSecurity = nativeRes;
      allFailedChecks.push(...nativeRes.failedChecks);
      if (nativeRes.isCompromised) {
        // Avoid duplicate UI sheets when root/frida/debugger checks already surfaced the same native sentinel bits
        const ROOT_MASK = 0x0020 | 0x0040 | 0x0080;
        const FRIDA_MASK = 0x0004 | 0x0008 | 0x0010;
        const DEBUG_MASK = 0x0001;
        const mask = nativeRes.threatMask ?? 0;

        const rootHandled = Boolean(rootRes?.isRootedOrJailbroken) && (mask & ROOT_MASK) !== 0;
        const fridaHandled = Boolean(fridaRes?.isFridaDetected) && (mask & FRIDA_MASK) !== 0;
        const debugHandled = Boolean(debugRes?.isDebuggerAttached) && (mask & DEBUG_MASK) !== 0;

        const unhandledNativeBits =
          mask & ~(
            (rootHandled ? ROOT_MASK : 0) |
            (fridaHandled ? FRIDA_MASK : 0) |
            (debugHandled ? DEBUG_MASK : 0)
          );

        const hasUnhandledNativeCompromise =
          mask === 0
            ? !(rootRes?.isRootedOrJailbroken || fridaRes?.isFridaDetected || debugRes?.isDebuggerAttached)
            : unhandledNativeBits !== 0;

        if (hasUnhandledNativeCompromise) {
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

    // Enforce or lift API network quarantine based on active threat presence
    if (this.config.actions.blockNetworkOnThreat !== false) {
      await this.setApiLockdown(threats.length > 0);
    } else if (this.isApiLocked) {
      await this.setApiLockdown(false);
    }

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
   * Prevents debuggers from attaching (iOS PT_DENY_ATTACH, Android PR_SET_DUMPABLE=0 in release builds)
   */
  public async denyDebuggerAttachment(): Promise<boolean> {
    if (!NativeSecurityModule) {
      return false;
    }

    // Never block debugger attachment in Metro __DEV__ sessions
    if (Boolean((globalThis as any).__DEV__)) {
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

  private bytesToBase64(bytes: Uint8Array): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i];
      const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += chars[b0 >> 2];
      out += chars[((b0 & 3) << 4) | (b1 >> 4)];
      out += i + 1 < bytes.length ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '=';
      out += i + 2 < bytes.length ? chars[b2 & 63] : '=';
    }
    return out;
  }

  private normalizePins(pins: string[]): string[] {
    const seen = new Set<string>();
    for (const raw of pins) {
      let normalized = (raw || '').trim().replace(/^sha256\//i, '').replace(/\s+/g, '');
      if (!normalized) continue;
      const hexCandidate = normalized.replace(/[:-]/g, '');
      if (/^[0-9a-fA-F]{64}$/.test(hexCandidate)) {
        const bytes = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
          bytes[i] = parseInt(hexCandidate.slice(i * 2, i * 2 + 2), 16);
        }
        normalized = this.bytesToBase64(bytes);
      }
      if (normalized && !seen.has(normalized)) {
        seen.add(normalized);
      }
    }
    return Array.from(seen);
  }

  /**
   * Verifies SSL Pinning against a domain with expected SHA-256 SPKI pins (max 3 keys per domain)
   */
  public async checkSslPinning(hostname: string, pins: string[]): Promise<SslPinningResult> {
    const uniquePins = this.normalizePins(pins);
    if (uniquePins.length > SecurityService.MAX_PINS_PER_DOMAIN) {
      return {
        isCompromised: false,
        isPinValid: false,
        threatLevel: ThreatLevel.CRITICAL,
        hostname,
        serverPins: [],
        indicators: [
          `MAX_PINS_EXCEEDED: At most ${SecurityService.MAX_PINS_PER_DOMAIN} public key pins are allowed per domain.`,
        ],
        scanStatus: 'FAILED',
        scanSuccessful: false,
        failedChecks: ['MAX_PINS_EXCEEDED'],
        isIndeterminate: true,
      };
    }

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
      return await NativeSecurityModule.checkSslPinning(hostname, uniquePins);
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
   * Enforces at most 3 public key pins per domain.
   */
  public async setupSslPinning(domainPins: Record<string, string[]>): Promise<boolean> {
    if (!NativeSecurityModule) {
      return false;
    }

    const validatedDomainPins: Record<string, string[]> = {};
    for (const [domain, pins] of Object.entries(domainPins)) {
      const cleanDomain = domain.trim().replace(/\.+$/, '').toLowerCase();
      const uniquePins = this.normalizePins(pins);
      if (uniquePins.length > SecurityService.MAX_PINS_PER_DOMAIN) {
        console.error(
          `[SecurityService] SSL Pinning setup rejected for "${domain}": at most ${SecurityService.MAX_PINS_PER_DOMAIN} public key pins are allowed per domain.`
        );
        return false;
      }
      if (cleanDomain && uniquePins.length > 0) {
        validatedDomainPins[cleanDomain] = uniquePins;
      }
    }

    if (Object.keys(validatedDomainPins).length === 0) {
      return false;
    }

    this.configuredSslDomains = validatedDomainPins;
    this.sslPinCache.clear();
    this.installJsNetworkGuard();

    try {
      return await NativeSecurityModule.setupSslPinning(validatedDomainPins);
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
    if (this.isApiLocked) {
      throw new Error(
        'SECURITY_POLICY_BLOCKED: Secure API requests are blocked while security verification is active or a threat is present.'
      );
    }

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
        const pauseInBg = this.config.actions.pauseChecksInBackground ?? true;
        if (pauseInBg && AppState?.currentState && AppState.currentState !== 'active') {
          return;
        }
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
   * Sets the current user context (e.g. mobileNumber after login) for threat reporting.
   */
  public setReportingUser(user: { mobileNumber?: string }): void {
    this.reporter.setMobileNumber(user?.mobileNumber || '');
  }

  public getReportingUser(): { mobileNumber: string } {
    return { mobileNumber: this.reporter.getMobileNumber() };
  }

  /**
   * Adds custom telemetry destination and returns an unsubscribe function.
   */
  public addReportSink(sink: ReportSink): () => void {
    return this.reporter.addSink(sink);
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
    this.isApiLocked = false;
    try {
      NativeSecurityModule?.setNetworkBlocked?.(false, null);
    } catch (_) { }
    SecurityEvents.cleanup();
  }
}

export const Security = SecurityService.getInstance();
export default Security;
