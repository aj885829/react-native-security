/**
 * SecurityTypes.ts
 * Type definitions for React Native Security Detection Suite.
 */

export enum ThreatLevel {
  NONE = 'NONE',
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export enum SecurityCheckCategory {
  ROOT_JAILBREAK = 'ROOT_JAILBREAK',
  FRIDA_HOOKING = 'FRIDA_HOOKING',
  EMULATOR = 'EMULATOR',
  DEBUGGER = 'DEBUGGER',
  INTEGRITY = 'INTEGRITY',
  SCREEN_CAPTURE = 'SCREEN_CAPTURE',
  USB_DEBUGGING = 'USB_DEBUGGING',
  DEVELOPER_MODE = 'DEVELOPER_MODE',
  SSL_PINNING = 'SSL_PINNING',
  VPN_DETECTED = 'VPN_DETECTED',
  REMOTE_ACCESS = 'REMOTE_ACCESS',
}

export type ScanStatus = 'SUCCESS' | 'PARTIAL' | 'FAILED';

export interface ScanMetadata {
  scanStatus: ScanStatus;
  scanSuccessful: boolean;
  failedChecks: string[];
  isIndeterminate: boolean;
  timestamp: number;
}

export interface SecurityThreat {
  id: string;
  category: SecurityCheckCategory;
  name: string;
  threatLevel: ThreatLevel;
  details: string;
  indicators: string[];
  timestamp: number;
}

export interface NativeCheckResult {
  /**
   * Category 1: Device Compromise
   * Confirmed tampering of OS security boundaries (root binary, Frida memory injection, ptrace tracer, APK tampering).
   * @deprecated Use `threatLevel` instead (more precise: CRITICAL, HIGH, MEDIUM, LOW, NONE). Removal planned for v2.0.
   */
  isCompromised: boolean;

  /**
   * Category 2: Environment Risk
   * Virtualized, emulated, or cloned execution environment.
   */
  isEnvironmentRisk?: boolean;

  /**
   * Category 3: Runtime Interaction Risk
   * Active screen sharing/recording, or active ADB USB debugging.
   */
  isRuntimeRisk?: boolean;

  /**
   * Category 4: Network Risk
   * Active VPN tunnel, network proxy, or SSL certificate pin mismatch.
   */
  isNetworkRisk?: boolean;

  /**
   * Overall threat classification for policy enforcement.
   */
  threatLevel: ThreatLevel;

  /**
   * Diagnostic indicators discovered during the check.
   */
  indicators: string[];

  /**
   * Category 5: Scan Health
   * - SUCCESS: All essential checks completed cleanly.
   * - PARTIAL: Essential checks completed, but secondary checks failed.
   * - FAILED: One or more essential checks failed (e.g. /proc unreadable, permission denied).
   */
  scanStatus: ScanStatus;
  scanSuccessful: boolean;
  failedChecks: string[];
  isIndeterminate: boolean;

  metadata?: Record<string, any>;
}

export interface RootJailbreakResult extends NativeCheckResult {
  isRootedOrJailbroken: boolean;
}

export interface FridaDetectionResult extends NativeCheckResult {
  isFridaDetected: boolean;
  portDetected?: boolean;
  memoryFound?: boolean;
  dylibFound?: boolean;
}

export interface EmulatorDetectionResult extends NativeCheckResult {
  isEmulator: boolean;
  confidenceScore: number;
  hardwareFingerprint?: string;
}

export interface DebuggerDetectionResult extends NativeCheckResult {
  isDebuggerAttached: boolean;
  isWaitingForDebugger?: boolean;
}

export type DetectionSignalState = 'ENABLED' | 'DISABLED' | 'UNKNOWN';
export type DetectionConfidence = 'high' | 'partial' | 'unknown';

export interface UsbDetectionResult extends NativeCheckResult {
  isUsbDebuggingEnabled: boolean;
  isWirelessDebuggingEnabled?: boolean;
  isUsbConnected: boolean;
  isDeveloperOptionsEnabled: boolean;
  isDebugEnvironmentDetected?: boolean;
  developerOptionsState?: DetectionSignalState;
  usbDebuggingState?: DetectionSignalState;
  wirelessDebuggingState?: DetectionSignalState;
  detectionConfidence?: DetectionConfidence;
  lastCheckedAt?: number;
}

export interface SslPinningResult extends NativeCheckResult {
  isPinValid: boolean;
  hostname: string;
  matchedPin?: string;
  serverPins: string[];
}

export interface VpnCheckResult extends NativeCheckResult {
  isVpnActive: boolean;
  vpnInterface?: string;
  isProxyActive?: boolean;
  isCorporateWifi?: boolean;
  isCaptivePortal?: boolean;
  isSecureConnectionBlocked?: boolean;
}

export interface RemoteAccessResult extends NativeCheckResult {
  isRemoteAccessDetected: boolean;
  isScreenSharing: boolean;
  activePackages: string[];
}

export interface NativeSecurityResult extends NativeCheckResult {
  threatMask: number;
}

/**
 * Options for secureFetch request.
 * Note: secureFetch is implemented natively on Android via OkHttp.
 * On iOS, secureFetch fails closed (throws SECURE_FETCH_UNAVAILABLE).
 */
export interface SecureFetchOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD';
  headers?: Record<string, string>;
  body?: string;
}

/**
 * Result of a secureFetch request.
 */
export interface SecureFetchResponse {
  statusCode: number;
  data: string;
  isSecure: boolean;
  headers?: Record<string, string>;
}

export interface IntegrityCheckResult extends NativeCheckResult {
  isValid: boolean;
  signatureHash?: string;
  installerPackage?: string;
  bundleIdentifier?: string;
  bundleChecksum?: string;
  isDebugSigned?: boolean;
  violations: string[];
}

export interface ScreenProtectionResult {
  isProtected: boolean;
  isRecording: boolean;
  isMirrored?: boolean;
}

export interface SecurityDetectionSummary {
  timestamp: number;

  /**
   * Overall device security verdict:
   * - true: All executed scans completed successfully and no confirmed compromise or critical threats were found.
   * - false: Active compromise or critical threat detected, or scan status is indeterminate.
   */
  isSecure: boolean;

  /**
   * True if essential scan vectors failed to complete, meaning the security status is indeterminate
   * and cannot be guaranteed clean. Does NOT imply a confirmed attack.
   */
  isIndeterminate: boolean;

  scanStatus: ScanStatus;
  failedChecks: string[];
  highestThreatLevel: ThreatLevel;
  threats: SecurityThreat[];
  platform: 'android' | 'ios' | 'unknown';
  checksExecuted: SecurityCheckCategory[];
  rawResults: {
    rootJailbreak?: RootJailbreakResult;
    frida?: FridaDetectionResult;
    emulator?: EmulatorDetectionResult;
    debugger?: DebuggerDetectionResult;
    integrity?: IntegrityCheckResult;
    screenProtection?: ScreenProtectionResult;
    usb?: UsbDetectionResult;
    sslPinning?: SslPinningResult;
    vpn?: VpnCheckResult;
    remoteAccess?: RemoteAccessResult;
    nativeSecurity?: NativeSecurityResult;
  };
}

export interface IntegrityExpectations {
  expectedPackageName?: string;
  expectedSignatureHash?: string;
  expectedBundleId?: string;
  expectedBundleChecksum?: string;
  allowDebugKey?: boolean;
  allowedInstallers?: string[];
}

/**
 * Recursively marks all properties of type T as optional.
 * Allows consumers to pass partial nested configuration trees
 * without satisfying every deep nested property.
 */
export type DeepPartial<T> = {
  [P in keyof T]?: T[P] extends (infer U)[]
  ? DeepPartial<U>[]
  : T[P] extends readonly (infer U)[]
  ? readonly DeepPartial<U>[]
  : T[P] extends Function
  ? T[P]
  : T[P] extends object
  ? DeepPartial<T[P]>
  : T[P];
};

export type PartialSecurityConfigOptions = DeepPartial<SecurityConfigOptions>;

export interface SecurityConfigOptions {
  enabledChecks: {
    rootJailbreak: boolean;
    frida: boolean;
    emulator: boolean;
    debugger: boolean;
    integrity: boolean;
    screenProtection: boolean;
    usbDebugging: boolean;
    developerMode?: boolean;
    restrictWiredConnection?: boolean;
    sslPinning: boolean;
    vpn: boolean;
    remoteAccess: boolean;
  };
  sensitivity: {
    failOnCritical: boolean;
    alertOnThreat: boolean;
    strictEmulatorCheck: boolean;
  };
  actions: {
    exitOnCritical: boolean;
    exitOnAnyThreat?: boolean;
    killGracePeriodMs: number;
    autoEnableScreenProtection: boolean;
    autoEnableTapjackingProtection: boolean;
    autoBlockDebuggerAttachment?: boolean;
    blockNetworkOnThreat?: boolean;
    quarantineChildrenOnBlock?: boolean;
    pauseChecksInBackground?: boolean;
  };
  integrity: IntegrityExpectations;
  sslDomains?: Record<string, string[]>;
  periodicCheck: {
    enabled: boolean;
    intervalMs: number;
  };
  stringProtection?: {
    enabled?: boolean;
    maskUrls?: boolean;
    maskEndpoints?: boolean;
    maskEnvSecrets?: boolean;
  };
  reporting: {
    enabled: boolean;
    endpointUrl?: string;
    apiKey?: string;
    includeDeviceMetadata: boolean;
    maxThreatQueueSize: number;
  };
  timeouts: {
    sslPinningCheckMs: number;
    networkCallMs: number;
  };
}

export type SecurityThreatListener = (threat: SecurityThreat) => void;
export type SecurityScanCompletedListener = (summary: SecurityDetectionSummary) => void;
export type ScreenCaptureListener = (isCaptured: boolean) => void;
