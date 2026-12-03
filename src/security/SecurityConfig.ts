/**
 * SecurityConfig.ts
 * Default configurations and profiles for the Security Detection Suite.
 */

import { SecurityConfigOptions, ThreatLevel, DeepPartial } from './SecurityTypes';

export const DEFAULT_SECURITY_CONFIG: SecurityConfigOptions = {
  enabledChecks: {
    rootJailbreak: true,
    frida: true,
    emulator: true,
    debugger: true,
    tapjacking: true,
    integrity: true,
    screenProtection: true,
    usbDebugging: true,
    developerMode: true,
    restrictWiredConnection: false,
    sslPinning: true,
    vpn: false,
    remoteAccess: true,
  },
  sslDomains: {},
  sensitivity: {
    failOnCritical: true,
    alertOnThreat: true,
    strictEmulatorCheck: false,
  },
  actions: {
    exitOnCritical: false,
    exitOnAnyThreat: false,
    killGracePeriodMs: 1500,
    autoEnableScreenProtection: false,
    autoEnableTapjackingProtection: true,
  },
  integrity: {
    expectedPackageName: undefined,
    expectedSignatureHash: undefined,
    expectedBundleId: undefined,
    expectedBundleChecksum: undefined,
    allowDebugKey: false,
    allowedInstallers: undefined,
  },
  periodicCheck: {
    enabled: true,
    intervalMs: 30000, // Every 30 seconds
  },
  stringProtection: {
    enabled: true,
    maskUrls: true,
    maskEndpoints: true,
    maskEnvSecrets: true,
  },
  reporting: {
    enabled: false,
    endpointUrl: undefined,
    apiKey: undefined,
    includeDeviceMetadata: true,
    maxThreatQueueSize: 50,
  },
};

/**
 * High Security Profile (Recommended for Financial / Healthcare applications)
 */
export const HIGH_SECURITY_PROFILE: DeepPartial<SecurityConfigOptions> = {
  enabledChecks: {
    rootJailbreak: true,
    frida: true,
    emulator: true,
    debugger: true,
    tapjacking: true,
    integrity: true,
    screenProtection: true,
    usbDebugging: true,
    developerMode: true,
    restrictWiredConnection: false,
    sslPinning: true,
    vpn: true,
    remoteAccess: true,
  },
  sslDomains: {},
  sensitivity: {
    failOnCritical: true,
    alertOnThreat: true,
    strictEmulatorCheck: true,
  },
  actions: {
    exitOnCritical: true,
    exitOnAnyThreat: false,
    killGracePeriodMs: 1000,
    autoEnableScreenProtection: true,
    autoEnableTapjackingProtection: true,
  },
  periodicCheck: {
    enabled: true,
    intervalMs: 15000,
  },
  stringProtection: {
    enabled: true,
    maskUrls: true,
    maskEndpoints: true,
    maskEnvSecrets: true,
  },
};

/**
 * Development Profile (Allows emulators, debuggers, USB debugging)
 */
export const DEV_SECURITY_PROFILE: DeepPartial<SecurityConfigOptions> = {
  enabledChecks: {
    rootJailbreak: false,
    frida: false,
    emulator: false,
    debugger: false,
    tapjacking: false,
    integrity: false,
    screenProtection: false,
    usbDebugging: false,
    developerMode: false,
    sslPinning: false,
    vpn: false,
    remoteAccess: false,
  },
  sensitivity: {
    failOnCritical: false,
    alertOnThreat: false,
    strictEmulatorCheck: false,
  },
  actions: {
    exitOnCritical: false,
    killGracePeriodMs: 0,
    autoEnableScreenProtection: false,
    autoEnableTapjackingProtection: false,
  },
  periodicCheck: {
    enabled: false,
    intervalMs: 60000,
  },
};

/**
 * Deep merges user config with default configuration
 */
export function resolveSecurityConfig(
  userConfig?: DeepPartial<SecurityConfigOptions>
): SecurityConfigOptions {
  if (!userConfig) {
    return { ...DEFAULT_SECURITY_CONFIG };
  }

  return {
    ...DEFAULT_SECURITY_CONFIG,
    ...userConfig,
    enabledChecks: {
      ...DEFAULT_SECURITY_CONFIG.enabledChecks,
      ...(userConfig.enabledChecks || {}),
    },
    sensitivity: {
      ...DEFAULT_SECURITY_CONFIG.sensitivity,
      ...(userConfig.sensitivity || {}),
    },
    actions: {
      ...DEFAULT_SECURITY_CONFIG.actions,
      ...(userConfig.actions || {}),
    },
    integrity: {
      ...DEFAULT_SECURITY_CONFIG.integrity,
      ...(userConfig.integrity || {}),
    },
    periodicCheck: {
      ...DEFAULT_SECURITY_CONFIG.periodicCheck,
      ...(userConfig.periodicCheck || {}),
    },
    reporting: {
      ...DEFAULT_SECURITY_CONFIG.reporting,
      ...(userConfig.reporting || {}),
    },
  };
}

/**
 * Maps threat level to weight for priority sorting
 */
export const THREAT_LEVEL_WEIGHT: Record<ThreatLevel, number> = {
  [ThreatLevel.NONE]: 0,
  [ThreatLevel.LOW]: 1,
  [ThreatLevel.MEDIUM]: 2,
  [ThreatLevel.HIGH]: 3,
  [ThreatLevel.CRITICAL]: 4,
};

