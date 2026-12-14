/**
 * Integration tests for SecurityService
 * Verifies all security checks work correctly and threats are properly detected
 */

import { Security, SecurityService, ThreatLevel, SecurityCheckCategory } from '../security/SecurityService';
import { DEFAULT_SECURITY_CONFIG } from '../security/SecurityConfig';
import { NativeModules, Platform } from 'react-native';

describe('SecurityService Integration Tests', () => {
  let securityService: SecurityService;

  beforeEach(() => {
    jest.clearAllMocks();
    securityService = new SecurityService();
  });

  describe('Root / Jailbreak Detection', () => {
    test('should detect rooted/jailbroken device', async () => {
      const mockResult = {
        isCompromised: true,
        isRootedOrJailbroken: true,
        threatLevel: ThreatLevel.CRITICAL,
        indicators: ['SU_BINARY_AT_/system/bin/su'],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkJailbreak.mockResolvedValue(mockResult);

      const result = await securityService.checkRootOrJailbreak();

      expect(result.isRootedOrJailbroken).toBe(true);
      expect(result.threatLevel).toBe(ThreatLevel.CRITICAL);
      expect(result.indicators.length).toBeGreaterThan(0);
    });

    test('should report clean device when not rooted', async () => {
      const mockResult = {
        isCompromised: false,
        isRootedOrJailbroken: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkJailbreak.mockResolvedValue(mockResult);

      const result = await securityService.checkRootOrJailbreak();

      expect(result.isRootedOrJailbroken).toBe(false);
      expect(result.threatLevel).toBe(ThreatLevel.NONE);
    });
  });

  describe('Frida Detection', () => {
    test('should detect Frida instrumentation', async () => {
      const mockResult = {
        isCompromised: true,
        isFridaDetected: true,
        threatLevel: ThreatLevel.CRITICAL,
        indicators: ['FRIDA_PORT_27042_DETECTED', 'FRIDA_DYLIB_HOOK'],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkFrida.mockResolvedValue(mockResult);

      const result = await securityService.checkFrida();

      expect(result.isFridaDetected).toBe(true);
      expect(result.threatLevel).toBe(ThreatLevel.CRITICAL);
      expect(result.indicators).toContain('FRIDA_PORT_27042_DETECTED');
    });

    test('should confirm clean when Frida not detected', async () => {
      const mockResult = {
        isCompromised: false,
        isFridaDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkFrida.mockResolvedValue(mockResult);

      const result = await securityService.checkFrida();

      expect(result.isFridaDetected).toBe(false);
      expect(result.threatLevel).toBe(ThreatLevel.NONE);
    });
  });

  describe('Debugger Detection', () => {
    test('should detect attached debugger', async () => {
      const mockResult = {
        isCompromised: true,
        isDebuggerAttached: true,
        threatLevel: ThreatLevel.HIGH,
        indicators: ['PTRACE_ATTACHED', 'TRACERPID_DETECTED'],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkDebugger.mockResolvedValue(mockResult);

      const result = await securityService.checkDebugger();

      expect(result.isDebuggerAttached).toBe(true);
      expect(result.threatLevel).toBe(ThreatLevel.HIGH);
    });

    test('should report no debugger when clean', async () => {
      const mockResult = {
        isCompromised: false,
        isDebuggerAttached: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkDebugger.mockResolvedValue(mockResult);

      const result = await securityService.checkDebugger();

      expect(result.isDebuggerAttached).toBe(false);
      expect(result.threatLevel).toBe(ThreatLevel.NONE);
    });
  });

  describe('SSL Pinning with Timeout Protection', () => {
    test('should verify valid SSL pin', async () => {
      const mockResult = {
        isCompromised: false,
        isPinValid: true,
        threatLevel: ThreatLevel.NONE,
        hostname: 'api.example.com',
        serverPins: ['sha256/ABC123...'],
        matchedPin: 'sha256/ABC123...',
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkSslPinning.mockResolvedValue(mockResult);

      const result = await securityService.checkSslPinning('api.example.com', [
        'sha256/ABC123...',
      ]);

      expect(result.isPinValid).toBe(true);
      expect(result.threatLevel).toBe(ThreatLevel.NONE);
    });

    test('should detect SSL pin mismatch (MITM)', async () => {
      const mockResult = {
        isCompromised: true,
        isPinValid: false,
        threatLevel: ThreatLevel.CRITICAL,
        hostname: 'api.example.com',
        serverPins: ['sha256/DIFFERENT...'],
        matchedPin: null,
        indicators: ['PIN_MISMATCH', 'POSSIBLE_MITM_DETECTED'],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkSslPinning.mockResolvedValue(mockResult);

      const result = await securityService.checkSslPinning('api.example.com', [
        'sha256/ABC123...',
      ]);

      expect(result.isPinValid).toBe(false);
      expect(result.threatLevel).toBe(ThreatLevel.CRITICAL);
      expect(result.indicators).toContain('POSSIBLE_MITM_DETECTED');
    });

    test('should handle SSL pinning timeout gracefully', async () => {
      // Mock a slow/hanging promise
      NativeModules.SecurityModule.checkSslPinning.mockImplementation(
        () =>
          new Promise((resolve) => {
            setTimeout(() => {
              resolve({
                isPinValid: false,
                threatLevel: ThreatLevel.NONE,
              });
            }, 15000); // Longer than timeout
          })
      );

      const startTime = Date.now();
      const result = await securityService.checkSslPinning('api.example.com', [
        'sha256/ABC123...',
      ]);
      const elapsed = Date.now() - startTime;

      // Should timeout before 15 seconds (default is 8s)
      expect(elapsed).toBeLessThan(10000);
      expect(result.isIndeterminate).toBe(true);
    });
  });

  describe('Threat Aggregation', () => {
    test('should aggregate multiple critical threats as CRITICAL', async () => {
      NativeModules.SecurityModule.checkJailbreak.mockResolvedValue({
        isCompromised: true,
        isRootedOrJailbroken: true,
        threatLevel: ThreatLevel.CRITICAL,
        indicators: ['ROOT_DETECTED'],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkFrida.mockResolvedValue({
        isCompromised: true,
        isFridaDetected: true,
        threatLevel: ThreatLevel.CRITICAL,
        indicators: ['FRIDA_DETECTED'],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkDebugger.mockResolvedValue({
        isCompromised: false,
        isDebuggerAttached: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkIntegrity.mockResolvedValue({
        isCompromised: false,
        isValid: true,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkEmulator.mockResolvedValue({
        isCompromised: false,
        isEmulator: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkUsbDebugging.mockResolvedValue({
        isCompromised: false,
        isUsbDebuggingEnabled: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkRemoteAccess.mockResolvedValue({
        isCompromised: false,
        isRemoteAccessDetected: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      NativeModules.SecurityModule.checkNativeSecurity.mockResolvedValue({
        isCompromised: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      });

      const summary = await securityService.runAllChecks();

      expect(summary.isSecure).toBe(false);
      expect(summary.highestThreatLevel).toBe(ThreatLevel.CRITICAL);
      expect(summary.threats.length).toBeGreaterThanOrEqual(2);
      expect(summary.threats.some((t) => t.name.includes('Root'))).toBe(true);
      expect(summary.threats.some((t) => t.name.includes('Frida'))).toBe(true);
    });

    test('should report isSecure=true when all checks pass', async () => {
      const cleanResult = {
        isCompromised: false,
        threatLevel: ThreatLevel.NONE,
        indicators: [],
        scanStatus: 'SUCCESS',
        scanSuccessful: true,
        failedChecks: [],
        isIndeterminate: false,
      };

      NativeModules.SecurityModule.checkJailbreak.mockResolvedValue({
        ...cleanResult,
        isRootedOrJailbroken: false,
      });
      NativeModules.SecurityModule.checkFrida.mockResolvedValue({
        ...cleanResult,
        isFridaDetected: false,
      });
      NativeModules.SecurityModule.checkDebugger.mockResolvedValue({
        ...cleanResult,
        isDebuggerAttached: false,
      });
      NativeModules.SecurityModule.checkIntegrity.mockResolvedValue({
        ...cleanResult,
        isValid: true,
      });
      NativeModules.SecurityModule.checkEmulator.mockResolvedValue({
        ...cleanResult,
        isEmulator: false,
      });
      NativeModules.SecurityModule.checkUsbDebugging.mockResolvedValue({
        ...cleanResult,
        isUsbDebuggingEnabled: false,
      });
      NativeModules.SecurityModule.checkRemoteAccess.mockResolvedValue({
        ...cleanResult,
        isRemoteAccessDetected: false,
      });
      NativeModules.SecurityModule.checkNativeSecurity.mockResolvedValue({
        ...cleanResult,
      });

      const summary = await securityService.runAllChecks();

      expect(summary.isSecure).toBe(true);
      expect(summary.highestThreatLevel).toBe(ThreatLevel.NONE);
      expect(summary.threats.length).toBe(0);
    });
  });

  describe('Config Merging', () => {
    test('should merge custom config with defaults', () => {
      const customConfig = {
        actions: {
          exitOnCritical: true,
        },
        sensitivity: {
          strictEmulatorCheck: true,
        },
      };

      const service = new SecurityService(customConfig);

      // @ts-ignore - accessing private config for testing
      expect(service.config.actions.exitOnCritical).toBe(true);
      // @ts-ignore
      expect(service.config.sensitivity.strictEmulatorCheck).toBe(true);
      // @ts-ignore
      expect(service.config.enabledChecks.rootJailbreak).toBe(
        DEFAULT_SECURITY_CONFIG.enabledChecks.rootJailbreak
      );
    });
  });

  describe('Error Handling', () => {
    test('should handle native module errors gracefully', async () => {
      NativeModules.SecurityModule.checkJailbreak.mockRejectedValue(
        new Error('Native module error')
      );

      const result = await securityService.checkRootOrJailbreak();

      expect(result.isRootedOrJailbroken).toBe(false);
      expect(result.threatLevel).toBe(ThreatLevel.NONE);
      expect(result.indicators).toContain(expect.stringContaining('NATIVE_CHECK_ERROR'));
    });
  });
});
