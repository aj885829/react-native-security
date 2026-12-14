/**
 * Tests for Security Configuration
 */

import {
  DEFAULT_SECURITY_CONFIG,
  HIGH_SECURITY_PROFILE,
  DEV_SECURITY_PROFILE,
  resolveSecurityConfig,
} from '../security/SecurityConfig';
import { ThreatLevel } from '../security/SecurityTypes';

describe('Security Configuration', () => {
  describe('Default Config', () => {
    test('should have all required default settings', () => {
      expect(DEFAULT_SECURITY_CONFIG.enabledChecks).toBeDefined();
      expect(DEFAULT_SECURITY_CONFIG.sensitivity).toBeDefined();
      expect(DEFAULT_SECURITY_CONFIG.actions).toBeDefined();
      expect(DEFAULT_SECURITY_CONFIG.periodicCheck).toBeDefined();
      expect(DEFAULT_SECURITY_CONFIG.reporting).toBeDefined();
      expect(DEFAULT_SECURITY_CONFIG.timeouts).toBeDefined();
    });

    test('should have reasonable timeout defaults', () => {
      expect(DEFAULT_SECURITY_CONFIG.timeouts.sslPinningCheckMs).toBe(8000);
      expect(DEFAULT_SECURITY_CONFIG.timeouts.networkCallMs).toBe(5000);
    });

    test('should enable core security checks by default', () => {
      expect(DEFAULT_SECURITY_CONFIG.enabledChecks.rootJailbreak).toBe(true);
      expect(DEFAULT_SECURITY_CONFIG.enabledChecks.frida).toBe(true);
      expect(DEFAULT_SECURITY_CONFIG.enabledChecks.debugger).toBe(true);
      expect(DEFAULT_SECURITY_CONFIG.enabledChecks.sslPinning).toBe(true);
      expect(DEFAULT_SECURITY_CONFIG.enabledChecks.integrity).toBe(true);
    });
  });

  describe('High Security Profile', () => {
    test('should enable strict security measures', () => {
      expect(HIGH_SECURITY_PROFILE.actions?.exitOnCritical).toBe(true);
      expect(HIGH_SECURITY_PROFILE.actions?.autoBlockDebuggerAttachment).toBe(true);
      expect(HIGH_SECURITY_PROFILE.sensitivity?.strictEmulatorCheck).toBe(true);
    });

    test('should have aggressive periodic checking', () => {
      expect(HIGH_SECURITY_PROFILE.periodicCheck?.intervalMs).toBe(15000);
      expect(HIGH_SECURITY_PROFILE.periodicCheck?.enabled).toBe(true);
    });
  });

  describe('Development Profile', () => {
    test('should disable most security checks for development', () => {
      expect(DEV_SECURITY_PROFILE.enabledChecks?.rootJailbreak).toBe(false);
      expect(DEV_SECURITY_PROFILE.enabledChecks?.debugger).toBe(false);
      expect(DEV_SECURITY_PROFILE.enabledChecks?.emulator).toBe(false);
    });

    test('should disable exit on threat for development', () => {
      expect(DEV_SECURITY_PROFILE.actions?.exitOnCritical).toBe(false);
    });
  });

  describe('Config Resolution', () => {
    test('should merge user config with defaults', () => {
      const userConfig = {
        actions: {
          exitOnCritical: true,
        },
        sensitivity: {
          alertOnThreat: false,
        },
      };

      const resolved = resolveSecurityConfig(userConfig);

      expect(resolved.actions.exitOnCritical).toBe(true);
      expect(resolved.sensitivity.alertOnThreat).toBe(false);
      // Check that other defaults are preserved
      expect(resolved.enabledChecks.rootJailbreak).toBe(
        DEFAULT_SECURITY_CONFIG.enabledChecks.rootJailbreak
      );
    });

    test('should provide defaults when no config given', () => {
      const resolved = resolveSecurityConfig();

      expect(resolved).toEqual(DEFAULT_SECURITY_CONFIG);
    });

    test('should deep merge nested objects', () => {
      const userConfig = {
        enabledChecks: {
          rootJailbreak: false,
        },
        actions: {
          exitOnCritical: true,
          autoEnableScreenProtection: false,
        },
      };

      const resolved = resolveSecurityConfig(userConfig);

      expect(resolved.enabledChecks.rootJailbreak).toBe(false);
      expect(resolved.enabledChecks.frida).toBe(DEFAULT_SECURITY_CONFIG.enabledChecks.frida);
      expect(resolved.actions.exitOnCritical).toBe(true);
      expect(resolved.actions.autoEnableScreenProtection).toBe(false);
      expect(resolved.actions.exitOnAnyThreat).toBe(DEFAULT_SECURITY_CONFIG.actions.exitOnAnyThreat);
    });

    test('should include timeout config in resolved config', () => {
      const userConfig = {
        timeouts: {
          sslPinningCheckMs: 10000,
        },
      };

      const resolved = resolveSecurityConfig(userConfig);

      expect(resolved.timeouts.sslPinningCheckMs).toBe(10000);
      expect(resolved.timeouts.networkCallMs).toBe(DEFAULT_SECURITY_CONFIG.timeouts.networkCallMs);
    });

    test('should validate timeout values are positive', () => {
      const resolved = resolveSecurityConfig();

      expect(resolved.timeouts.sslPinningCheckMs).toBeGreaterThan(0);
      expect(resolved.timeouts.networkCallMs).toBeGreaterThan(0);
    });
  });

  describe('Config Immutability', () => {
    test('should not mutate default config when user config applied', () => {
      const originalRootCheck =
        DEFAULT_SECURITY_CONFIG.enabledChecks.rootJailbreak;

      resolveSecurityConfig({
        enabledChecks: {
          rootJailbreak: false,
        },
      });

      expect(DEFAULT_SECURITY_CONFIG.enabledChecks.rootJailbreak).toBe(
        originalRootCheck
      );
    });
  });
});
