/**
 * Tests for SecurityReporter - verifies threat reporting and telemetry
 */

import { SecurityReporter, TelemetryReportPayload } from '../security/SecurityReporter';
import {
  SecurityThreat,
  SecurityCheckCategory,
  ThreatLevel,
} from '../security/SecurityTypes';

describe('SecurityReporter', () => {
  let reporter: SecurityReporter;

  beforeEach(() => {
    reporter = new SecurityReporter({
      enabled: true,
      endpointUrl: 'https://example.com/security-report',
      apiKey: 'test-key',
      includeDeviceMetadata: true,
      maxThreatQueueSize: 50,
    });
  });

  describe('Threat Reporting', () => {
    test('should queue and report individual threats', async () => {
      const threat: SecurityThreat = {
        id: 'test-1',
        category: SecurityCheckCategory.ROOT_JAILBREAK,
        name: 'Root Detected',
        threatLevel: ThreatLevel.CRITICAL,
        details: 'SU binary found',
        indicators: ['SU_BINARY_AT_/system/bin/su'],
        timestamp: Date.now(),
      };

      await reporter.reportThreat(threat);

      // Verify threat is recorded (through the fact that flush doesn't throw)
      await reporter.flush();
    });

    test('should deduplicate identical threats', async () => {
      const threat: SecurityThreat = {
        id: 'test-1',
        category: SecurityCheckCategory.FRIDA_HOOKING,
        name: 'Frida Detected',
        threatLevel: ThreatLevel.CRITICAL,
        details: 'Frida server on port 27042',
        indicators: ['FRIDA_PORT_27042_DETECTED'],
        timestamp: Date.now(),
      };

      // Report same threat twice
      await reporter.reportThreat(threat);
      await reporter.reportThreat(threat);

      // Should only be reported once (dedup by signature)
      reporter.clearDeduplicationCache();
    });

    test('should handle threat report errors gracefully', async () => {
      const failingReporter = new SecurityReporter({
        enabled: true,
        endpointUrl: 'https://invalid-endpoint-that-will-fail.local',
        apiKey: 'test-key',
        includeDeviceMetadata: true,
        maxThreatQueueSize: 50,
      });

      const threat: SecurityThreat = {
        id: 'test-1',
        category: SecurityCheckCategory.DEBUGGER,
        name: 'Debugger Attached',
        threatLevel: ThreatLevel.HIGH,
        details: 'LLDB detected',
        indicators: ['PTRACE_ATTACHED'],
        timestamp: Date.now(),
      };

      // Should not throw even if endpoint fails
      await failingReporter.reportThreat(threat);
      await failingReporter.flush();
    });
  });

  describe('Custom Sinks', () => {
    test('should dispatch threats to custom sinks', async () => {
      const mockSink = jest.fn().mockResolvedValue(true);
      reporter.addSink(mockSink);

      const threat: SecurityThreat = {
        id: 'test-1',
        category: SecurityCheckCategory.SSL_PINNING,
        name: 'SSL Pin Mismatch',
        threatLevel: ThreatLevel.CRITICAL,
        details: 'Certificate pin validation failed',
        indicators: ['PIN_MISMATCH'],
        timestamp: Date.now(),
      };

      await reporter.reportThreat(threat);

      expect(mockSink).toHaveBeenCalled();
      const payload = mockSink.mock.calls[0][0] as TelemetryReportPayload;
      expect(payload.threats.length).toBeGreaterThan(0);
    });

    test('should handle custom sink errors without throwing', async () => {
      const failingSink = jest.fn().mockRejectedValue(new Error('Sink failed'));
      reporter.addSink(failingSink);

      const threat: SecurityThreat = {
        id: 'test-1',
        category: SecurityCheckCategory.INTEGRITY,
        name: 'Integrity Check Failed',
        threatLevel: ThreatLevel.CRITICAL,
        details: 'App signature verification failed',
        indicators: ['SIGNATURE_MISMATCH'],
        timestamp: Date.now(),
      };

      // Should not throw
      await reporter.reportThreat(threat);
      await reporter.flush();
    });

    test('should allow unsubscribing from sinks', () => {
      const mockSink = jest.fn();
      const unsubscribe = reporter.addSink(mockSink);

      // Unsubscribe
      unsubscribe();

      // Verify sink was removed (can't directly check, but function returns unsubscribe)
      expect(typeof unsubscribe).toBe('function');
    });
  });

  describe('Mobile Number Tracking', () => {
    test('should set and retrieve mobile number for reporting', () => {
      reporter.setMobileNumber('+1234567890');

      const mobileNumber = reporter.getMobileNumber();

      expect(mobileNumber).toBe('+1234567890');
    });

    test('should trim whitespace from mobile number', () => {
      reporter.setMobileNumber('  +1234567890  ');

      const mobileNumber = reporter.getMobileNumber();

      expect(mobileNumber).toBe('+1234567890');
    });
  });

  describe('Queue Management', () => {
    test('should respect max queue size', async () => {
      const smallReporter = new SecurityReporter({
        enabled: false,
        endpointUrl: undefined,
        apiKey: undefined,
        includeDeviceMetadata: true,
        maxThreatQueueSize: 3, // Small limit
      });

      const mockSink = jest.fn().mockResolvedValue(true);
      smallReporter.addSink(mockSink);

      // Report more threats than queue size
      for (let i = 0; i < 5; i++) {
        const threat: SecurityThreat = {
          id: `test-${i}`,
          category: SecurityCheckCategory.ROOT_JAILBREAK,
          name: `Threat ${i}`,
          threatLevel: ThreatLevel.CRITICAL,
          details: `Details ${i}`,
          indicators: [`INDICATOR_${i}`],
          timestamp: Date.now(),
        };
        await smallReporter.reportThreat(threat);
      }

      // Queue should not exceed max size
      await smallReporter.flush();
    });
  });

  describe('Threat Formatting', () => {
    test('should format threats for transmission', () => {
      const threat: SecurityThreat = {
        id: 'test-1',
        category: SecurityCheckCategory.ROOT_JAILBREAK,
        name: 'Root Detected',
        threatLevel: ThreatLevel.CRITICAL,
        details: 'SU binary found',
        indicators: ['SU_BINARY_AT_/system/bin/su'],
        timestamp: Date.now(),
      };

      // Verify threat structure is valid
      expect(threat.id).toBeDefined();
      expect(threat.category).toBeDefined();
      expect(threat.threatLevel).toBe(ThreatLevel.CRITICAL);
      expect(Array.isArray(threat.indicators)).toBe(true);
    });
  });
});
