/**
 * SecurityReporter.ts
 * Telemetry and incident reporting pipeline for detected security threats.
 */

import { Platform } from 'react-native';
import {
  SecurityThreat,
  SecurityDetectionSummary,
  SecurityConfigOptions,
} from './SecurityTypes';

export interface TelemetryReportPayload {
  reportId: string;
  timestamp: number;
  platform: string;
  osVersion: string | number;
  appVersion?: string;
  threats: SecurityThreat[];
  summary: {
    isSecure: boolean;
    highestThreatLevel: string;
    totalThreats: number;
  };
  metadata?: Record<string, any>;
}

export type ReportSink = (payload: TelemetryReportPayload) => Promise<boolean> | boolean;

export class SecurityReporter {
  private config: SecurityConfigOptions['reporting'];
  private threatQueue: SecurityThreat[] = [];
  private reportedThreatSignatures: Set<string> = new Set();
  private customSinks: ReportSink[] = [];
  private isFlushing: boolean = false;

  constructor(reportingConfig: SecurityConfigOptions['reporting']) {
    this.config = reportingConfig;
  }

  public updateConfig(newConfig: SecurityConfigOptions['reporting']): void {
    this.config = newConfig;
  }

  public addSink(sink: ReportSink): void {
    this.customSinks.push(sink);
  }

  /**
   * Generates a unique threat fingerprint for deduplication
   */
  private getThreatSignature(threat: SecurityThreat): string {
    return `${threat.category}_${threat.name}_${threat.threatLevel}_${threat.indicators.join('|')}`;
  }

  /**
   * Records a threat and triggers report if necessary
   */
  public async reportThreat(threat: SecurityThreat): Promise<void> {
    const signature = this.getThreatSignature(threat);

    // Prevent immediate duplicates within memory lifecycle
    if (this.reportedThreatSignatures.has(signature)) {
      return;
    }

    this.reportedThreatSignatures.add(signature);
    this.threatQueue.push(threat);

    if (this.threatQueue.length > this.config.maxThreatQueueSize) {
      this.threatQueue.shift(); // Evict oldest
    }

    if (this.config.enabled) {
      await this.flush();
    }
  }

  /**
   * Reports a full scan summary
   */
  public async reportScanSummary(summary: SecurityDetectionSummary): Promise<void> {
    if (!this.config.enabled && this.customSinks.length === 0) {
      return;
    }

    const payload: TelemetryReportPayload = {
      reportId: `SEC_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`,
      timestamp: summary.timestamp,
      platform: summary.platform,
      osVersion: Platform.Version,
      threats: summary.threats,
      summary: {
        isSecure: summary.isSecure,
        highestThreatLevel: summary.highestThreatLevel,
        totalThreats: summary.threats.length,
      },
      metadata: {
        checksExecuted: summary.checksExecuted,
      },
    };

    await this.dispatchPayload(payload);
  }

  /**
   * Flushes current queued threats
   */
  public async flush(): Promise<void> {
    if (this.isFlushing || this.threatQueue.length === 0) {
      return;
    }

    this.isFlushing = true;
    const batch = [...this.threatQueue];
    this.threatQueue = [];

    const payload: TelemetryReportPayload = {
      reportId: `SEC_BATCH_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`,
      timestamp: Date.now(),
      platform: Platform.OS,
      osVersion: Platform.Version,
      threats: batch,
      summary: {
        isSecure: batch.length === 0,
        highestThreatLevel: batch.reduce((acc, curr) => curr.threatLevel, 'NONE'),
        totalThreats: batch.length,
      },
    };

    try {
      await this.dispatchPayload(payload);
    } catch (error) {
      console.error('[SecurityReporter] Failed to dispatch security telemetry:', error);
      // Re-queue failed batch up to max limit
      this.threatQueue = [...batch, ...this.threatQueue].slice(0, this.config.maxThreatQueueSize);
    } finally {
      this.isFlushing = false;
    }
  }

  private async dispatchPayload(payload: TelemetryReportPayload): Promise<void> {
    // 1. Dispatch to remote endpoint if configured
    if (this.config.enabled && this.config.endpointUrl) {
      try {
        await fetch(this.config.endpointUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(this.config.apiKey ? { 'X-Security-Api-Key': this.config.apiKey } : {}),
          },
          body: JSON.stringify(payload),
        });
      } catch (networkError) {
        console.warn('[SecurityReporter] Remote endpoint unreachable:', networkError);
      }
    }

    // 2. Dispatch to custom sinks (e.g., SIEM, Sentry, Datadog)
    for (const sink of this.customSinks) {
      try {
        await sink(payload);
      } catch (sinkError) {
        console.error('[SecurityReporter] Custom sink error:', sinkError);
      }
    }
  }

  public clearDeduplicationCache(): void {
    this.reportedThreatSignatures.clear();
  }
}

