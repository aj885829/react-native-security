#!/usr/bin/env node

/**
 * preuninstall.js - react-native-security-shield
 * Automatically removes auto-added configuration, Babel plugin, and ProGuard block.
 */

const { findProjectRoot, removeIntegration } = require('./integrator');

try {
  const projectRoot = findProjectRoot();
  if (projectRoot) {
    const removed = removeIntegration(projectRoot);
    if (removed.length > 0) {
      console.log('\x1b[33m%s\x1b[0m', `🛡️  [react-native-security-shield] Cleaned: ${removed.join(', ')}`);
    }
  }
} catch (_) {
  // Fail silently so uninstall is never blocked
}
