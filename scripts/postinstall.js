#!/usr/bin/env node

/**
 * postinstall.js - react-native-security-shield
 * Zero-manual integration: creates/syncs security.config.json, wires Babel URL obfuscation,
 * enables Android R8 obfuscation, and includes hardened ProGuard rules automatically.
 */

const { findProjectRoot, integrateProject } = require('./integrator');

function formatStatus(label, status, detail) {
  const badge =
    status === 'already_present'
      ? '[OK - Already Added]'
      : status === 'created' || status === 'added' || status === 'updated'
        ? `[AUTO-ADDED: ${status}]`
        : `[CHECK: ${status}]`;
  return `   • ${label}: ${badge}${detail ? ` (${detail})` : ''}`;
}

function runPostinstall() {
  try {
    const projectRoot = findProjectRoot();
    if (!projectRoot) {
      return;
    }

    const res = integrateProject(projectRoot, { dryRun: false });
    console.log('\x1b[36m%s\x1b[0m', '🛡️  [react-native-security-shield] Auto-integration summary:');
    console.log(formatStatus('security.config.json', res.config.status));
    console.log(formatStatus('Babel URL Obfuscation', res.babel.status));
    if (res.appEntry.found) {
      console.log(`   • App Root Integration: [OK - Already Added] (${res.appEntry.file})`);
    } else {
      console.log('   • App Root Integration: [ACTION NEEDED] Wrap your root component in <AppGuard> in App.tsx');
    }
  } catch (err) {
    console.error('[react-native-security-shield] postinstall notice:', err.message);
  }
}

runPostinstall();
