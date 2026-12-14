#!/usr/bin/env node

/**
 * cli.js - react-native-security-shield
 * Supports:
 *   npx security-shield init       -> Auto-wire security.config.json, Babel, ProGuard, and R8
 *   npx security-shield check      -> Audit what is already configured vs missing (dry-run)
 *   npx security-shield uninstall  -> Cleanly revert integration & uninstall package
 */

const { execSync } = require('child_process');
const { findProjectRoot, integrateProject, removeIntegration } = require('./integrator');

const command = (process.argv[2] || 'init').toLowerCase();
const projectRoot = findProjectRoot() || process.cwd();

function printAudit(res, isDryRun) {
  const verb = isDryRun ? 'Audit' : 'Integration';
  console.log('\x1b[36m%s\x1b[0m', `🛡️  [react-native-security-shield] ${verb} for: ${projectRoot}`);
  console.log(`   • security.config.json : ${res.config.status}`);
  console.log(`   • Babel URL Obfuscation: ${res.babel.status}`);
  console.log(
    `   • AppGuard in Root App : ${res.appEntry.found ? `already_present (${res.appEntry.file})` : 'missing (wrap App in <AppGuard>)'}`
  );
}

switch (command) {
  case 'check':
  case 'status': {
    const audit = integrateProject(projectRoot, { dryRun: true });
    printAudit(audit, true);
    break;
  }

  case 'uninstall':
  case 'remove':
  case 'clean': {
    const removed = removeIntegration(projectRoot);
    if (removed.length > 0) {
      console.log('\x1b[32m%s\x1b[0m', `🛡️  [react-native-security-shield] Cleaned: ${removed.join(', ')}`);
    }
    console.log('\x1b[36m%s\x1b[0m', '🛡️  [react-native-security-shield] Uninstalling package...');
    try {
      execSync('npm uninstall react-native-security-shield', { cwd: projectRoot, stdio: 'inherit' });
      console.log('\x1b[32m%s\x1b[0m', '🛡️  [react-native-security-shield] Complete uninstallation finished successfully.');
    } catch (err) {
      console.error('\x1b[31m%s\x1b[0m', '🛡️  Failed to run npm uninstall:', err.message);
    }
    break;
  }

  case 'init':
  default: {
    const applied = integrateProject(projectRoot, { dryRun: false });
    printAudit(applied, false);
    break;
  }
}
