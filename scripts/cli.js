#!/usr/bin/env node

/**
 * cli.js - react-native-security-shield
 * Clean 1-command uninstallation and management.
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

function findProjectRoot() {
  if (process.env.INIT_CWD) {
    try {
      const p = path.join(process.env.INIT_CWD, 'package.json');
      if (fs.existsSync(p)) {
        const pkg = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (pkg.name !== 'react-native-security-shield') return process.env.INIT_CWD;
      }
    } catch (_) {}
  }
  const cwdPkg = path.join(process.cwd(), 'package.json');
  if (fs.existsSync(cwdPkg)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(cwdPkg, 'utf8'));
      if (pkg.name !== 'react-native-security-shield') return process.cwd();
    } catch (_) {}
  }
  let currentDir = path.resolve(__dirname, '..');
  while (currentDir && currentDir !== path.parse(currentDir).root) {
    const parentDir = path.dirname(currentDir);
    if (path.basename(parentDir) === 'node_modules') {
      const hostDir = path.dirname(parentDir);
      if (fs.existsSync(path.join(hostDir, 'package.json'))) return hostDir;
    }
    const siblingPkg = path.join(parentDir, 'package.json');
    if (fs.existsSync(siblingPkg)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(siblingPkg, 'utf8'));
        if (pkg.name !== 'react-native-security-shield') return parentDir;
      } catch (_) {}
    }
    currentDir = parentDir;
  }
  return process.cwd();
}

const command = (process.argv[2] || 'init').toLowerCase();
const projectRoot = findProjectRoot();
const targetConfigPath = path.join(projectRoot, 'security.config.json');
const pkgPath = path.join(projectRoot, 'package.json');

switch (command) {
  case 'uninstall':
  case 'remove':
  case 'clean':
    // 1. Remove security.config.json
    if (fs.existsSync(targetConfigPath)) {
      try {
        fs.unlinkSync(targetConfigPath);
        console.log('\x1b[32m%s\x1b[0m', `🛡️  [react-native-security-shield] Removed ${targetConfigPath}`);
      } catch (e) {
        console.warn('Could not remove security.config.json:', e.message);
      }
    }
    // Remove plugin from babel.config.js
    const babelConfigPath = path.join(projectRoot, 'babel.config.js');
    if (fs.existsSync(babelConfigPath)) {
      try {
        let b = fs.readFileSync(babelConfigPath, 'utf8');
        if (b.includes('react-native-security-shield/babel')) {
          b = b.replace(/\s*['"]react-native-security-shield\/babel['"],?/g, '').replace(/\n\s*\n/g, '\n');
          fs.writeFileSync(babelConfigPath, b, 'utf8');
          console.log('\x1b[32m%s\x1b[0m', '🛡️  [react-native-security-shield] Removed from babel.config.js');
        }
      } catch (_) {}
    }
    // 2. Remove script from package.json if present
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg.scripts && pkg.scripts['uninstall:security']) {
          delete pkg.scripts['uninstall:security'];
          fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
        }
      } catch (_) {}
    }
    // 3. Run npm uninstall
    console.log('\x1b[36m%s\x1b[0m', '🛡️  [react-native-security-shield] Removing react-native-security-shield from package.json and node_modules...');
    try {
      execSync('npm uninstall react-native-security-shield', { cwd: projectRoot, stdio: 'inherit' });
      console.log('\x1b[32m%s\x1b[0m', '🛡️  [react-native-security-shield] Complete uninstallation finished successfully.');
    } catch (err) {
      console.error('\x1b[31m%s\x1b[0m', '🛡️  Failed to run npm uninstall:', err.message);
    }
    break;

  case 'init':
  default:
    require('./postinstall');
    break;
}
