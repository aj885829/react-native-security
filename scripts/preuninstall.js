#!/usr/bin/env node

/**
 * preuninstall.js - react-native-security-shield
 * Automatically removes security.config.json from the host React Native project
 * when uninstalled via yarn / npm scripts.
 */

const fs = require('fs');
const path = require('path');

function findProjectRoot() {
  if (process.env.INIT_CWD) {
    try {
      const pkgPath = path.join(process.env.INIT_CWD, 'package.json');
      if (fs.existsSync(pkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg.name !== 'react-native-security-shield') {
          return process.env.INIT_CWD;
        }
      }
    } catch (_) { }
  }
  try {
    const cwdPkgPath = path.join(process.cwd(), 'package.json');
    if (fs.existsSync(cwdPkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(cwdPkgPath, 'utf8'));
      if (pkg.name !== 'react-native-security-shield') {
        return process.cwd();
      }
    }
  } catch (_) { }
  try {
    let currentDir = path.resolve(__dirname, '..');
    while (currentDir && currentDir !== path.parse(currentDir).root) {
      const parentDir = path.dirname(currentDir);
      if (path.basename(parentDir) === 'node_modules') {
        const hostProjectDir = path.dirname(parentDir);
        const pkgPath = path.join(hostProjectDir, 'package.json');
        if (fs.existsSync(pkgPath)) {
          return hostProjectDir;
        }
      }
      currentDir = parentDir;
    }
  } catch (_) { }
  return null;
}

function removeSecurityConfig() {
  try {
    const projectRoot = findProjectRoot();
    if (!projectRoot) {
      return;
    }

    const targetConfigPath = path.join(projectRoot, 'security.config.json');
    const babelConfigPath = path.join(projectRoot, 'babel.config.js');

    if (fs.existsSync(targetConfigPath)) {
      fs.unlinkSync(targetConfigPath);
      console.log('\x1b[33m%s\x1b[0m', '🛡️  [react-native-security-shield] Uninstallation: Removed security.config.json completely from project root.');
    }

    if (fs.existsSync(babelConfigPath)) {
      try {
        let b = fs.readFileSync(babelConfigPath, 'utf8');
        if (b.includes('react-native-security-shield/babel')) {
          b = b.replace(/\s*['"]react-native-security-shield\/babel['"],?/g, '').replace(/\n\s*\n/g, '\n');
          fs.writeFileSync(babelConfigPath, b, 'utf8');
          console.log('\x1b[33m%s\x1b[0m', '🛡️  [react-native-security-shield] Uninstallation: Removed plugin from babel.config.js.');
        }
      } catch (_) {}
    }
  } catch (_) {
    // Fail silently so uninstall is never blocked
  }
}

removeSecurityConfig();
