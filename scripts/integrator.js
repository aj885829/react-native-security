/**
 * integrator.js - react-native-security-shield
 * Idempotent project auto-integration, status audit, and clean uninstallation.
 */

const fs = require('fs');
const path = require('path');

const PACKAGE_ROOT = path.resolve(__dirname, '..');
const BABEL_PLUGIN_ID = 'react-native-security-shield/babel';
const PROGUARD_BEGIN_MARKER = '# BEGIN react-native-security-shield R8 hardening';
const PROGUARD_END_MARKER = '# END react-native-security-shield R8 hardening';

const DEFAULT_SECURITY_CONFIG = {
  enabledChecks: {
    rootJailbreak: true,
    frida: true,
    emulator: true,
    debugger: true,
    integrity: true,
    screenProtection: true,
    usbDebugging: true,
    developerMode: true,
    restrictWiredConnection: true,
    sslPinning: true,
    vpn: true,
    remoteAccess: true,
  },
  actions: {
    autoEnableScreenProtection: true,
    autoEnableTapjackingProtection: true,
    autoBlockDebuggerAttachment: true,
    blockNetworkOnThreat: true,
    quarantineChildrenOnBlock: true,
    pauseChecksInBackground: true,
    exitOnCritical: true,
    exitOnAnyThreat: false,
    killGracePeriodMs: 1000,
  },
  periodicCheck: {
    enabled: true,
    intervalMs: 15000,
  },
};

function isSelfPackage(dirPath) {
  try {
    const pkgPath = path.join(dirPath, 'package.json');
    if (!fs.existsSync(pkgPath)) return false;
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return pkg.name === 'react-native-security-shield';
  } catch (_) {
    return false;
  }
}

function findProjectRoot() {
  if (process.env.INIT_CWD) {
    const pkgPath = path.join(process.env.INIT_CWD, 'package.json');
    if (fs.existsSync(pkgPath) && !isSelfPackage(process.env.INIT_CWD)) {
      return process.env.INIT_CWD;
    }
  }

  try {
    const cwd = process.cwd();
    const cwdPkg = path.join(cwd, 'package.json');
    if (fs.existsSync(cwdPkg) && !isSelfPackage(cwd)) {
      return cwd;
    }
  } catch (_) { }

  try {
    let currentDir = PACKAGE_ROOT;
    while (currentDir && currentDir !== path.parse(currentDir).root) {
      const parentDir = path.dirname(currentDir);
      if (path.basename(parentDir) === 'node_modules') {
        const hostDir = path.dirname(parentDir);
        if (fs.existsSync(path.join(hostDir, 'package.json')) && !isSelfPackage(hostDir)) {
          return hostDir;
        }
      }
      if (fs.existsSync(path.join(parentDir, 'package.json')) && !isSelfPackage(parentDir)) {
        return parentDir;
      }
      currentDir = parentDir;
    }
  } catch (_) { }

  return null;
}

function syncSecurityConfig(projectRoot, dryRun = false) {
  const targetConfigPath = path.join(projectRoot, 'security.config.json');
  if (!fs.existsSync(targetConfigPath)) {
    if (!dryRun) {
      fs.writeFileSync(
        targetConfigPath,
        JSON.stringify(DEFAULT_SECURITY_CONFIG, null, 2) + '\n',
        'utf8'
      );
    }
    return { status: dryRun ? 'missing' : 'created', path: targetConfigPath };
  }

  try {
    const existingConfig = JSON.parse(fs.readFileSync(targetConfigPath, 'utf8'));
    let updated = false;

    for (const section of ['enabledChecks', 'actions', 'periodicCheck']) {
      if (existingConfig[section] && typeof existingConfig[section] === 'object') {
        for (const [k, v] of Object.entries(DEFAULT_SECURITY_CONFIG[section])) {
          if (existingConfig[section][k] === undefined) {
            existingConfig[section][k] = v;
            updated = true;
          }
        }
      }
    }

    if (updated) {
      if (!dryRun) {
        fs.writeFileSync(targetConfigPath, JSON.stringify(existingConfig, null, 2) + '\n', 'utf8');
      }
      return { status: dryRun ? 'needs_update' : 'updated', path: targetConfigPath };
    }
    return { status: 'already_present', path: targetConfigPath };
  } catch (_) {
    return { status: 'already_present', path: targetConfigPath };
  }
}

function findBabelConfigPath(projectRoot) {
  for (const name of ['babel.config.js', 'babel.config.cjs', 'babel.config.mjs']) {
    const p = path.join(projectRoot, name);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function ensureBabelPlugin(projectRoot, dryRun = false) {
  const babelPath = findBabelConfigPath(projectRoot);
  if (!babelPath) {
    return { status: 'not_found', path: null };
  }

  const content = fs.readFileSync(babelPath, 'utf8');
  if (content.includes(BABEL_PLUGIN_ID)) {
    return { status: 'already_present', path: babelPath };
  }

  if (dryRun) {
    return { status: 'missing', path: babelPath };
  }

  let updated = null;
  // Case 1: plugins: [ ... ] already exists (keep reanimated/worklets last)
  const pluginsArrayMatch = content.match(/plugins\s*:\s*\[/);
  if (pluginsArrayMatch) {
    const reanimatedMatch = content.match(/(['"]react-native-(?:reanimated|worklets)\/plugin['"])/);
    if (reanimatedMatch) {
      updated = content.replace(
        reanimatedMatch[0],
        `'${BABEL_PLUGIN_ID}',\n    ${reanimatedMatch[0]}`
      );
    } else {
      updated = content.replace(
        /plugins\s*:\s*\[/,
        `plugins: [\n    '${BABEL_PLUGIN_ID}',`
      );
    }
  } else {
    // Case 2: Standard RN babel.config.js has presets: [...] without plugins
    const presetsLineMatch = content.match(/(presets\s*:\s*\[[^\]]*\],?)/);
    if (presetsLineMatch) {
      const replacement = presetsLineMatch[1].endsWith(',')
        ? `${presetsLineMatch[1]}\n  plugins: ['${BABEL_PLUGIN_ID}'],`
        : `${presetsLineMatch[1]},\n  plugins: ['${BABEL_PLUGIN_ID}'],`;
      updated = content.replace(presetsLineMatch[1], replacement);
    }
  }

  if (!updated || updated === content) {
    return { status: 'manual_needed', path: babelPath };
  }

  fs.writeFileSync(babelPath, updated, 'utf8');
  return { status: 'added', path: babelPath };
}

function ensureProguardHardening(projectRoot, dryRun = false) {
  const appDir = path.join(projectRoot, 'android', 'app');
  if (!fs.existsSync(appDir)) {
    return { status: 'not_found', path: appDir };
  }

  const proguardPath = path.join(appDir, 'proguard-rules.pro');
  const exists = fs.existsSync(proguardPath);
  const content = exists ? fs.readFileSync(proguardPath, 'utf8') : '';

  if (
    content.includes(PROGUARD_BEGIN_MARKER) ||
    content.includes('proguard-hardened.pro')
  ) {
    return { status: 'already_present', path: proguardPath };
  }

  // Avoid breaking apps that already define their own -repackageclasses rule
  if (/^\s*-repackageclasses\b/m.test(content)) {
    return { status: 'custom_conflict', path: proguardPath };
  }

  if (dryRun) {
    return { status: 'missing', path: proguardPath };
  }

  const hardenedProPath = path.join(PACKAGE_ROOT, 'android', 'proguard-hardened.pro');
  const relPath = path.relative(appDir, hardenedProPath).replace(/\\/g, '/');

  const block = [
    '',
    PROGUARD_BEGIN_MARKER,
    `-include ${relPath}`,
    PROGUARD_END_MARKER,
    '',
  ].join('\n');

  const nextContent = content.trimEnd() ? content.trimEnd() + '\n' + block : block.trimStart();
  fs.writeFileSync(proguardPath, nextContent, 'utf8');
  return { status: exists ? 'added' : 'created', path: proguardPath };
}

function ensureAndroidR8Enabled(projectRoot, dryRun = false) {
  const gradleGroovy = path.join(projectRoot, 'android', 'app', 'build.gradle');
  const gradleKts = path.join(projectRoot, 'android', 'app', 'build.gradle.kts');
  const gradlePropsPath = path.join(projectRoot, 'android', 'gradle.properties');
  const gradlePath = fs.existsSync(gradleGroovy)
    ? gradleGroovy
    : fs.existsSync(gradleKts)
      ? gradleKts
      : null;

  if (!gradlePath) {
    return { status: 'not_found', path: null };
  }

  const content = fs.readFileSync(gradlePath, 'utf8');
  const usesPropertyFlag = /findProperty\(\s*['"]android\.enableProguardInReleaseBuilds['"]\s*\)/.test(content);

  if (usesPropertyFlag && fs.existsSync(gradlePropsPath)) {
    const props = fs.readFileSync(gradlePropsPath, 'utf8');
    if (/^\s*android\.enableProguardInReleaseBuilds\s*=\s*true\b/m.test(props)) {
      return { status: 'already_present', path: gradlePropsPath };
    }
    if (dryRun) {
      return { status: 'missing', path: gradlePropsPath };
    }
    const updatedProps = /^\s*android\.enableProguardInReleaseBuilds\s*=\s*false\b/m.test(props)
      ? props.replace(
        /^(\s*android\.enableProguardInReleaseBuilds\s*=\s*)false\b/m,
        '$1true'
      )
      : props.trimEnd() + '\nandroid.enableProguardInReleaseBuilds=true\n';
    fs.writeFileSync(gradlePropsPath, updatedProps, 'utf8');
    return { status: 'added', path: gradlePropsPath };
  }

  if (
    /\b(?:def|val)\s+enableProguardInReleaseBuilds\s*=\s*true\b/.test(content) ||
    /\b(?:isMinifyEnabled\s*=\s*true|minifyEnabled\s+true)\b/.test(content)
  ) {
    return { status: 'already_present', path: gradlePath };
  }

  if (dryRun) {
    const canAutoEnable =
      /\b(?:def|val)\s+enableProguardInReleaseBuilds\s*=\s*false\b/.test(content) ||
      /\b(?:isMinifyEnabled\s*=\s*false|minifyEnabled\s+false)\b/.test(content);
    return { status: canAutoEnable ? 'missing' : 'manual_needed', path: gradlePath };
  }

  let updated = content;
  if (/\b(def|val)\s+enableProguardInReleaseBuilds\s*=\s*false\b/.test(updated)) {
    updated = updated.replace(
      /\b((?:def|val)\s+enableProguardInReleaseBuilds\s*=\s*)false\b/,
      '$1true'
    );
  } else if (/\bisMinifyEnabled\s*=\s*false\b/.test(updated)) {
    updated = updated.replace(/\b(isMinifyEnabled\s*=\s*)false\b/, '$1true');
  } else if (/\bminifyEnabled\s+false\b/.test(updated)) {
    updated = updated.replace(/\b(minifyEnabled\s+)false\b/, '$1true');
  } else {
    return { status: 'manual_needed', path: gradlePath };
  }

  fs.writeFileSync(gradlePath, updated, 'utf8');
  return { status: 'added', path: gradlePath };
}

function checkAppEntryUsage(projectRoot) {
  const candidates = [
    'App.tsx',
    'App.jsx',
    'App.js',
    'src/App.tsx',
    'src/App.jsx',
    'src/App.js',
    'app/_layout.tsx',
    'index.js',
    'index.tsx',
  ];
  for (const rel of candidates) {
    const full = path.join(projectRoot, rel);
    if (fs.existsSync(full)) {
      try {
        const src = fs.readFileSync(full, 'utf8');
        if (
          src.includes('<AppGuard') ||
          src.includes('Security.initialize') ||
          src.includes('SecurityService.getInstance')
        ) {
          return { found: true, file: rel };
        }
      } catch (_) { }
    }
  }
  return { found: false, file: null };
}

function registerUninstallScript(projectRoot) {
  const hostPkgPath = path.join(projectRoot, 'package.json');
  if (!fs.existsSync(hostPkgPath)) return;
  try {
    const hostPkg = JSON.parse(fs.readFileSync(hostPkgPath, 'utf8'));
    if (hostPkg.name === 'react-native-security-shield') return;
    hostPkg.scripts = hostPkg.scripts || {};
    const cmd = 'npx security-shield uninstall';
    if (hostPkg.scripts['uninstall:security'] !== cmd) {
      hostPkg.scripts['uninstall:security'] = cmd;
      fs.writeFileSync(hostPkgPath, JSON.stringify(hostPkg, null, 2) + '\n', 'utf8');
    }
  } catch (_) { }
}

function integrateProject(projectRoot, options = { dryRun: false }) {
  const dryRun = Boolean(options.dryRun);
  const results = {
    projectRoot,
    config: syncSecurityConfig(projectRoot, dryRun),
    babel: ensureBabelPlugin(projectRoot, dryRun),
    appEntry: checkAppEntryUsage(projectRoot),
  };
  if (!dryRun) {
    registerUninstallScript(projectRoot);
  }
  return results;
}

function removeIntegration(projectRoot) {
  const removed = [];

  // 1. Remove security.config.json
  const targetConfigPath = path.join(projectRoot, 'security.config.json');
  if (fs.existsSync(targetConfigPath)) {
    try {
      fs.unlinkSync(targetConfigPath);
      removed.push('security.config.json');
    } catch (_) { }
  }

  // 2. Remove Babel plugin entry
  const babelPath = findBabelConfigPath(projectRoot);
  if (babelPath && fs.existsSync(babelPath)) {
    try {
      let b = fs.readFileSync(babelPath, 'utf8');
      if (b.includes(BABEL_PLUGIN_ID)) {
        b = b
          .replace(/\s*['"]react-native-security-shield\/babel['"],?/g, '')
          .replace(/\n\s*\n\s*\n/g, '\n\n');
        fs.writeFileSync(babelPath, b, 'utf8');
        removed.push(path.basename(babelPath));
      }
    } catch (_) { }
  }

  // 3. Remove guarded ProGuard hardening block
  const proguardPath = path.join(projectRoot, 'android', 'app', 'proguard-rules.pro');
  if (fs.existsSync(proguardPath)) {
    try {
      const p = fs.readFileSync(proguardPath, 'utf8');
      const blockRegex = new RegExp(
        `\\r?\\n?${PROGUARD_BEGIN_MARKER}[\\s\\S]*?${PROGUARD_END_MARKER}\\r?\\n?`,
        'g'
      );
      if (blockRegex.test(p)) {
        const cleaned = p.replace(blockRegex, '\n').trimEnd() + '\n';
        fs.writeFileSync(proguardPath, cleaned, 'utf8');
        removed.push('android/app/proguard-rules.pro');
      }
    } catch (_) { }
  }

  // 4. Remove uninstall script from host package.json
  const hostPkgPath = path.join(projectRoot, 'package.json');
  if (fs.existsSync(hostPkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(hostPkgPath, 'utf8'));
      if (pkg.scripts && pkg.scripts['uninstall:security']) {
        delete pkg.scripts['uninstall:security'];
        fs.writeFileSync(hostPkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
        removed.push('package.json script');
      }
    } catch (_) { }
  }

  return removed;
}

module.exports = {
  findProjectRoot,
  integrateProject,
  removeIntegration,
  DEFAULT_SECURITY_CONFIG,
};
