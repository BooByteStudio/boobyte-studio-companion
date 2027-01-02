#!/usr/bin/env node
'use strict';

// Zero-dependency build, manifest schema check, security boundary audit, and hygiene verifier
// for BooByte Studio Companion (boobyte-studio-companion).

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const STRICT = process.argv.includes('--strict');

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const TEXT_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.json', '.md', '.txt', '.yml', '.yaml', '.vscodeignore', '.gitignore']);

// Avoid writing raw literal tokens directly in this script while still catching any accidental leak.
const SECRET_LITERAL_PATTERNS = [
  { name: 'stripe_live_key', re: new RegExp('(?:sk|rk|pk)_live_[A-Za-z0-9]{10,}') },
  { name: 'github_classic_pat', re: new RegExp('gh[pousr]_[A-Za-z0-9_]{16,}') },
  { name: 'github_fine_pat', re: new RegExp('github_pat_[A-Za-z0-9_]{16,}') },
  { name: 'anthropic_key', re: new RegExp('sk-ant-[A-Za-z0-9_-]{12,}') },
  { name: 'google_api_key', re: new RegExp('AIza[0-9A-Za-z_-]{20,}') },
  { name: 'aws_access_key', re: new RegExp('(?:AKIA|ASIA)[0-9A-Z]{16}') },
  { name: 'pem_private_block', re: new RegExp('-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}[\\r\\n]+[A-Za-z0-9+/=]{24,}') },
];

const FORBIDDEN_NET_PATTERNS = [
  /\bfetch\s*\(/,
  /\brequire\s*\(\s*['"](?:node:)?(?:http|https|http2|net|tls|dgram)['"]\s*\)/,
  /\bWebSocket\b/,
  /\bXMLHttpRequest\b/,
  /\baxios\b/,
];

function walkFiles(dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else {
      out.push(full);
    }
  }
  return out;
}

function fail(errors, msg) {
  errors.push(msg);
}

function verifyManifest(errors) {
  const pkgPath = path.join(ROOT, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    fail(errors, 'Missing package.json');
    return null;
  }

  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch (err) {
    fail(errors, `Invalid package.json JSON: ${err.message}`);
    return null;
  }

  const requiredStrings = ['name', 'displayName', 'description', 'version', 'publisher', 'license', 'main', 'icon'];
  for (const key of requiredStrings) {
    if (typeof pkg[key] !== 'string' || !pkg[key].trim()) {
      fail(errors, `package.json missing required string field "${key}"`);
    }
  }

  if (pkg.name !== 'boobyte-studio-companion') {
    fail(errors, `Unexpected extension name "${pkg.name}"`);
  }
  if (!/^\d+\.\d+\.\d+$/.test(String(pkg.version || ''))) {
    fail(errors, `Invalid semver version "${pkg.version}"`);
  }
  if (pkg.license !== 'MIT') {
    fail(errors, `Expected MIT license, got "${pkg.license}"`);
  }
  if (!pkg.engines || typeof pkg.engines.vscode !== 'string') {
    fail(errors, 'package.json missing engines.vscode');
  }
  if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
    fail(errors, `Expected zero runtime dependencies, found: ${Object.keys(pkg.dependencies).join(', ')}`);
  }

  const mainPath = path.resolve(ROOT, pkg.main || '');
  if (!fs.existsSync(mainPath)) {
    fail(errors, `package.json main entry not found: ${pkg.main}`);
  }

  const iconPath = path.resolve(ROOT, pkg.icon || '');
  if (!fs.existsSync(iconPath)) {
    fail(errors, `package.json icon not found: ${pkg.icon}`);
  } else {
    const buf = fs.readFileSync(iconPath);
    if (buf.length < 32 || !buf.subarray(0, 8).equals(PNG_MAGIC)) {
      fail(errors, `icon file "${pkg.icon}" is not a valid PNG`);
    }
  }

  const commands = pkg.contributes && Array.isArray(pkg.contributes.commands) ? pkg.contributes.commands : [];
  const commandIds = new Set(commands.map((c) => c.command));
  for (const reqCmd of [
    'boobyte.searchThreads',
    'boobyte.wireMcpServers',
    'boobyte.auditWorkspaceMcpConfig',
    'boobyte.openTechWire',
    'boobyte.quickPickTechWire',
    'boobyte.openAiTechWire',
    'boobyte.openVramLab',
    'boobyte.toggleCockpitStatusBar',
    'boobyte.openStudioPanel',
  ]) {
    if (!commandIds.has(reqCmd)) {
      fail(errors, `Missing required contributed command: ${reqCmd}`);
    }
  }

  const keybindings = pkg.contributes && Array.isArray(pkg.contributes.keybindings) ? pkg.contributes.keybindings : [];
  const searchKb = keybindings.find((k) => k.command === 'boobyte.searchThreads');
  if (!searchKb || String(searchKb.key || '').toLowerCase() !== 'ctrl+alt+f') {
    fail(errors, 'Missing default ctrl+alt+f keybinding for boobyte.searchThreads');
  }
  const wireKb = keybindings.find((k) => k.command === 'boobyte.openTechWire');
  if (
    !wireKb ||
    String(wireKb.key || '').toLowerCase() !== 'ctrl+alt+w' ||
    String(wireKb.mac || '').toLowerCase() !== 'cmd+alt+w'
  ) {
    fail(errors, 'Missing default ctrl+alt+w / cmd+alt+w keybinding for boobyte.openTechWire');
  }

  const props = pkg.contributes && pkg.contributes.configuration && pkg.contributes.configuration.properties
    ? pkg.contributes.configuration.properties
    : {};
  if (props['boobyte.cockpit.enableLiveStatusBar']?.default !== false) {
    fail(errors, 'boobyte.cockpit.enableLiveStatusBar must default to false (strict opt-in)');
  }
  if (props['boobyte.firefly.flashOnTaskEnd']?.default !== false) {
    fail(errors, 'boobyte.firefly.flashOnTaskEnd must default to false (strict opt-in)');
  }

  return pkg;
}

function verifySyntax(files, errors) {
  const jsFiles = files.filter((f) => /\.(?:js|cjs|mjs)$/i.test(f));
  for (const file of jsFiles) {
    const res = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
    if (res.status !== 0) {
      fail(errors, `Syntax check failed for ${path.relative(ROOT, file)}: ${(res.stderr || '').trim()}`);
    }
  }
  return jsFiles.length;
}

function verifyWebviewModule(fileContent, relLabel, errors) {
  for (const requiredToken of [
    '--vscode-editor-background',
    '--vscode-editor-foreground',
    '--vscode-panel-border',
    'body.vscode-dark',
    '#000000',
    '#1F1F1F',
    '#FF4F17',
    "default-src 'none'",
    "img-src 'none'",
    "style-src 'nonce-",
    "script-src 'nonce-",
    "base-uri 'none'",
    "form-action 'none'",
    "connect-src 'none'",
  ]) {
    if (!fileContent.includes(requiredToken)) {
      fail(errors, `${relLabel} missing required theme/CSP token: ${requiredToken}`);
    }
  }
  if (fileContent.includes("'unsafe-inline'")) {
    fail(errors, `${relLabel} must not allow 'unsafe-inline' in CSP`);
  }
  if (/\bonclick\s*=/i.test(fileContent) || /<[a-z][a-z0-9-]*\b[^<>]*\son[a-z]+\s*=/i.test(fileContent)) {
    fail(errors, `${relLabel} must not use inline on*= event handlers`);
  }
  if (/\bstyle\s*=\s*"/i.test(fileContent)) {
    fail(errors, `${relLabel} must not use inline style attributes`);
  }
  if (/#080c14/i.test(fileContent) || /border-radius:\s*1[2-9]px/i.test(fileContent)) {
    fail(errors, `${relLabel} must use Pure #000000 OLED + crisp 0-2px corners (no #080C14 rounded bento cards)`);
  }
}

function verifyNetworkAndWebviewSecurity(errors) {
  const srcDir = path.join(ROOT, 'src');
  const srcFiles = walkFiles(srcDir).filter((f) => f.endsWith('.js'));
  const allowedNetModules = new Set(['src/loopback.js', 'src/tech-wire.js']);

  for (const file of srcFiles) {
    const rel = path.relative(ROOT, file).replace(/\\/g, '/');
    const content = fs.readFileSync(file, 'utf8');

    if (!allowedNetModules.has(rel)) {
      for (const pat of FORBIDDEN_NET_PATTERNS) {
        if (pat.test(content)) {
          fail(errors, `Network boundary violation in ${rel}: matched ${pat}`);
        }
      }
    }
  }

  const loopbackContent = fs.readFileSync(path.join(srcDir, 'loopback.js'), 'utf8');
  if (!loopbackContent.includes("const LOOPBACK_HOST = '127.0.0.1'")) {
    fail(errors, 'src/loopback.js must pin LOOPBACK_HOST strictly to 127.0.0.1');
  }

  const techWirePath = path.join(srcDir, 'tech-wire.js');
  if (!fs.existsSync(techWirePath)) {
    fail(errors, 'Missing src/tech-wire.js');
  } else {
    const techWireContent = fs.readFileSync(techWirePath, 'utf8');
    if (!techWireContent.includes("const TECH_WIRE_API_URL = 'https://boobyte.com/api/v1/news?limit=30'")) {
      fail(errors, 'src/tech-wire.js must pin TECH_WIRE_API_URL strictly to https://boobyte.com/api/v1/news?limit=30');
    }
    if (!techWireContent.includes("const TECH_WIRE_ALLOWED_HOST = 'boobyte.com'")) {
      fail(errors, 'src/tech-wire.js must pin TECH_WIRE_ALLOWED_HOST strictly to boobyte.com');
    }
    if (/\brequire\s*\(\s*['"](?:node:)?http['"]\s*\)/.test(techWireContent)) {
      fail(errors, 'src/tech-wire.js must use HTTPS only (node:http is forbidden)');
    }
    verifyWebviewModule(techWireContent, 'src/tech-wire.js', errors);
  }

  const panelContent = fs.readFileSync(path.join(srcDir, 'panel.js'), 'utf8');
  verifyWebviewModule(panelContent, 'src/panel.js', errors);
}

function verifyHygiene(files, errors) {
  let scanned = 0;
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    const base = path.basename(file);
    if (!TEXT_EXTENSIONS.has(ext) && base !== 'LICENSE') continue;
    scanned += 1;

    const rel = path.relative(ROOT, file).replace(/\\/g, '/');
    const content = fs.readFileSync(file, 'utf8');

    if (content.includes('\u2014')) {
      fail(errors, `Em dash (U+2014) detected in ${rel}`);
    }
    if (content.includes('\u2013')) {
      fail(errors, `En dash (U+2013) detected in ${rel}`);
    }
    if (
      rel !== 'scripts/build.js' &&
      /\b(?:seamless|seamlessly|effortless|effortlessly|revolutionary|delve|game-changer|empower)\b/i.test(content)
    ) {
      fail(errors, `AI-slop buzzword detected in ${rel}`);
    }

    for (const pat of SECRET_LITERAL_PATTERNS) {
      if (pat.re.test(content)) {
        fail(errors, `Potential raw secret literal (${pat.name}) detected in ${rel}`);
      }
    }
  }
  return scanned;
}

function main() {
  const errors = [];
  const allFiles = walkFiles(ROOT);

  const pkg = verifyManifest(errors);
  const syntaxCount = verifySyntax(allFiles, errors);
  verifyNetworkAndWebviewSecurity(errors);
  const hygieneCount = verifyHygiene(allFiles, errors);

  for (const requiredDoc of ['README.md', 'CONTRIBUTING.md', 'LICENSE', 'CHANGELOG.md', '.vscodeignore']) {
    if (!fs.existsSync(path.join(ROOT, requiredDoc))) {
      fail(errors, `Missing required packaging file: ${requiredDoc}`);
    }
  }

  if (errors.length > 0) {
    console.error(`BooByte Studio Companion verification FAILED (${errors.length} issue(s)):`);
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log(
    `BooByte Studio Companion v${pkg.version} build & verify PASSED` +
    ` (${syntaxCount} JS files checked, ${hygieneCount} text files audited, 0 runtime deps, pinned loopback + Tech Wire HTTPS boundary, 0 dashes, 0 secrets${STRICT ? ', strict' : ''}).`
  );
}

main();
