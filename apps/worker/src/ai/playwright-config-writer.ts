// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Writes Playwright stealth config (`cli.config.json` + `scripts/stealth.js`)
 * with strict symlink-free containment checks on both read and create paths.
 *
 * NOTE: Playwright's MCP browser config treats `initScript` entries as file
 * paths, not inline source. The stealth script is written alongside the config
 * and referenced by absolute path. Inline strings silently fail the daemon.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { atomicWrite } from '../utils/file-io.js';

const STEALTH_INIT_SCRIPT = `delete Object.getPrototypeOf(navigator).webdriver;

Object.defineProperty(navigator, 'plugins', {
  get: () => {
    const arr = [
      { name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chrome PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai', description: '' },
      { name: 'Native Client', filename: 'internal-nacl-plugin', description: '' },
    ];
    arr.__proto__ = PluginArray.prototype;
    return arr;
  },
});

window.chrome = window.chrome || {};
window.chrome.runtime = window.chrome.runtime || {
  PlatformOs: { MAC: 'mac', WIN: 'win', ANDROID: 'android', CROS: 'cros', LINUX: 'linux', OPENBSD: 'openbsd' },
  PlatformArch: { ARM: 'arm', X86_32: 'x86-32', X86_64: 'x86-64' },
  PlatformNaclArch: { ARM: 'arm', X86_32: 'x86-32', X86_64: 'x86-64' },
  RequestUpdateCheckStatus: { THROTTLED: 'throttled', NO_UPDATE: 'no_update', UPDATE_AVAILABLE: 'update_available' },
  OnInstalledReason: { INSTALL: 'install', UPDATE: 'update', CHROME_UPDATE: 'chrome_update', SHARED_MODULE_UPDATE: 'shared_module_update' },
  OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
};
`;

function buildStealthConfig(initScriptPath: string) {
  return {
    browser: {
      browserName: 'chromium',
      launchOptions: {
        headless: true,
        args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-blink-features=AutomationControlled'],
        ignoreDefaultArgs: ['--enable-automation'],
      },
      contextOptions: {
        viewport: { width: 1920, height: 1080 },
        locale: 'en-US',
        extraHTTPHeaders: { 'Accept-Language': 'en-US,en;q=0.9' },
        userAgent:
          'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      },
      initScript: [initScriptPath],
    },
  };
}

export type StealthConfigWriteResult = 'wrote' | 'skipped-existing' | 'rejected-unsafe';

export type PlaywrightConfigWriteOutcome =
  | { readonly result: 'wrote' | 'skipped-existing'; readonly configPath: string }
  | { readonly result: 'rejected-unsafe'; readonly configPath?: undefined };

function isInsideResolvedRoot(resolvedRoot: string, candidate: string): boolean {
  const rel = path.relative(resolvedRoot, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Inspect `rootPath` and every segment along `relSegments` using `lstat` (no symlink following):
 * - Every existing intermediate segment MUST be a real non-symlink directory contained under `realpath(rootPath)`.
 * - If the final leaf exists: it MUST NOT be a symlink, and when `expectLeafType === 'file'` it must be a regular file.
 * - Any symlink (including dangling symlinks), unexpected file type, or containment escape returns `{ safe: false }`.
 */
async function validateSegmentsUnderRoot(
  rootPath: string,
  relSegments: readonly string[],
  expectLeafType: 'dir' | 'file',
): Promise<{ safe: true; resolvedRoot: string; resolvedTarget: string; leafExists: boolean } | { safe: false }> {
  let resolvedRoot: string;
  try {
    const rootStat = await fs.lstat(rootPath);
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) return { safe: false };
    resolvedRoot = await fs.realpath(rootPath);
  } catch {
    return { safe: false };
  }

  let cursor = path.resolve(rootPath);
  for (let i = 0; i < relSegments.length; i++) {
    const seg = relSegments[i]!;
    if (!seg || seg === '.' || seg === '..' || seg.includes('/') || seg.includes('\\') || seg.includes('\0')) {
      return { safe: false };
    }
    cursor = path.join(cursor, seg);
    const isLast = i === relSegments.length - 1;
    let st: Awaited<ReturnType<typeof fs.lstat>> | undefined;
    try {
      st = await fs.lstat(cursor);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT') return { safe: false };
      st = undefined;
    }

    if (st !== undefined) {
      if (st.isSymbolicLink()) return { safe: false };
      if (!isLast || expectLeafType === 'dir') {
        if (!st.isDirectory()) return { safe: false };
      } else {
        if (!st.isFile()) return { safe: false };
      }
      try {
        const real = await fs.realpath(cursor);
        if (!isInsideResolvedRoot(resolvedRoot, real)) return { safe: false };
        if (isLast) {
          return { safe: true, resolvedRoot, resolvedTarget: real, leafExists: true };
        }
      } catch {
        return { safe: false };
      }
    } else if (isLast) {
      return {
        safe: true,
        resolvedRoot,
        resolvedTarget: path.join(resolvedRoot, ...relSegments),
        leafExists: false,
      };
    }
  }
  return { safe: false };
}

/**
 * Ensure `relDirSegments` exist as real non-symlink directories strictly under `rootPath` and return
 * the real path of the leaf directory, or `undefined` if any segment is unsafe.
 */
async function ensureSafeSubdirChain(
  rootPath: string,
  relDirSegments: readonly string[],
): Promise<string | undefined> {
  const precheck = await validateSegmentsUnderRoot(rootPath, relDirSegments, 'dir');
  if (!precheck.safe) return undefined;

  let current = precheck.resolvedRoot;
  for (const seg of relDirSegments) {
    current = path.join(current, seg);
    try {
      const st = await fs.lstat(current);
      if (st.isSymbolicLink() || !st.isDirectory()) return undefined;
      const real = await fs.realpath(current);
      if (!isInsideResolvedRoot(precheck.resolvedRoot, real)) return undefined;
      current = real;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT') return undefined;
      await fs.mkdir(current, { mode: 0o755 });
      const st = await fs.lstat(current).catch(() => undefined);
      if (!st || st.isSymbolicLink() || !st.isDirectory()) return undefined;
      const real = await fs.realpath(current).catch(() => undefined);
      if (!real || !isInsideResolvedRoot(precheck.resolvedRoot, real)) return undefined;
      current = real;
    }
  }
  return current;
}

function ensureNoSandboxOnExistingChromiumConfig(rawConfig: string): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawConfig);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
  const record = parsed as Record<string, unknown>;
  const browser = record.browser;
  if (typeof browser !== 'object' || browser === null || Array.isArray(browser)) return undefined;
  const browserRecord = browser as Record<string, unknown>;
  if (browserRecord.browserName !== undefined && browserRecord.browserName !== 'chromium') {
    return undefined;
  }
  const launchOptions =
    typeof browserRecord.launchOptions === 'object' &&
    browserRecord.launchOptions !== null &&
    !Array.isArray(browserRecord.launchOptions)
      ? (browserRecord.launchOptions as Record<string, unknown>)
      : {};
  const existingArgs = Array.isArray(launchOptions.args)
    ? launchOptions.args.filter((arg): arg is string => typeof arg === 'string')
    : [];
  const requiredArgs = ['--no-sandbox', '--disable-dev-shm-usage'];
  const missingArgs = requiredArgs.filter((arg) => !existingArgs.includes(arg));
  if (missingArgs.length === 0) return undefined;
  const updated = {
    ...record,
    browser: {
      ...browserRecord,
      launchOptions: {
        ...launchOptions,
        args: [...missingArgs, ...existingArgs],
      },
    },
  };
  return JSON.stringify(updated, null, 2);
}

/**
 * Strictly validate an existing Playwright config path under `rootDir` (rejecting any symlink or escape).
 * Returns the canonical resolved path if safe and present as a regular file, else `undefined`.
 */
export async function resolveVerifiedExistingPlaywrightConfig(rootDir: string): Promise<string | undefined> {
  const check = await validateSegmentsUnderRoot(rootDir, ['.playwright', 'cli.config.json'], 'file');
  if (!check.safe || !check.leafExists) return undefined;
  return check.resolvedTarget;
}

/**
 * Write stealth Playwright config into an isolated enclave directory (`targetDir/playwright-config`).
 * Fails closed (throws) on any symlink or containment violation, always writing fresh `0o444` files.
 */
export async function writePrivatePlaywrightStealthConfig(targetDir: string): Promise<{
  readonly configDir: string;
  readonly configPath: string;
  readonly initScriptPath: string;
}> {
  const safeConfigDir = await ensureSafeSubdirChain(targetDir, ['playwright-config']);
  if (!safeConfigDir) {
    throw new Error(`Unsafe private Playwright config root: ${targetDir}`);
  }
  const safeScriptsDir = await ensureSafeSubdirChain(safeConfigDir, ['scripts']);
  if (!safeScriptsDir) {
    throw new Error(`Unsafe private Playwright scripts dir under ${safeConfigDir}`);
  }
  const initScriptPath = path.join(safeScriptsDir, 'stealth.js');
  const configPath = path.join(safeConfigDir, 'cli.config.json');
  const scriptLeaf = await validateSegmentsUnderRoot(safeConfigDir, ['scripts', 'stealth.js'], 'file');
  const configLeaf = await validateSegmentsUnderRoot(safeConfigDir, ['cli.config.json'], 'file');
  if (!scriptLeaf.safe || !configLeaf.safe) {
    throw new Error(`Unsafe symlink detected inside private Playwright config directory: ${safeConfigDir}`);
  }
  await atomicWrite(initScriptPath, STEALTH_INIT_SCRIPT);
  await atomicWrite(configPath, JSON.stringify(buildStealthConfig(initScriptPath), null, 2));
  await fs.chmod(initScriptPath, 0o444).catch(() => undefined);
  await fs.chmod(configPath, 0o444).catch(() => undefined);
  return { configDir: safeConfigDir, configPath, initScriptPath };
}

export async function writePlaywrightStealthConfig(sourceDir: string): Promise<PlaywrightConfigWriteOutcome> {
  const dirCheck = await validateSegmentsUnderRoot(sourceDir, ['.playwright'], 'dir');
  if (!dirCheck.safe) {
    return { result: 'rejected-unsafe' };
  }

  const configCheck = await validateSegmentsUnderRoot(sourceDir, ['.playwright', 'cli.config.json'], 'file');
  if (!configCheck.safe) {
    return { result: 'rejected-unsafe' };
  }

  if (configCheck.leafExists) {
    const existingRaw = await fs.readFile(configCheck.resolvedTarget, 'utf8').catch(() => undefined);
    if (existingRaw === undefined) {
      return { result: 'rejected-unsafe' };
    }
    const upgraded = ensureNoSandboxOnExistingChromiumConfig(existingRaw);
    if (upgraded !== undefined) {
      await atomicWrite(configCheck.resolvedTarget, upgraded);
      return { result: 'wrote', configPath: configCheck.resolvedTarget };
    }
    return { result: 'skipped-existing', configPath: configCheck.resolvedTarget };
  }

  const initLeafCheck = await validateSegmentsUnderRoot(sourceDir, ['.playwright', 'scripts', 'stealth.js'], 'file');
  if (!initLeafCheck.safe) {
    return { result: 'rejected-unsafe' };
  }

  const safeScriptsDir = await ensureSafeSubdirChain(sourceDir, ['.playwright', 'scripts']);
  if (safeScriptsDir === undefined) {
    return { result: 'rejected-unsafe' };
  }
  const safePlaywrightDir = path.dirname(safeScriptsDir);
  const initScriptPath = path.join(safeScriptsDir, 'stealth.js');
  const configPath = path.join(safePlaywrightDir, 'cli.config.json');

  await atomicWrite(initScriptPath, STEALTH_INIT_SCRIPT);
  await atomicWrite(configPath, JSON.stringify(buildStealthConfig(initScriptPath), null, 2));
  return { result: 'wrote', configPath };
}
