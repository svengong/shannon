import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fail } from '../errors.js';
import { getWorkspacesDir } from '../home.js';

export interface StudioCommandOptions {
  readonly host?: string;
  readonly port?: string;
  readonly workspacesDir?: string;
  readonly overridesDir?: string;
}

function resolveRepoPackagePath(relPathFromRepo: string): string | undefined {
  const fromCwd = path.resolve(relPathFromRepo);
  if (fs.existsSync(fromCwd)) return fromCwd;

  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  for (const relBase of ['../..', '../../..', '../../../..']) {
    const candidate = path.resolve(moduleDir, relBase, relPathFromRepo);
    if (fs.existsSync(candidate)) return candidate;
  }
  return undefined;
}

export async function studio(options: StudioCommandOptions): Promise<void> {
  const serverEntry = resolveRepoPackagePath(path.join('apps', 'studio-server', 'dist', 'index.js'));
  if (!serverEntry) {
    fail('Shannon Studio server is not built yet. Run "pnpm run build" from the repository root first.');
  }

  const host = options.host?.trim() || '127.0.0.1';
  const port = options.port?.trim() || '4090';
  const workspacesDir = options.workspacesDir ? path.resolve(options.workspacesDir) : getWorkspacesDir();
  const overridesDir = options.overridesDir
    ? path.resolve(options.overridesDir)
    : path.resolve(workspacesDir, '..', '.shannon-studio', 'prompt-overrides');
  const staticDir = resolveRepoPackagePath(path.join('apps', 'studio-web', 'dist'));

  const args = [
    serverEntry,
    '--host',
    host,
    '--port',
    port,
    '--workspaces',
    workspacesDir,
    '--overrides',
    overridesDir,
    ...(staticDir ? ['--static', staticDir] : []),
  ];

  console.log(`Starting Shannon Studio at http://${host}:${port}`);
  console.log(`  workspaces: ${workspacesDir}`);
  console.log(`  overrides:  ${overridesDir}`);
  if (staticDir) {
    console.log(`  ui assets:  ${staticDir}`);
  }

  await new Promise<void>((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      stdio: 'inherit',
      env: process.env,
    });

    const forwardSig = (sig: NodeJS.Signals): void => {
      if (!child.killed) {
        child.kill(sig);
      }
    };
    process.once('SIGINT', () => forwardSig('SIGINT'));
    process.once('SIGTERM', () => forwardSig('SIGTERM'));

    child.on('error', reject);
    child.on('exit', (code) => {
      if (code && code !== 0) {
        process.exitCode = code;
      }
      resolve();
    });
  });
}
