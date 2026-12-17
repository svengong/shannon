// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStudioServer } from './server.js';

export {
  StudioDispatcher,
  StudioValidationError,
  getConcurrencyBoundsSpec,
  validateConcurrencyOverrides,
} from './dispatcher.js';
export { discoverWorkspaceRepoCandidates, StudioRunStore } from './run-store.js';
export {
  executeDockerWorkerRun,
  listConfiguredLlmModels,
  prepareTargetedL2Inputs,
  resolveConfiguredLlmEnv,
  rewriteLocalhostForDocker,
  stageRangeRequiresSourceRepo,
  startManagedMockLlm,
} from './runner.js';
export { createStudioServer, type StudioServerOptions } from './server.js';

interface CliArgs {
  host: string;
  port: number;
  workspacesDir: string;
  overridesDir: string;
  studioStateDir: string;
  promptDir?: string;
  staticDir?: string;
}

function parseCliArgs(argv: readonly string[]): CliArgs {
  const cwd = process.cwd();
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
  const defaultStaticDir = path.join(repoRoot, 'apps', 'studio-web', 'dist');

  const workspacesDir = path.join(cwd, 'workspaces');
  const studioStateDir = path.join(cwd, '.shannon-studio');
  const parsed: CliArgs = {
    host: '127.0.0.1',
    port: 4090,
    workspacesDir,
    studioStateDir,
    overridesDir: path.join(studioStateDir, 'prompt-overrides'),
    ...(fs.existsSync(defaultStaticDir) && { staticDir: defaultStaticDir }),
  };

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const next = argv[i + 1];
    if (flag === '--host' && next !== undefined) {
      parsed.host = next;
      i++;
    } else if (flag === '--port' && next !== undefined) {
      const p = Number(next);
      if (!Number.isInteger(p) || p < 0 || p > 65535) {
        throw new RangeError(`Invalid --port: ${next}`);
      }
      parsed.port = p;
      i++;
    } else if (flag === '--workspaces' && next !== undefined) {
      parsed.workspacesDir = path.resolve(next);
      i++;
    } else if (flag === '--overrides' && next !== undefined) {
      parsed.overridesDir = path.resolve(next);
      i++;
    } else if (flag === '--state-dir' && next !== undefined) {
      parsed.studioStateDir = path.resolve(next);
      i++;
    } else if (flag === '--prompts' && next !== undefined) {
      parsed.promptDir = path.resolve(next);
      i++;
    } else if (flag === '--static' && next !== undefined) {
      parsed.staticDir = path.resolve(next);
      i++;
    }
  }
  return parsed;
}

const isEntrypoint =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  const args = parseCliArgs(process.argv.slice(2));
  const server = createStudioServer({
    workspacesDir: args.workspacesDir,
    overridesDir: args.overridesDir,
    studioStateDir: args.studioStateDir,
    ...(args.promptDir !== undefined && { promptDir: args.promptDir }),
    ...(args.staticDir !== undefined && { staticDir: args.staticDir }),
  });

  server.listen(args.port, args.host, () => {
    const addr = server.address();
    const port = typeof addr === 'object' && addr !== null ? addr.port : args.port;
    console.log(
      JSON.stringify({
        event: 'studio_ready',
        url: `http://${args.host}:${port}`,
        workspacesDir: args.workspacesDir,
        overridesDir: args.overridesDir,
        studioStateDir: args.studioStateDir,
        staticDir: args.staticDir ?? null,
      }),
    );
  });

  const shutdown = (): void => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
