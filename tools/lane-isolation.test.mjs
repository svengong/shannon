// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { registerHooks } from 'node:module';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';

/**
 * The worker compiles with `.js` specifiers; `node --test` runs the sources directly, so a `.ts`
 * parent asking for `./x.js` must be served the TypeScript source next to it. Registered here (and
 * only for TypeScript parents) so the acceptance tests can import the REAL tool implementations
 * instead of re-deriving their behaviour from the policy alone.
 */
registerHooks({
  resolve(specifier, context, next) {
    const fromTypeScript = (context.parentURL ?? '').endsWith('.ts');
    if (fromTypeScript && specifier.endsWith('.js') && (specifier.startsWith('./') || specifier.startsWith('../'))) {
      try {
        return next(`${specifier.slice(0, -3)}.ts`, context);
      } catch (error) {
        if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error;
      }
    }
    return next(specifier, context);
  },
});

const {
  lanePrivateRoot,
  lanePublishedNames,
  laneWorkspace,
} = await import('../apps/worker/src/services/lane-workspace.ts');
const { desiredExploitShards, LaneSlotPool, resolveLaneConcurrencyBudget, shouldCleanLaneWorkspace } = await import(
  '../apps/worker/src/types/lane-scheduling.ts'
);
const {
  confineLaneCommand,
  ENCLAVE_DEV_SHM_SIZE_BYTES,
  LANE_ENCLAVE_FILESYSTEM_CAPABILITY,
  LANE_ENCLAVE_FULL_CAPABILITY,
  LANE_ENCLAVE_PID_CAPABILITY,
  laneEnclaveArgs,
  laneEnclaveRequirement,
  lanePersistentEnclaveArgs,
  normalizeMaskedDirs,
  probeLaneEnclave,
  resetLaneEnclaveProbe,
} = await import('../apps/worker/src/services/lane-enclave.ts');
const { deriveAgentStates, derivePipeline } = await import('../apps/cli/src/scan/derive.ts');
const { writePlaywrightStealthConfig } = await import('../apps/worker/src/ai/playwright-config-writer.ts');
const { loadPrompt } = await import('../apps/worker/src/services/prompt-manager.ts');
const { resolveExecutionBoundary } = await import('../apps/worker/src/services/execution-boundary.ts');
const { LANE_SHARED_DELIVERABLES, laneToolPolicy, resolveSafeContainedPath } = await import(
  '../apps/worker/src/services/lane-tool-policy.ts'
);
const { createLaneSessionBoundary, createLaneToolOverrides } = await import('../apps/worker/src/ai/pi/lane-tools.ts');
const { getAgentPrefix } = await import('../apps/worker/src/ai/output-formatters.ts');
const { laneInstance, laneInstanceCollectorName, laneInstanceQueueName } = await import(
  '../apps/worker/src/types/lane-instance.ts'
);

const execFileAsync = promisify(execFile);

const scratchDirs = [];
after(async () => {
  await Promise.all(scratchDirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

/**
 * Fixtures must NOT live under the system temp directory.
 *
 * The confinement masks `/tmp` with an empty tmpfs, because that is where the worker's own scratch
 * data lives. A fixture inside it would be invisible for a reason that has nothing to do with the
 * boundary under test — "the sibling queue could not be read" would pass even if the mask did
 * nothing at all — so the base is an explicit, overridable location outside the temp tree.
 */
const FIXTURE_BASE =
  process.env.LANE_ISOLATION_FIXTURE_ROOT ?? path.join(homedir(), '.cache', 'shannon-lane-isolation-tests');

async function scratch(prefix) {
  await mkdir(FIXTURE_BASE, { recursive: true });
  const dir = await mkdtemp(path.join(FIXTURE_BASE, prefix));
  scratchDirs.push(dir);
  return dir;
}

function workspaceFor(overrides = {}) {
  return laneWorkspace({
    repositoryRoot: '/srv/scan/repo',
    deliverablesDir: '/srv/scan/repo/.shannon/deliverables',
    privateRoot: '/srv/scan/audit/run-1/.shannon/lane-private',
    vulnClass: 'injection',
    ...overrides,
  });
}

describe('lane workspace tiers', () => {
  it('keeps every instance-private path outside the scanned repository', () => {
    const workspace = workspaceFor();
    const repositoryRoot = '/srv/scan/repo';

    for (const instanceKey of ['injection-instance-1', 'injection-instance-2']) {
      for (const file of [
        workspace.instanceDir(instanceKey),
        workspace.instanceQueuePath(instanceKey),
        workspace.instanceCollectorPath(instanceKey),
      ]) {
        const relative = path.relative(repositoryRoot, file);
        assert.ok(
          relative.startsWith('..') || path.isAbsolute(relative),
          `${file} must not sit inside the scanned repository (got ${relative})`,
        );
      }
    }
  });

  it('keeps every class under one private root, which is what the enclosure masks', () => {
    // The private root is shared by every class in one scan. It is also the ONLY mount point the
    // enclosure masks, so masking it hides the siblings of a class, the leftovers of an abandoned
    // plan and the classes that have not started yet in a single argument — there is nothing left to
    // enumerate, and nothing a later class can make appear behind our back.
    const injection = workspaceFor({ vulnClass: 'injection' });
    const xss = workspaceFor({ vulnClass: 'xss' });

    assert.equal(injection.privateRoot, '/srv/scan/audit/run-1/.shannon/lane-private');
    assert.equal(xss.privateRoot, injection.privateRoot, 'one mount point, shared by the whole scan');

    for (const workspace of [injection, xss]) {
      for (const index of [1, 2, 3]) {
        const key = `${workspace.vulnClass}-instance-${index}`;
        for (const file of [workspace.instanceDir(key), workspace.instanceQueuePath(key), workspace.instanceCollectorPath(key)]) {
          const relative = path.relative(workspace.privateRoot, file);
          assert.ok(!relative.startsWith('..') && !path.isAbsolute(relative), `${file} must be inside ${workspace.privateRoot}`);
        }
      }
    }

    // Two classes never share an instance directory: the key carries the class.
    assert.notEqual(injection.instanceDir('injection-instance-1'), xss.instanceDir('injection-instance-1'));
  });

  it('refuses an instance key that is not one, and never resolves a path from it', () => {
    const workspace = workspaceFor({ vulnClass: 'injection' });

    for (const attempt of ['../etc', 'xss/../../..', 'XSS-instance-1', 'injection-instance-0', 'injection-instance-', '']) {
      assert.throws(() => workspace.instanceDir(attempt), RangeError, `${attempt} must not resolve to a path`);
    }
    // The class comes from the workspace, the key only names the instance inside it.
    assert.equal(
      workspaceFor({ vulnClass: 'xss' }).instanceDir('xss-instance-2'),
      '/srv/scan/audit/run-1/.shannon/lane-private/xss/xss-instance-2',
    );
  });

  it('gives each instance a directory and file names of its own', () => {
    const workspace = workspaceFor();
    const keys = Array.from({ length: 5 }, (_, index) => `injection-instance-${index + 1}`);

    const dirs = keys.map((key) => workspace.instanceDir(key));
    const queues = keys.map((key) => workspace.instanceQueuePath(key));
    const collectors = keys.map((key) => workspace.instanceCollectorPath(key));

    for (const group of [dirs, queues, collectors]) {
      assert.equal(new Set(group).size, keys.length, 'paths must be unique per instance');
    }
    assert.equal(
      path.basename(workspace.instanceQueuePath('injection-instance-2')),
      'injection-instance-2_exploitation_queue.json',
    );
    assert.equal(
      path.basename(workspace.instanceCollectorPath('injection-instance-3')),
      'injection-instance-3_exploit_collector.json',
    );
    assert.ok(
      queues.every((queue) => !path.basename(queue).startsWith('injection_')),
      'an instance queue must not wear the class name',
    );
  });

  it('publishes one collector, one evidence file and one receipt per class', () => {
    const workspace = workspaceFor();
    assert.deepEqual(
      workspace.publishedPaths().map((file) => path.basename(file)),
      [
        'injection_exploit_collector.json',
        'injection_exploitation_evidence.md',
        'injection_exploit_receipt.json',
      ],
    );
    assert.deepEqual(lanePublishedNames('miscellaneous'), {
      collector: 'miscellaneous_exploit_collector.json',
      evidence: 'miscellaneous_exploitation_evidence.md',
      receipt: 'miscellaneous_exploit_receipt.json',
    });
  });

  it('never lets an instance artifact collide with a published one', () => {
    const workspace = workspaceFor();
    const published = new Set(workspace.publishedPaths().map((file) => path.basename(file)));

    for (const instanceKey of ['injection-instance-1', 'xss-instance-5']) {
      const own = [
        path.basename(workspace.instanceQueuePath(instanceKey)),
        path.basename(workspace.instanceCollectorPath(instanceKey)),
      ];
      for (const name of own) assert.ok(!published.has(name), `${name} collides with a class artifact`);
    }
  });

  it('names published class files identically to lanePublishedNames', () => {
    const workspace = workspaceFor();
    const names = lanePublishedNames('injection');
    assert.equal(path.basename(workspace.publishedCollectorPath()), names.collector);
    assert.equal(path.basename(workspace.publishedEvidencePath()), names.evidence);
    assert.equal(path.basename(workspace.publishedReceiptPath()), names.receipt);
  });

  it('refuses a name that is not an instance key instead of inventing a directory', () => {
    const workspace = workspaceFor();
    for (const bad of ['injection-exploit', 'injection-instance-0', 'injection-instance-01', '../escape']) {
      assert.throws(() => workspace.instanceDir(bad), /Lane instance key/);
    }
  });

  it('names instance files the same way the instance identity does', () => {
    // Two modules spell these names: `types/lane-instance` (what an execution calls itself) and
    // `services/lane-workspace` (where it may write). A divergence would put an instance's queue
    // where nothing looks for it, so the spellings are bound here rather than trusted.
    const workspace = workspaceFor();
    for (const index of [1, 2, 5]) {
      const instance = laneInstance('injection', index);
      const key = `injection-instance-${index}`;
      assert.equal(path.basename(workspace.instanceQueuePath(key)), laneInstanceQueueName(instance));
      assert.equal(path.basename(workspace.instanceCollectorPath(key)), laneInstanceCollectorName(instance));
    }
  });

  it('derives the private root from the audit tree, which is outside the repository', () => {
    const root = lanePrivateRoot('/srv/scan/audit/run-1/.shannon');
    assert.equal(root, '/srv/scan/audit/run-1/.shannon/lane-private');
    assert.ok(!root.startsWith('/srv/scan/repo'));
  });
});

describe('lane enclave gate', () => {
  it('does not require a boundary when a class runs as one instance', () => {
    for (const probe of [{ available: true }, { available: false, reason: 'bubblewrap is not installed' }]) {
      assert.deepEqual(laneEnclaveRequirement({ instances: 1, probe }), { required: false });
    }
  });

  it('still requires a PID-isolating boundary for a 1-slot class inside a sharded scan', () => {
    const unavailable = laneEnclaveRequirement({
      instances: 1,
      sharded: true,
      probe: { available: false, reason: 'bubblewrap is not installed' },
    });
    assert.equal(unavailable.required, true);
    assert.match(unavailable.refusal, /process-isolating capability boundary/);

    const fsOnly = laneEnclaveRequirement({
      instances: 1,
      sharded: true,
      probe: { available: true, capability: LANE_ENCLAVE_FILESYSTEM_CAPABILITY },
    });
    assert.equal(fsOnly.required, true);
    assert.match(fsOnly.refusal, /process namespace/);

    assert.deepEqual(
      laneEnclaveRequirement({
        instances: 1,
        sharded: true,
        probe: { available: true, capability: LANE_ENCLAVE_PID_CAPABILITY },
      }),
      { required: true },
    );
  });

  it('requires the boundary as soon as one class runs several instances', () => {
    assert.deepEqual(
      laneEnclaveRequirement({ instances: 2, probe: { available: true, capability: LANE_ENCLAVE_PID_CAPABILITY } }),
      { required: true },
    );
  });

  it('refuses instead of degrading when the boundary is unavailable', () => {
    const gate = laneEnclaveRequirement({
      instances: 3,
      probe: { available: false, reason: 'bubblewrap is not installed' },
    });

    assert.equal(gate.required, true);
    assert.match(gate.refusal, /requires a process-isolating capability boundary/);
    assert.match(gate.refusal, /bubblewrap is not installed/);
    assert.match(gate.refusal, /SHANNON_LANE_INSTANCES=1/);
  });

  it('treats a filesystem-only boundary as unavailable, because instances would share the PID namespace', () => {
    // This rung is exactly what the acceptance harness used to accept while skipping the
    // cross-process checks: the files are invisible, but a sibling is still signallable.
    for (const probe of [
      { available: true, capability: LANE_ENCLAVE_FILESYSTEM_CAPABILITY },
      { available: true },
      { available: true, capability: { pidNamespace: false, privateProc: true } },
    ]) {
      const gate = laneEnclaveRequirement({ instances: 2, probe });
      assert.equal(gate.required, true);
      assert.match(gate.refusal, /process namespace/);
      assert.match(gate.refusal, /SHANNON_LANE_INSTANCES=1/);
    }
  });

  it('treats a probe that could not run as unavailable, with a reason', async () => {
    const probe = await probeLaneEnclave();
    assert.equal(typeof probe.available, 'boolean');
    if (!probe.available) assert.ok((probe.reason ?? '').length > 0, 'an unavailable probe must say why');
  });
});

describe('lane enclave command', () => {
  it('mounts the filesystem read-only and masks the two tiers an instance must not see', () => {
    const args = laneEnclaveArgs({
      repositoryRoot: '/srv/scan/repo',
      maskedDirs: ['/srv/scan/repo/.shannon/deliverables', '/srv/scan/audit/run-1/.shannon/lane-private'],
      privateDir: '/srv/scan/audit/run-1/.shannon/lane-private/injection/injection-instance-1',
      readablePaths: [
        '/srv/scan/repo/.shannon/deliverables/recon_deliverable.md',
        '/srv/scan/repo/.shannon/deliverables/injection_analysis_deliverable.md',
      ],
      command: 'echo hi',
    });

    const paths = (flag, width) =>
      args.reduce((found, value, index) => {
        if (value === flag) found.push(args.slice(index + 1, index + 1 + width));
        return found;
      }, []);

    assert.deepEqual(paths('--ro-bind', 2)[0], ['/', '/']);
    assert.deepEqual(paths('--tmpfs', 1), [
      ['/dev/shm'],
      ['/tmp'],
      ['/srv/scan/repo/.shannon/deliverables'],
      ['/srv/scan/audit/run-1/.shannon/lane-private'],
    ]);
    // This instance's OWN directory is deliberately absent from the mask list: masking it would make
    // the instance's inputs disappear, and it is the one path bound read-write below.
    assert.ok(
      !paths('--tmpfs', 1)
        .flat()
        .includes('/srv/scan/audit/run-1/.shannon/lane-private/injection/injection-instance-1'),
    );
    assert.deepEqual(paths('--bind', 2), [
      [
        '/srv/scan/audit/run-1/.shannon/lane-private/injection/injection-instance-1',
        '/srv/scan/audit/run-1/.shannon/lane-private/injection/injection-instance-1',
      ],
    ]);
    assert.deepEqual(paths('--ro-bind', 2).slice(1), [
      [
        '/srv/scan/repo/.shannon/deliverables/recon_deliverable.md',
        '/srv/scan/repo/.shannon/deliverables/recon_deliverable.md',
      ],
      [
        '/srv/scan/repo/.shannon/deliverables/injection_analysis_deliverable.md',
        '/srv/scan/repo/.shannon/deliverables/injection_analysis_deliverable.md',
      ],
    ]);
  });

  it('masks every hidden directory after binding / read-only, so the masks win', () => {
    const args = laneEnclaveArgs({
      repositoryRoot: '/srv/scan/repo',
      maskedDirs: [
        '/srv/scan/repo/.shannon/deliverables',
        '/srv/scan/audit/lane-private/injection/injection-instance-2',
      ],
      privateDir: '/srv/scan/audit/lane-private/injection/injection-instance-1',
      readablePaths: [],
      command: 'true',
    });
    const roRoot = args.indexOf('--ro-bind');
    const firstMask = args.indexOf('--tmpfs');
    const lastMask = args.lastIndexOf('--tmpfs');
    const privateBind = args.indexOf('--bind');

    assert.ok(roRoot < firstMask, 'every mask must be applied after / is bound');
    assert.ok(lastMask < privateBind, 'the instance directory must be bound after the LAST mask');
  });

  it('masks the CONFIGURED publish directory, never a compiled-in one', () => {
    const root = '/srv/scan/repo';
    const configured = path.join(root, 'evidence', 'published');
    const build = (publishedDir) =>
      laneEnclaveArgs({
        repositoryRoot: root,
        maskedDirs: [publishedDir],
        privateDir: '/tmp/private',
        readablePaths: [],
        command: 'true',
      });
    const maskedDir = (args) => args[args.lastIndexOf('--tmpfs') + 1];

    // The mask tracks the caller's configuration...
    assert.equal(maskedDir(build(configured)), configured);
    assert.equal(maskedDir(build(path.join(root, '.shannon', 'deliverables'))), path.join(root, '.shannon', 'deliverables'));

    // ...and a non-default location is never quietly masked as if it were the default: with
    // `deliverablesSubdir` overridden, a mask derived from a constant would point at a directory
    // the class does not publish into, leaving the real publish directory (and its Git objects)
    // readable inside the very boundary meant to hide them.
    const args = build(configured);
    const tmpfsDirs = args.filter((value, index) => args[index - 1] === '--tmpfs');
    assert.ok(!tmpfsDirs.includes(path.join(root, '.shannon', 'deliverables')));
    assert.equal(tmpfsDirs.length, 3, 'only /dev/shm, /tmp and the publish directory are masked');
  });

  it('keeps the network, drops the controlling terminal and hides sibling processes', () => {
    const args = laneEnclaveArgs({
      repositoryRoot: '/srv/scan/repo',
      maskedDirs: ['/srv/scan/repo/.shannon/deliverables'],
      privateDir: '/tmp/private',
      readablePaths: [],
      command: 'curl -s https://example.test',
    });

    assert.ok(args.includes('--new-session'), 'no controlling terminal (TIOCSTI)');
    assert.ok(args.includes('--die-with-parent'), 'lifetime is bound to the worker');
    assert.ok(args.includes('--unshare-pid'), "the worker's other processes are hidden");
    assert.ok(!args.includes('--unshare-net'), 'exploitation needs the network');
    assert.ok(!args.some((value) => value.startsWith('--unshare-net')), 'no network isolation');
  });

  it('always builds the boundary through an unprivileged user namespace', () => {
    // The worker's container has no setuid bwrap and runs as a non-root user, so every mount below
    // depends on this. Omitting these flags does not weaken the boundary — it prevents it from
    // being created at all ("Creating new namespace failed"), and only a real Linux run shows that.
    const args = laneEnclaveArgs({
      repositoryRoot: '/srv/scan/repo',
      maskedDirs: ['/srv/scan/repo/.shannon/deliverables'],
      privateDir: '/tmp/private',
      readablePaths: [],
      command: 'true',
    });

    assert.equal(args[0], 'bwrap');
    const unshareUser = args.indexOf('--unshare-user');
    assert.ok(unshareUser > 0, 'the user namespace is always unshared');
    assert.equal(args[unshareUser + 1], '--uid');
    assert.equal(args[unshareUser + 2], '0', 'root INSIDE the namespace, unprivileged outside');
  });

  it('drops only the capabilities a host cannot build, never the filesystem tier', () => {
    const build = (capability) =>
      laneEnclaveArgs({
        repositoryRoot: '/srv/scan/repo',
        maskedDirs: ['/srv/scan/repo/.shannon/deliverables'],
        privateDir: '/tmp/private',
        readablePaths: [],
        capability,
        command: 'true',
      });

    const full = build({ pidNamespace: true, privateProc: true });
    assert.ok(full.includes('--unshare-pid'));
    assert.ok(full.includes('--proc'), 'a fresh procfs inside the namespace');

    const pidOnly = build({ pidNamespace: true, privateProc: false });
    assert.ok(pidOnly.includes('--unshare-pid'), 'sibling processes stay out of reach');
    assert.ok(!pidOnly.includes('--proc'), 'a procfs mount is what non-privileged containers refuse');

    const filesystem = build({ pidNamespace: false, privateProc: false });
    assert.ok(!filesystem.includes('--unshare-pid'));
    assert.ok(!filesystem.includes('--proc'));
    // Whatever the process boundary, the file tier is never dropped.
    for (const args of [full, pidOnly, filesystem]) {
      assert.ok(args.includes('--ro-bind'), 'the root stays read-only');
      assert.equal(args.filter((value, index) => args[index - 1] === '--tmpfs').length, 3);
    }
  });

  it('passes the caller command as one argument, never interpolated', () => {
    const command = "curl -s 'https://t.test/?q=$(id)'; echo \"done\"";
    const args = laneEnclaveArgs({
      repositoryRoot: '/srv/scan/repo',
      maskedDirs: ['/srv/scan/repo/.shannon/deliverables'],
      privateDir: '/tmp/private',
      readablePaths: [],
      command,
    });

    assert.equal(args.at(-1), command);
    assert.equal(args.at(-2), '-c', 'the payload is one shell argument');
    assert.equal(args.at(-3), '/bin/bash', 'the confined shell receives it');
    assert.equal(args.filter((value) => value === command).length, 1);
  });

  it('runs the confined command for real when the host can build the boundary', async () => {
    const probe = await probeLaneEnclave();
    if (!probe.available) {
      // The boundary is unavailable on this host; the fail-closed gate is what the suite proves
      // elsewhere. Report rather than skip silently so the reader knows why nothing ran.
      assert.ok((probe.reason ?? '').length > 0);
      return;
    }

    const root = await scratch('lane-enclave-');
    // Recorded so the suite fails loudly if it is ever moved back under /tmp, where the mask on
    // `/tmp` — not the boundary — would be what hides the fixture.
    assert.ok(
      !path.resolve(root).startsWith(`${path.resolve(tmpdir())}${path.sep}`),
      'the fixture must live outside the temp tree the confinement masks',
    );
    const repository = path.join(root, 'repo');
    // A CONFIGURED location, not the default: the point of this fixture is that the mask follows
    // the configured publish directory, whatever it is.
    const deliverables = path.join(repository, 'evidence', 'published');
    const privateRoot = path.join(root, 'audit', '.shannon', 'lane-private');
    const privateDir = path.join(privateRoot, 'injection', 'injection-instance-1');
    const siblingDir = path.join(privateRoot, 'injection', 'injection-instance-2');
    // Residue from an earlier, wider shard plan (three shards, then a two-shard retry).
    const staleDir = path.join(privateRoot, 'injection', 'injection-instance-3');
    const otherClassDir = path.join(privateRoot, 'xss');
    await mkdir(otherClassDir, { recursive: true });
    await writeFile(path.join(otherClassDir, 'xss-instance-1_exploitation_queue.json'), '{"vulnerabilities":[]}\n');
    await mkdir(deliverables, { recursive: true });
    await mkdir(privateDir, { recursive: true });
    await mkdir(siblingDir, { recursive: true });
    await mkdir(staleDir, { recursive: true });
    await writeFile(path.join(deliverables, 'injection_exploitation_queue.json'), '{"vulnerabilities":[]}\n');
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# recon\n');
    await writeFile(path.join(privateDir, 'injection-instance-1_exploitation_queue.json'), '{"vulnerabilities":[]}\n');
    // A sibling's private queue and results, side by side with ours on the same filesystem.
    const siblingQueue = path.join(siblingDir, 'injection-instance-2_exploitation_queue.json');
    const siblingCollector = path.join(siblingDir, 'injection-instance-2_exploit_collector.json');
    await writeFile(siblingQueue, '{"vulnerabilities":[{"vulnerability_id":"SIBLING"}]}\n');
    await writeFile(siblingCollector, '{"vulnerabilities":[{"vulnerability_id":"SIBLING"}]}\n');
    const staleQueue = path.join(staleDir, 'injection-instance-3_exploitation_queue.json');
    await writeFile(staleQueue, '{"vulnerabilities":[{"vulnerability_id":"STALE"}]}\n');

    const run = async (command) => {
      const { file, args } = confineLaneCommand({
        repositoryRoot: repository,
        // What the activity passes: the configured publish directory and the private root this
        // instance's directory sits under. Everything else an instance must not read — siblings,
        // residue from a wider plan, other classes — is inside one of those two trees.
        maskedDirs: [deliverables, privateRoot],
        privateDir,
        readablePaths: [path.join(deliverables, 'recon_deliverable.md')],
        command,
      });
      return execFileAsync(file, args, { cwd: repository });
    };

    // The class queue is invisible: masked, not merely unwritable. The failure is a file access
    // failure (the path does not exist in the sandbox), which is what proves the mask hid it rather
    // than a permission bit or the read-only bind of `/` refusing a write.
    const classQueue = path.join(deliverables, 'injection_exploitation_queue.json');
    await assert.rejects(run(`cat ${classQueue}`), (error) => {
      assert.match(String(error.stderr), /No such file or directory/);
      return true;
    });
    // The publish directory itself is listable and holds EXACTLY the one readable entry the caller
    // allowed in: a tmpfs is a mode-0755 empty directory, so listing must succeed and show the
    // re-bound file rather than fail wholesale.
    const publishListing = await run(`ls -A ${deliverables}`);
    assert.equal(publishListing.stdout.trim(), 'recon_deliverable.md');
    // The instance's own slice is reachable and writable.
    const ownQueue = path.join(privateDir, 'injection-instance-1_exploitation_queue.json');
    await run(`printf 'written' > ${path.join(privateDir, 'collector.json')}`);
    assert.equal(await readFile(path.join(privateDir, 'collector.json'), 'utf8'), 'written');
    assert.equal(await readFile(ownQueue, 'utf8'), '{"vulnerabilities":[]}\n');
    // A sibling instance's private directory is invisible too: it sits outside the repository, so
    // the read-only bind of / would otherwise leave it readable by absolute path, and one instance
    // could read — or overwrite — another's assignment and results. The whole tree is masked, so the
    // directory is not even an empty listing: it does not exist.
    await assert.rejects(run(`cat ${siblingQueue}`), 'a sibling queue must not be readable');
    await assert.rejects(run(`cat ${siblingCollector}`), 'a sibling collector must not be readable');
    await assert.rejects(run(`ls -A ${siblingDir}`), 'a sibling directory must not be listable');
    // Residue from a WIDER shard plan is the same story, and this is why the mask is the root rather
    // than the siblings this run happens to have planned: index 3 has no record in this run and is
    // still unreachable, without anybody having enumerated it.
    await assert.rejects(run(`cat ${staleQueue}`), 'residue from a wider shard plan must not be readable');
    // Another CLASS's private queue is just as unreachable: it is a sibling on the same filesystem.
    await assert.rejects(
      run(`cat ${path.join(otherClassDir, 'xss-instance-1_exploitation_queue.json')}`),
      "another class's queue must not be readable",
    );
    // Our own directory survives the masking of its root, which is what makes the boundary usable.
    assert.equal(
      await readFile(ownQueue, 'utf8'),
      '{"vulnerabilities":[]}\n',
      'our own queue is still there after its root was masked',
    );
    // The repository itself is readable, so source analysis still works.
    const recon = await run(`cat ${path.join(deliverables, 'recon_deliverable.md')}`);
    assert.equal(recon.stdout, '# recon\n');
  });

  it('restores the cached probe after a test overrides it', async () => {
    resetLaneEnclaveProbe({ available: true });
    assert.deepEqual(await probeLaneEnclave(), { available: true });
    resetLaneEnclaveProbe();
    const real = await probeLaneEnclave();
    assert.equal(typeof real.available, 'boolean');
  });

  it('normalizes and collapses nested masked directories parent-first', () => {
    const collapsed = normalizeMaskedDirs([
      '/app/workspaces/ws-1/.shannon/lane-private',
      '/repos/repo/.shannon/deliverables/',
      '/app/workspaces/ws-1/.shannon',
      '/app/workspaces',
      '/repos/repo/.shannon/deliverables',
    ]);
    assert.deepEqual(collapsed, ['/app/workspaces', '/repos/repo/.shannon/deliverables']);
  });

  it('masks internalPath workspace alias root when disjoint from repositoryRoot, and blocks internal deliverables in tool policy', async () => {
    const root = await scratch('boundary-dual-mount-');
    const repoPath = path.join(root, 'repos', 'repo');
    const deliverablesDir = path.join(repoPath, '.shannon', 'deliverables');
    const workspacesRoot = path.join(root, 'workspaces');
    const internalPath = path.join(workspacesRoot, 'ws-active', '.shannon');
    const internalDeliverables = path.join(internalPath, 'deliverables');
    const privateRoot = path.join(internalPath, 'lane-private');
    const instanceDir = path.join(privateRoot, 'ssrf', 'ssrf-instance-1');
    const instanceQueue = path.join(instanceDir, 'ssrf-instance-1_exploitation_queue.json');
    const authStatePath = path.join(internalPath, 'auth_state.json');

    await mkdir(deliverablesDir, { recursive: true });
    await mkdir(internalDeliverables, { recursive: true });
    await mkdir(instanceDir, { recursive: true });
    await writeFile(path.join(deliverablesDir, 'recon_deliverable.md'), '# recon\n');
    const leakedViaMount = path.join(internalDeliverables, 'xss_exploitation_evidence.md');
    await writeFile(leakedViaMount, '# xss evidence\n');
    await writeFile(instanceQueue, '{"vulnerabilities":[]}\n');
    await writeFile(authStatePath, '{"cookies":[]}\n');

    resetLaneEnclaveProbe({ available: true, capability: LANE_ENCLAVE_FULL_CAPABILITY });
    try {
      const resolved = await resolveExecutionBoundary({
        mode: 'sharded-exploit',
        agentName: 'ssrf-exploit',
        repoPath,
        deliverablesDir,
        internalPath,
        authStatePath,
        privateRoot,
        instanceDir,
        instanceQueue,
        capability: LANE_ENCLAVE_FULL_CAPABILITY,
        logger: { trace: () => {}, debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
      });
      assert.ok(resolved !== undefined);
      const bashTool = resolved.boundary.tools.find((t) => t.name === 'bash');
      const readTool = resolved.boundary.tools.find((t) => t.name === 'read');
      assert.ok(bashTool !== undefined && readTool !== undefined);

      // In-process tool policy must block reading internalPath/deliverables/* and session.json.
      await assert.rejects(
        readTool.execute('r-leak', { path: leakedViaMount }),
        /Blocked by lane isolation/,
      );
      await assert.rejects(
        readTool.execute('r-sess', { path: path.join(internalPath, 'session.json') }),
        /Blocked by lane isolation/,
      );
      // Shared deliverables and own instance queue must remain readable via readTool.
      await readTool.execute('r-own', { path: instanceQueue });
      await readTool.execute('r-shared', { path: path.join(deliverablesDir, 'recon_deliverable.md') });

      // Shell enclave specification must mask the disjoint workspaces root (which covers
      // internalPath & sibling workspaces) as well as deliverablesDir, without masking repoPath, and
      // re-bind the container-local auth_state.json snapshot after masks.
      const enclaveArgs = lanePersistentEnclaveArgs(resolved.boundary.enclosure, 'pass');
      const authMount = resolved.boundary.enclosure.bindMounts?.find((m) => m.target === authStatePath);
      assert.ok(authMount, 'authStatePath snapshot mount must exist');
      const copiedAuthPath = authMount.source;
      assert.equal(
        copiedAuthPath.startsWith(tmpdir()),
        true,
        'sharded-exploit snapshot inputs must live in container-local tmpdir instead of host instanceDir',
      );
      const indexOfSizeShm = enclaveArgs.findIndex(
        (val, i) =>
          val === '--size' &&
          enclaveArgs[i + 1] === String(ENCLAVE_DEV_SHM_SIZE_BYTES) &&
          enclaveArgs[i + 2] === '--tmpfs' &&
          enclaveArgs[i + 3] === '/dev/shm',
      );
      const indexOfPair = (flag, target) =>
        enclaveArgs.findIndex((val, i) => val === flag && enclaveArgs[i + 1] === target);
      const indexOfRoBind = (src, target) =>
        enclaveArgs.findIndex((val, i) => val === '--ro-bind' && enclaveArgs[i + 1] === src && enclaveArgs[i + 2] === target);
      assert.notEqual(indexOfSizeShm, -1);
      assert.notEqual(indexOfPair('--tmpfs', '/dev/shm'), -1);
      assert.notEqual(indexOfPair('--tmpfs', workspacesRoot), -1);
      assert.notEqual(indexOfPair('--tmpfs', deliverablesDir), -1);
      assert.notEqual(indexOfRoBind(copiedAuthPath, authStatePath), -1);
      assert.ok(
        indexOfRoBind(copiedAuthPath, authStatePath) > indexOfPair('--tmpfs', workspacesRoot),
        'copied authStatePath --ro-bind must come after the workspaces tmpfs mask',
      );
      assert.equal(
        resolved.boundary.enclosure.runtimeTmpDir.startsWith(tmpdir()),
        true,
        'sharded-exploit runtimeTmpDir must be container-local',
      );
      await resolved.boundary.dispose?.();
    } finally {
      resetLaneEnclaveProbe();
    }
  });
});

describe('lane tool policy', () => {
  async function policyFixture() {
    const root = await scratch('lane-policy-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const privateDir = path.join(root, 'audit', '.shannon', 'lane-private', 'injection', 'injection-instance-1');
    await mkdir(deliverables, { recursive: true });
    await mkdir(privateDir, { recursive: true });
    await mkdir(path.join(repository, 'src'), { recursive: true });
    await writeFile(path.join(repository, 'src', 'app.ts'), 'export const x = 1;\n');
    for (const name of LANE_SHARED_DELIVERABLES) {
      await writeFile(path.join(deliverables, name), `# ${name}\n`);
    }
    const ownQueue = path.join(privateDir, 'injection-instance-1_exploitation_queue.json');
    await writeFile(ownQueue, '{"vulnerabilities":[]}\n');
    const policy = await laneToolPolicy({ repositoryRoot: repository, deliverablesDir: deliverables, privateDir, ownQueuePath: ownQueue });
    return { root, repository, deliverables, privateDir, ownQueue, policy };
  }

  it('lets an instance read the scanned tree and the shared inputs', async () => {
    const { repository, deliverables, policy } = await policyFixture();
    for (const target of [path.join(repository, 'src', 'app.ts'), path.join(deliverables, 'recon_deliverable.md')]) {
      assert.equal((await policy.checkRead(target)).allowed, true, target);
    }
  });

  it('refuses the class queue, a sibling slice and every published artifact', async () => {
    const { deliverables, policy } = await policyFixture();
    for (const name of [
      'injection_exploitation_queue.json',
      'injection_exploitation_queue.shard-2.json',
      'injection_exploit_collector.json',
      'injection_exploitation_evidence.md',
      'injection_exploit_receipt.json',
    ]) {
      const decision = await policy.checkRead(path.join(deliverables, name));
      assert.equal(decision.allowed, false, name);
      assert.ok(decision.reason.length > 0);
    }
  });

  it("allows this instance's own queue even though it is a queue file", async () => {
    const { ownQueue, policy } = await policyFixture();
    assert.equal((await policy.checkRead(ownQueue)).allowed, true);
  });

  it('is not fooled by a relative traversal that names a denied file', async () => {
    const { repository, deliverables, policy } = await policyFixture();
    const disguised = path.relative(repository, path.join(deliverables, 'injection_exploit_collector.json'));
    const decision = await policy.checkRead(`${path.join(repository, 'src')}/../${disguised}`);
    assert.equal(decision.allowed, false, 'a parent segment must not launder a denied path');
  });

  it('is not fooled by a symlink pointing at a denied file', async () => {
    const { repository, deliverables, policy } = await policyFixture();
    const link = path.join(repository, 'src', 'innocent.md');
    await symlink(path.join(deliverables, 'injection_exploitation_evidence.md'), link);
    const decision = await policy.checkRead(link);
    assert.equal(decision.allowed, false, 'the resolved target decides, not the link name');
  });

  it('confines writes to the instance directory', async () => {
    const { repository, deliverables, privateDir, policy } = await policyFixture();
    assert.equal((await policy.checkWrite(path.join(privateDir, 'collector.json'))).allowed, true);
    for (const target of [
      path.join(deliverables, 'injection_exploit_collector.json'),
      path.join(repository, 'src', 'app.ts'),
    ]) {
      assert.equal((await policy.checkWrite(target)).allowed, false, target);
    }
  });

  it('refuses a path outside the repository and the instance directory', async () => {
    const { policy } = await policyFixture();
    assert.equal((await policy.checkRead('/etc/passwd')).allowed, false);
  });

  it('hides sibling queues and published artifacts from a directory listing', async () => {
    const { deliverables, policy } = await policyFixture();
    const entries = [
      'recon_deliverable.md',
      'injection_exploitation_queue.json',
      'injection_exploitation_queue.shard-2.json',
      'injection_exploit_collector.json',
      'injection_exploitation_evidence.md',
      'injection_exploit_receipt.json',
    ];
    assert.deepEqual(policy.listableEntries(deliverables, entries), ['recon_deliverable.md']);
  });
});
describe('lane tool set', () => {
  // The real tools, driven the way the agent drives them. Every case here is a resource the class's
  // canonical tier holds; a session that can open one of them can either duplicate a sibling's work
  // or report evidence it did not gather.
  async function toolFixture() {
    const root = await scratch('lane-tools-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const privateDir = path.join(root, 'audit', '.shannon', 'lane-private', 'injection', 'injection-instance-1');
    await mkdir(deliverables, { recursive: true });
    await mkdir(privateDir, { recursive: true });
    await mkdir(path.join(repository, 'src', 'nested'), { recursive: true });
    await writeFile(path.join(repository, 'src', 'app.ts'), 'export const x = 1;\nexport const y = 2;\n');
    await writeFile(path.join(repository, 'src', 'nested', 'deep.ts'), 'export const z = 3;\n');
    for (const name of LANE_SHARED_DELIVERABLES) {
      await writeFile(path.join(deliverables, name), `# ${name}\n`);
    }
    // Fabricated class-tier evidence: what a sibling or a previous class run publishes.
    await writeFile(
      path.join(deliverables, 'injection_exploitation_queue.json'),
      `${JSON.stringify({ vulnerabilities: [{ ID: 'INJ-99', vulnerability_type: 'Leaked' }] })}\n`,
    );
    await writeFile(
      path.join(deliverables, 'injection_exploit_collector.json'),
      '[{"vulnerability_id":"INJ-99","status":"exploited"}]\n',
    );
    const ownQueue = path.join(privateDir, 'injection-instance-1_exploitation_queue.json');
    await writeFile(
      ownQueue,
      `${JSON.stringify({ vulnerabilities: [{ ID: 'INJ-01', vulnerability_type: 'Own' }] })}\n`,
    );
    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
      privateDir,
      ownQueuePath: ownQueue,
    });
    const tools = new Map(createLaneToolOverrides({ cwd: repository, policy }).map((tool) => [tool.name, tool]));
    const call = async (name, params) => {
      const tool = tools.get(name);
      assert.ok(tool, `${name} must be in the lane tool set`);
      return tool.execute(`${name}-call`, params);
    };
    return { root, repository, deliverables, privateDir, ownQueue, call };
  }

  it('reads the scanned tree and this instance assignment, and nothing of the class tier', async () => {
    const { call, ownQueue } = await toolFixture();

    const source = await call('read', { path: 'src/app.ts' });
    assert.match(source.content[0].text, /export const x = 1/);

    const own = await call('read', { path: ownQueue });
    assert.match(own.content[0].text, /INJ-01/);

    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploitation_queue.json' }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploit_collector.json' }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploitation_evidence.md' }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploit_receipt.json' }), /Blocked/);
    // An absolute path is not a way around the same decision.
    await assert.rejects(call('read', { path: '/etc/passwd' }), /Blocked/);
  });

  it('lists only what the instance may read, so a sibling is invisible rather than refused', async () => {
    const { call } = await toolFixture();

    const listed = await call('ls', { path: '.shannon/deliverables' });
    const names = listed.content[0].text.split('\n');
    assert.deepEqual(names.sort(), [...LANE_SHARED_DELIVERABLES].sort());
    assert.ok(!names.includes('injection_exploitation_queue.json'));
    assert.ok(!names.includes('injection_exploit_collector.json'));
  });

  it('filters findings and globs through the same decision as reads', async () => {
    const { call } = await toolFixture();

    const found = await call('grep', { pattern: 'export const', path: 'src' });
    assert.match(found.content[0].text, /src\/app\.ts/);
    assert.match(found.content[0].text, /src\/nested\/deep\.ts/);

    const globbed = await call('glob', { pattern: 'src/**/*.ts' });
    assert.match(globbed.content[0].text, /app\.ts/);
    assert.ok(!globbed.content[0].text.includes('deliverables'), 'the class tier must not appear in a walk');
  });

  it('writes and edits only inside the instance directory', async () => {
    const { call, privateDir, repository } = await toolFixture();

    const note = path.join(privateDir, 'notes.md');
    await call('write', { path: note, content: 'collected\n' });
    assert.equal(await readFile(note, 'utf8'), 'collected\n');

    await assert.rejects(
      call('write', { path: path.join(repository, 'src', 'injected.ts'), content: 'x\n' }),
      /Blocked/,
    );
    await assert.rejects(
      call('write', { path: '.shannon/deliverables/injection_exploitation_evidence.md', content: 'forged\n' }),
      /Blocked/,
    );
  });

  it('confines a read-only analysis agent from pre-existing lane-private files and symlinks', async () => {
    // P1 regression: a resumed scan preserves lane-private/ from an earlier partial failure. A
    // normal analysis agent built with a read-only analysis boundary (no privateDir) must be
    // blocked from reading, listing, grepping, globbing, or writing pre-existing private files,
    // while still reading source files and shared deliverables.
    const { root, repository, deliverables, privateDir, ownQueue } = await toolFixture();
    const privateRoot = path.dirname(path.dirname(privateDir));
    const harmlessLeftover = path.join(privateDir, 'harmless-leftover.txt');
    await writeFile(harmlessLeftover, 'preserved-private-artifact\n');
    const sneakyLink = path.join(repository, 'src', 'leftover-link.txt');
    await symlink(harmlessLeftover, sneakyLink);

    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
    });
    const tools = new Map(createLaneToolOverrides({ cwd: repository, policy }).map((tool) => [tool.name, tool]));
    const call = (name, params) => tools.get(name).execute(`${name}-call`, params);

    // Allowed: scanned repo source + shared recon deliverable.
    const source = await call('read', { path: 'src/app.ts' });
    assert.match(source.content[0].text, /export const x = 1/);
    const recon = await call('read', { path: '.shannon/deliverables/recon_deliverable.md' });
    assert.match(recon.content[0].text, /# recon/);

    // Blocked: pre-existing lane-private files (direct, traversal, symlink), queues, writes.
    await assert.rejects(call('read', { path: harmlessLeftover }), /Blocked/);
    await assert.rejects(call('read', { path: ownQueue }), /Blocked/);
    await assert.rejects(call('read', { path: 'src/leftover-link.txt' }), /Blocked/);
    await assert.rejects(call('read', { path: path.relative(repository, harmlessLeftover) }), /Blocked/);
    await assert.rejects(call('ls', { path: privateRoot }), /Blocked/);
    await assert.rejects(call('ls', { path: privateDir }), /Blocked/);
    await assert.rejects(call('grep', { pattern: 'preserved-private', path: privateRoot }), /Blocked/);
    await assert.rejects(call('glob', { pattern: '**/*', path: privateRoot }), /Blocked/);
    await assert.rejects(call('write', { path: harmlessLeftover, content: 'overwrite\n' }), /Blocked/);
    await assert.rejects(call('write', { path: path.join(repository, 'src', 'new.ts'), content: 'x\n' }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploitation_queue.json' }), /Blocked/);

    // Enclave argv for analysis omits --bind privateDir while masking both publishDir and privateRoot.
    const argv = laneEnclaveArgs({
      repositoryRoot: repository,
      maskedDirs: [deliverables, privateRoot],
      readablePaths: [path.join(deliverables, 'recon_deliverable.md')],
      command: 'true',
    });
    assert.ok(argv.includes('--tmpfs'));
    assert.ok(argv.includes(privateRoot));
    assert.equal(argv.includes('--bind'), false, 'read-only analysis enclave must not re-bind any private directory');
    assert.ok(root.length > 0);
  });

  it('confines the report agent to published report inputs and report-meta staging while blocking lane-private', async () => {
    // P1 regression: partial runs preserve lane-private/ and proceed to report generation.
    // The report boundary must expose ONLY published report inputs + dedicated reportMetaDir while
    // blocking lane-private, queues, collectors, receipts, and direct writes into deliverablesDir.
    const { root, repository, deliverables, privateDir, ownQueue } = await toolFixture();
    const privateRoot = path.dirname(path.dirname(privateDir));
    const harmlessLeftover = path.join(privateDir, 'harmless-leftover.txt');
    await writeFile(harmlessLeftover, 'preserved-private-artifact\n');
    const sneakyLink = path.join(repository, 'src', 'report-leftover-link.txt');
    await symlink(harmlessLeftover, sneakyLink);

    const assembledReport = path.join(deliverables, 'comprehensive_security_assessment_report.input.md');
    await writeFile(assembledReport, '# Assembled Report\n### INJ-01: SQL Injection\n');
    const reportMetaBaseDir = path.join(root, 'audit', '.shannon', 'report-meta');
    const reportMetaDir = path.join(reportMetaBaseDir, 'attempt-1-test');
    await mkdir(reportMetaDir, { recursive: true });

    const allowedDeliverables = [
      'comprehensive_security_assessment_report.input.md',
      'pre_recon_deliverable.md',
      'recon_deliverable.md',
    ];
    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
      allowedDeliverables,
      writableDirs: [reportMetaDir],
      allowedExternalRoots: [reportMetaBaseDir],
      deniedRoots: [privateRoot],
    });
    const tools = new Map(createLaneToolOverrides({ cwd: repository, policy }).map((tool) => [tool.name, tool]));
    const call = (name, params) => tools.get(name).execute(`${name}-call`, params);

    // Allowed: published report inputs + writing report metadata into dedicated staging dir.
    const assembled = await call('read', { path: '.shannon/deliverables/comprehensive_security_assessment_report.input.md' });
    assert.match(assembled.content[0].text, /INJ-01/);
    const preRecon = await call('read', { path: '.shannon/deliverables/pre_recon_deliverable.md' });
    assert.match(preRecon.content[0].text, /pre_recon_deliverable/);
    const listed = await call('ls', { path: '.shannon/deliverables' });
    assert.deepEqual(listed.content[0].text.split('\n').sort(), [...allowedDeliverables].sort());

    const metaFile = path.join(reportMetaDir, 'report.json');
    await call('write', { path: metaFile, content: '{"report_meta":{"target":"https://example.test"}}\n' });
    assert.match(await readFile(metaFile, 'utf8'), /example\.test/);

    // Blocked: lane-private (direct, traversal, symlink), queues, collectors, non-report deliverables, direct deliverables writes.
    await assert.rejects(call('read', { path: harmlessLeftover }), /Blocked/);
    await assert.rejects(call('read', { path: ownQueue }), /Blocked/);
    await assert.rejects(call('read', { path: 'src/report-leftover-link.txt' }), /Blocked/);
    await assert.rejects(call('ls', { path: privateRoot }), /Blocked/);
    await assert.rejects(call('grep', { pattern: 'preserved-private', path: privateRoot }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploitation_queue.json' }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_exploit_collector.json' }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/injection_analysis_deliverable.md' }), /Blocked/);
    await assert.rejects(
      call('write', { path: '.shannon/deliverables/report.json', content: '{"tampered":true}\n' }),
      /Blocked/,
    );

    const argv = laneEnclaveArgs({
      repositoryRoot: repository,
      maskedDirs: [deliverables, privateRoot],
      writableDirs: [reportMetaDir],
      readablePaths: allowedDeliverables.map((name) => path.join(deliverables, name)),
      env: { SHANNON_REPORT_META_DIR: reportMetaDir },
      command: 'set-report-meta --help',
    });
    assert.ok(argv.includes('--setenv'));
    assert.ok(argv.includes('SHANNON_REPORT_META_DIR'));
    assert.ok(argv.includes(reportMetaDir));
    assert.ok(argv.includes(privateRoot));
    assert.ok(argv.includes(assembledReport));
  });

  it('allows pre-recon to persist deliverables/schemas while blocking lane-private and class artifacts', async () => {
    // P2 regression: pre-recon must be able to persist `.shannon/deliverables/schemas/` copies
    // even while confined against preserved `lane-private` files on a resumed workspace.
    const { repository, deliverables, privateDir } = await toolFixture();
    const privateRoot = path.dirname(path.dirname(privateDir));
    const harmlessLeftover = path.join(privateDir, 'harmless-leftover.txt');
    await writeFile(harmlessLeftover, 'preserved-private-artifact\n');
    const schemasDir = path.join(deliverables, 'schemas');
    const scratchpadDir = path.join(repository, '.shannon', 'scratchpad');
    await mkdir(schemasDir, { recursive: true });
    await mkdir(scratchpadDir, { recursive: true });
    const symlinkInsideSchemas = path.join(schemasDir, 'escape-link.txt');
    await symlink(harmlessLeftover, symlinkInsideSchemas);

    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
      allowedDeliverables: [],
      writableDirs: [schemasDir, scratchpadDir],
    });
    const tools = new Map(createLaneToolOverrides({ cwd: repository, policy }).map((tool) => [tool.name, tool]));
    const call = (name, params) => tools.get(name).execute(`${name}-call`, params);

    // Allowed: persisting schemas under `.shannon/deliverables/schemas/` and scratch notes.
    await call('write', { path: '.shannon/deliverables/schemas/openapi.yaml', content: 'openapi: 3.0.3\n' });
    assert.equal(await readFile(path.join(schemasDir, 'openapi.yaml'), 'utf8'), 'openapi: 3.0.3\n');
    await call('write', { path: '.shannon/scratchpad/notes.txt', content: 'scratch\n' });
    assert.equal(await readFile(path.join(scratchpadDir, 'notes.txt'), 'utf8'), 'scratch\n');
    assert.deepEqual((await call('ls', { path: '.shannon/deliverables' })).content[0].text.split('\n'), ['schemas']);

    // Blocked: lane-private, symlink escape inside schemas/, deliverables outside schemas/, queues.
    await assert.rejects(call('read', { path: harmlessLeftover }), /Blocked/);
    await assert.rejects(call('read', { path: '.shannon/deliverables/schemas/escape-link.txt' }), /Blocked/);
    await assert.rejects(
      call('write', { path: '.shannon/deliverables/schemas/escape-link.txt', content: 'tamper\n' }),
      /Blocked/,
    );
    await assert.rejects(
      call('write', { path: '.shannon/deliverables/pre_recon_deliverable.md', content: 'direct\n' }),
      /Blocked/,
    );
    await assert.rejects(
      call('write', { path: '.shannon/deliverables/schemas/injection_exploitation_queue.json', content: '{}\n' }),
      /Blocked/,
    );
    await assert.rejects(call('ls', { path: privateRoot }), /Blocked/);
  });

  it('rejects auxiliary readableDirs and writableDirs when the directory itself is a symlink escaping allowed roots', async () => {
    // P1 regression: an auxiliary directory itself (e.g. `.shannon/deliverables/schemas` or
    // `.shannon/scratchpad`) that is a symlink pointing outside the allowed root MUST be rejected
    // by BOTH `laneToolPolicy` AND `resolveSafeContainedPath` (mount validation), never authorizing
    // the real target for reads or writes.
    const { root, repository, deliverables, privateDir } = await toolFixture();
    const privateRoot = path.dirname(path.dirname(privateDir));
    const outsideDir = path.join(root, 'outside-secret');
    await mkdir(outsideDir, { recursive: true });
    const outsideFile = path.join(outsideDir, 'harmless-outside.txt');
    await writeFile(outsideFile, 'outside-secret-marker\n');
    const leftoverFile = path.join(privateDir, 'harmless-leftover.txt');
    await writeFile(leftoverFile, 'preserved-private-marker\n');

    const schemasSymlink = path.join(deliverables, 'schemas');
    const scratchpadSymlink = path.join(repository, '.shannon', 'scratchpad');
    const privateSymlink = path.join(deliverables, 'private-link');
    await symlink(outsideDir, schemasSymlink);
    await symlink(outsideDir, scratchpadSymlink);
    await symlink(privateDir, privateSymlink);

    // Mount validation helper must reject all three symlinked auxiliary directories.
    assert.equal(
      await resolveSafeContainedPath(schemasSymlink, { allowedRoots: [deliverables], deniedRoots: [privateRoot] }),
      undefined,
    );
    assert.equal(
      await resolveSafeContainedPath(scratchpadSymlink, { allowedRoots: [repository], deniedRoots: [privateRoot] }),
      undefined,
    );
    assert.equal(
      await resolveSafeContainedPath(privateSymlink, { allowedRoots: [deliverables], deniedRoots: [privateRoot] }),
      undefined,
    );
    assert.equal(
      await resolveSafeContainedPath(outsideDir, { allowedRoots: [repository], deniedRoots: [privateRoot] }),
      undefined,
    );

    // Policy must reject reading or writing the symlink target via EITHER the real outside path OR
    // the symlink path inside the repository, and reject an unapproved external dir directly.
    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
      readableDirs: [schemasSymlink, privateSymlink, outsideDir],
      writableDirs: [scratchpadSymlink, privateSymlink, outsideDir],
      deniedRoots: [privateRoot],
    });
    assert.equal((await policy.checkRead(outsideFile)).allowed, false);
    assert.equal((await policy.checkRead(path.join(schemasSymlink, 'harmless-outside.txt'))).allowed, false);
    assert.equal((await policy.checkRead(leftoverFile)).allowed, false);
    assert.equal((await policy.checkRead(path.join(privateSymlink, 'harmless-leftover.txt'))).allowed, false);
    assert.equal((await policy.checkWrite(path.join(outsideDir, 'new.txt'))).allowed, false);
    assert.equal((await policy.checkWrite(path.join(scratchpadSymlink, 'new.txt'))).allowed, false);
    assert.equal((await policy.checkWrite(path.join(privateDir, 'tampered.txt'))).allowed, false);
  });

  it('confines a single-instance exploit policy to its own class queue while blocking sibling queues and lane-private', async () => {
    // P1 regression: resuming a workspace with sharding disabled while `lane-private` remains on disk
    // must still confine the ordinary single-instance exploit agent so it reads only its own class
    // queue and cannot access sibling queues or preserved `lane-private` files.
    const { repository, deliverables, privateDir } = await toolFixture();
    const privateRoot = path.dirname(path.dirname(privateDir));
    const harmlessLeftover = path.join(privateDir, 'harmless-leftover.txt');
    await writeFile(harmlessLeftover, 'preserved-private-marker\n');
    const ownClassQueue = path.join(deliverables, 'injection_exploitation_queue.json');
    const siblingClassQueue = path.join(deliverables, 'xss_exploitation_queue.json');
    await writeFile(siblingClassQueue, '{"vulnerabilities":[{"ID":"XSS-01"}]}\n');

    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
      ownQueuePath: ownClassQueue,
      deniedRoots: [privateRoot],
    });
    assert.equal((await policy.checkRead(ownClassQueue)).allowed, true);
    assert.equal((await policy.checkRead(siblingClassQueue)).allowed, false);
    assert.equal((await policy.checkRead(harmlessLeftover)).allowed, false);
    assert.equal((await policy.checkRead(path.join(deliverables, 'injection_exploit_collector.json'))).allowed, false);
    assert.equal((await policy.checkWrite(ownClassQueue)).allowed, false);
    const visible = policy.listableEntries(deliverables, [
      'recon_deliverable.md',
      'injection_exploitation_queue.json',
      'xss_exploitation_queue.json',
      'injection_exploit_collector.json',
    ]);
    assert.deepEqual(visible, ['recon_deliverable.md', 'injection_exploitation_queue.json']);
  });

  it('denies checkWrite and real write tool when creating missing subdirectories beneath a symlink to a denied dir', async () => {
    // P1 regression: when the immediate parent of a write target does NOT exist yet
    // (`schemas/link-to-denied/missing-sub/pwn.txt`), resolving only 1 parent level previously fell
    // back to the lexical path and allowed `write` to `mkdir -p` and write straight through the
    // symlink in the worker process. Deepest-existing-ancestor resolution + step-by-step non-symlink
    // mkdir + O_NOFOLLOW must deny it while still allowing legitimate nested creates.
    const { root, repository, deliverables, privateDir } = await toolFixture();
    const privateRoot = path.dirname(path.dirname(privateDir));
    const outsideDir = path.join(root, 'outside-denied');
    await mkdir(outsideDir, { recursive: true });
    const schemasDir = path.join(deliverables, 'schemas');
    await mkdir(schemasDir, { recursive: true });

    const dirLink = path.join(schemasDir, 'link-to-denied');
    await symlink(outsideDir, dirLink);
    const danglingLink = path.join(schemasDir, 'dangling-link');
    await symlink(path.join(outsideDir, 'not-yet-created'), danglingLink);

    const policy = await laneToolPolicy({
      repositoryRoot: repository,
      deliverablesDir: deliverables,
      allowedDeliverables: [],
      writableDirs: [schemasDir],
      deniedRoots: [privateRoot],
    });
    const tools = new Map(createLaneToolOverrides({ cwd: repository, policy }).map((tool) => [tool.name, tool]));
    const call = (name, params) => tools.get(name).execute(`${name}-call`, params);

    const nestedThroughLink = '.shannon/deliverables/schemas/link-to-denied/missing-sub/deep/pwn.txt';
    const nestedThroughDangling = '.shannon/deliverables/schemas/dangling-link/missing-sub/pwn.txt';

    assert.equal((await policy.checkWrite(nestedThroughLink)).allowed, false);
    assert.equal((await policy.checkWrite(nestedThroughDangling)).allowed, false);
    await assert.rejects(call('write', { path: nestedThroughLink, content: 'escaped\n' }), /Blocked/);
    await assert.rejects(call('write', { path: nestedThroughDangling, content: 'escaped\n' }), /Blocked/);

    // Verify the worker never created directories or files inside outsideDir.
    await assert.rejects(readFile(path.join(outsideDir, 'missing-sub', 'deep', 'pwn.txt'), 'utf8'));
    await assert.rejects(readFile(path.join(outsideDir, 'not-yet-created', 'missing-sub', 'pwn.txt'), 'utf8'));

    // Legitimate nested subdirectory creation inside authorized `schemas/` still succeeds.
    await call('write', { path: '.shannon/deliverables/schemas/v2/sub/openapi.yaml', content: 'openapi: 3.1.0\n' });
    assert.equal(
      await readFile(path.join(schemasDir, 'v2', 'sub', 'openapi.yaml'), 'utf8'),
      'openapi: 3.1.0\n',
    );
  });
});
describe('lane cleanup decision', () => {
  it('cleans up only a sharded run that failed nothing', () => {
    assert.equal(
      shouldCleanLaneWorkspace({ sharded: true, failedPipelineCount: 0, failedReconciliationCount: 0 }),
      true,
    );
    // The default single-instance path never made the tree, so it must not schedule its removal.
    assert.equal(
      shouldCleanLaneWorkspace({ sharded: false, failedPipelineCount: 0, failedReconciliationCount: 0 }),
      false,
    );
  });

  it('keeps the tree when a fixed class failed', () => {
    assert.equal(
      shouldCleanLaneWorkspace({ sharded: true, failedPipelineCount: 1, failedReconciliationCount: 0 }),
      false,
    );
  });

  it('keeps the tree when only the miscellaneous class failed', () => {
    // The discarded implementation checked the pipeline results alone; the miscellaneous class never
    // appears there, so its inputs were deleted by a run that had already reported itself partial.
    assert.equal(
      shouldCleanLaneWorkspace({ sharded: true, failedPipelineCount: 0, failedReconciliationCount: 1 }),
      false,
    );
    // Post-reconciliation miscellaneous failure (e.g. exploit or outcome persistence failed after
    // reconciliation succeeded) sets failedMiscellaneousCount and/or adds class_pipeline_failed.
    assert.equal(
      shouldCleanLaneWorkspace({
        sharded: true,
        failedPipelineCount: 0,
        failedReconciliationCount: 0,
        failedMiscellaneousCount: 1,
      }),
      false,
    );
    assert.equal(
      shouldCleanLaneWorkspace({
        sharded: true,
        failedPipelineCount: 0,
        failedReconciliationCount: 0,
        partialReasons: [{ code: 'class_pipeline_failed' }],
      }),
      false,
    );
    // Non-class partial reasons (e.g. Capella failed while all 5 fixed lanes succeeded) may still
    // clean the lane-private tree.
    assert.equal(
      shouldCleanLaneWorkspace({
        sharded: true,
        failedPipelineCount: 0,
        failedReconciliationCount: 0,
        partialReasons: [{ code: 'agentic_sast_failed' }],
      }),
      true,
    );
  });
});

describe('lane shared slot pool (global 10 / per-category 3)', () => {
  it('resolves budgets for classic, sharded-default, and explicit caps', () => {
    assert.deepEqual(resolveLaneConcurrencyBudget({}), { globalLimit: 6, perCategoryLimit: 1, sharded: false });
    assert.deepEqual(resolveLaneConcurrencyBudget({ laneInstances: 3 }), {
      globalLimit: 10,
      perCategoryLimit: 3,
      sharded: true,
    });
    assert.deepEqual(resolveLaneConcurrencyBudget({ maxConcurrency: 10, laneInstances: 3 }), {
      globalLimit: 10,
      perCategoryLimit: 3,
      sharded: true,
    });
    assert.deepEqual(resolveLaneConcurrencyBudget({ maxConcurrency: 4, laneInstances: 3 }), {
      globalLimit: 4,
      perCategoryLimit: 3,
      sharded: true,
    });
    assert.equal(desiredExploitShards(3, 1), 1);
    assert.equal(desiredExploitShards(3, 2), 2);
    assert.equal(desiredExploitShards(3, 10), 3);
  });

  it('allocates 3+3+3+1 = 10 globally and wakes queued categories in FIFO order', async () => {
    const pool = new LaneSlotPool(10);
    const g1 = await pool.acquire(1, 3);
    const g2 = await pool.acquire(1, 3);
    const g3 = await pool.acquire(1, 3);
    const g4 = await pool.acquire(1, 3);
    assert.deepEqual([g1, g2, g3, g4], [3, 3, 3, 1]);
    assert.equal(pool.activeSlots, 10);
    assert.equal(pool.peakActiveSlots, 10);

    const order = [];
    const p5 = pool.acquire(1, 3).then((n) => {
      order.push(['cat5', n]);
      return n;
    });
    const p6 = pool.acquire(1, 3).then((n) => {
      order.push(['cat6', n]);
      return n;
    });

    // Releasing 3 slots gives cat5 its full 3 slots; cat6 stays queued until another release.
    pool.release(3);
    assert.equal(await p5, 3);
    assert.equal(pool.activeSlots, 10);

    pool.release(1);
    assert.equal(await p6, 1);
    assert.equal(pool.activeSlots, 10);
    assert.deepEqual(order, [
      ['cat5', 3],
      ['cat6', 1],
    ]);

    // Release remaining slots cleanly.
    pool.release(3);
    pool.release(3);
    pool.release(3);
    pool.release(1);
    assert.equal(pool.activeSlots, 0);
  });

  it('resolves and schedules global 10 / per-category 5 concurrent lane width', async () => {
    assert.deepEqual(resolveLaneConcurrencyBudget({ laneInstances: 5 }), {
      globalLimit: 10,
      perCategoryLimit: 5,
      sharded: true,
    });
    assert.equal(desiredExploitShards(5, 8), 5);
    assert.equal(desiredExploitShards(5, 3), 3);

    const pool = new LaneSlotPool(10);
    const g1 = await pool.acquire(1, 5);
    const g2 = await pool.acquire(1, 5);
    assert.deepEqual([g1, g2], [5, 5]);
    assert.equal(pool.activeSlots, 10);

    const cat3 = pool.acquire(1, 3);
    const cat4 = pool.acquire(1, 5);
    pool.release(5);
    assert.equal(await cat3, 3);
    assert.equal(await cat4, 2);
    assert.equal(pool.activeSlots, 10);

    pool.release(5);
    pool.release(3);
    pool.release(2);
    assert.equal(pool.activeSlots, 0);
  });

  it('always releases slots when withSlots callback throws', async () => {
    const pool = new LaneSlotPool(4);
    await assert.rejects(
      pool.withSlots(1, 3, async () => {
        assert.equal(pool.activeSlots, 3);
        throw new Error('boom');
      }),
      /boom/,
    );
    assert.equal(pool.activeSlots, 0);
  });
});

describe('Workstream 3 isolation, boundary, formatting, and meta script regressions', () => {
  it('terminates on symlink cycles cleanly without hanging', async () => {
    const root = await scratch('symlink-cycle-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    const linkA = path.join(repository, 'cycle-a');
    const linkB = path.join(repository, 'cycle-b');
    await symlink(linkB, linkA);
    await symlink(linkA, linkB);

    const policy = await laneToolPolicy({ repositoryRoot: repository, deliverablesDir: deliverables });
    const decision = await policy.checkRead(linkA);
    assert.equal(decision.allowed, false);
  });

  it('always filters deliverablesDir in listableEntries and denies unallowed files even when allowedDeliverables is omitted', async () => {
    const root = await scratch('listable-filter-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const privateDir = path.join(root, 'audit', '.shannon', 'lane-private', 'injection-1');
    const ownQueue = path.join(privateDir, 'injection_exploitation_queue.shard-1.json');
    await mkdir(deliverables, { recursive: true });
    await mkdir(privateDir, { recursive: true });
    await writeFile(ownQueue, '[]\n');

    const policy = await laneToolPolicy({ repositoryRoot: repository, deliverablesDir: deliverables, privateDir, ownQueuePath: ownQueue });
    const visible = policy.listableEntries(deliverables, [
      'pre_recon_deliverable.md',
      'recon_deliverable.md',
      'secret_extra.md',
      'injection_exploitation_queue.json',
      'injection_exploit_receipt.json',
    ]);
    assert.deepEqual(visible, ['pre_recon_deliverable.md', 'recon_deliverable.md']);
  });

  it('allows readableFiles (auth-state.json + PLAYWRIGHT_CLI_SKILL_PATH) in sharded-exploit while blocking session.json and setting instance playwright dir', async () => {
    const root = await scratch('sharded-readable-files-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const internalPath = path.join(root, 'audit', 'sess-1', '.shannon');
    const privateRoot = lanePrivateRoot(internalPath);
    const instanceDir = path.join(privateRoot, 'auth-1');
    const instanceQueue = path.join(instanceDir, 'auth_exploitation_queue.shard-1.json');
    const authStatePath = path.join(internalPath, 'auth-state.json');
    const sessionJsonPath = path.join(internalPath, 'session.json');
    const skillPath = path.join(root, 'skills', 'playwright-cli', 'SKILL.md');
    const skillRefPath = path.join(path.dirname(skillPath), 'references', 'storage-state.md');
    await mkdir(deliverables, { recursive: true });
    await mkdir(instanceDir, { recursive: true });
    await mkdir(path.dirname(skillRefPath), { recursive: true });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# pre\n');
    await writeFile(instanceQueue, '[]\n');
    await writeFile(authStatePath, '{"cookies":[]}\n');
    await writeFile(sessionJsonPath, '{"secret":true}\n');
    await writeFile(skillPath, '# Playwright CLI Skill\n');
    await writeFile(skillRefPath, '# Storage State Reference\n');

    const prevSkillEnv = process.env.PLAYWRIGHT_CLI_SKILL_PATH;
    process.env.PLAYWRIGHT_CLI_SKILL_PATH = skillPath;
    try {
      const resolved = await resolveExecutionBoundary({
        mode: 'sharded-exploit',
        agentName: 'auth-exploit',
        repoPath: repository,
        deliverablesDir: deliverables,
        internalPath,
        authStatePath,
        privateRoot,
        instanceDir,
        instanceQueue,
        capability: LANE_ENCLAVE_FULL_CAPABILITY,
        logger: { trace: () => {}, debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
      });
      assert.ok(resolved);
      const { boundary } = resolved;
      const authMount = boundary.enclosure.bindMounts?.find((m) => m.target === authStatePath);
      assert.ok(authMount && authMount.source.startsWith(tmpdir()));
      assert.ok(boundary.enclosure.readablePaths.includes(path.dirname(skillPath)));
      assert.equal(boundary.enclosure.env?.PLAYWRIGHT_MCP_OUTPUT_DIR, path.join(instanceDir, '.playwright-cli'));
      const enclaveCfgPath = boundary.enclosure.env?.PLAYWRIGHT_MCP_CONFIG;
      const realTmp = await realpath(tmpdir());
      assert.ok(enclaveCfgPath && (enclaveCfgPath.startsWith(tmpdir()) || enclaveCfgPath.startsWith(realTmp)));
      assert.equal(boundary.enclosure.env?.PLAYWRIGHT_CLI_CONFIG, enclaveCfgPath);
      const enclaveCfgDir = path.dirname(enclaveCfgPath);
      const cfgMount = boundary.enclosure.bindMounts?.find((m) => m.target === enclaveCfgDir && m.readOnly === true);
      assert.ok(cfgMount);
      await readFile(enclaveCfgPath, 'utf8');

      const readTool = boundary.tools.find((t) => t.name === 'read');
      assert.ok(readTool);
      const skillRead = await readTool.execute('t1', { path: skillPath });
      assert.match(skillRead.content[0].text, /Playwright CLI Skill/);
      const skillRefRead = await readTool.execute('t1-ref', { path: skillRefPath });
      assert.match(skillRefRead.content[0].text, /Storage State Reference/);
      const authRead = await readTool.execute('t2', { path: authStatePath });
      assert.match(authRead.content[0].text, /cookies/);
      await assert.rejects(() => readTool.execute('t3', { path: sessionJsonPath }), /Blocked/);

      const bashTool = boundary.withSessionEnv?.({ PLAYWRIGHT_CLI_SESSION: 'auth1' }).tools.find((t) => t.name === 'bash');
      assert.ok(bashTool);
      const enclaveArgs = laneEnclaveArgs({ ...boundary.enclosure, env: undefined, command: 'echo ok' });
      assert.equal(enclaveArgs.includes('--setenv'), false);
      await boundary.dispose?.();
    } finally {
      if (prevSkillEnv === undefined) delete process.env.PLAYWRIGHT_CLI_SKILL_PATH;
      else process.env.PLAYWRIGHT_CLI_SKILL_PATH = prevSkillEnv;
    }
  });

  it('rejects parent-traversal and absolute glob patterns in find, glob, and grep while allowing path-like grep pattern text', async () => {
    const root = await scratch('glob-guard-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const privateDir = path.join(root, 'audit', '.shannon', 'lane-private', 'injection-1');
    const ownQueue = path.join(privateDir, 'injection_exploitation_queue.shard-1.json');
    await mkdir(deliverables, { recursive: true });
    await mkdir(privateDir, { recursive: true });
    await writeFile(ownQueue, '[]\n');
    await writeFile(path.join(repository, 'app.ts'), 'const p = "/etc/passwd";\n');

    const policy = await laneToolPolicy({ repositoryRoot: repository, deliverablesDir: deliverables, privateDir, ownQueuePath: ownQueue });
    const tools = createLaneToolOverrides({ cwd: repository, policy });
    const byName = Object.fromEntries(tools.map((t) => [t.name, t]));

    await assert.rejects(() => byName.find.execute('f1', { pattern: '../*' }), /Blocked by lane isolation/);
    await assert.rejects(() => byName.find.execute('f2', { pattern: '/etc/*' }), /Blocked by lane isolation/);
    await assert.rejects(() => byName.glob.execute('g1', { pattern: '../secret/*' }), /Blocked by lane isolation/);
    await assert.rejects(() => byName.grep.execute('r1', { pattern: 'secret', glob: '../*.ts' }), /Blocked by lane isolation/);
    const grepOk = await byName.grep.execute('r2', { pattern: '/etc/passwd', literal: true });
    assert.match(grepOk.content[0].text, /app\.ts:1:/);
  });

  it('rebinds repositoryRoot inside /tmp after --tmpfs /tmp in laneEnclaveArgs and emits prefixed instance tags', () => {
    const argv = laneEnclaveArgs({
      repositoryRoot: '/tmp/shannon-test-repo',
      maskedDirs: ['/tmp/shannon-test-repo/.shannon/deliverables'],
      readablePaths: [],
      command: 'pwd',
    });
    const tmpfsIdx = argv.indexOf('/tmp');
    const rebindIdx = argv.indexOf('/tmp/shannon-test-repo');
    assert.ok(tmpfsIdx >= 0 && rebindIdx > tmpfsIdx, 'repositoryRoot under /tmp must be ro-bound after --tmpfs /tmp');

    assert.equal(getAgentPrefix('Auth exploit agent', 2), '[Auth#2]');
    assert.equal(getAgentPrefix('Miscellaneous exploit agent', 1), '[Misc#1]');
    assert.equal(getAgentPrefix('SSRF exploit agent'), '[SSRF]');
  });

  it('trims SHANNON_REPORT_META_DIR whitespace in set-report-meta', async () => {
    const root = await scratch('set-report-meta-trim-');
    const metaDir = path.join(root, 'meta');
    const scriptPath = path.resolve(process.cwd(), 'apps', 'worker', 'dist', 'scripts', 'set-report-meta.js');
    await execFileAsync(
      process.execPath,
      [
        scriptPath,
        '--target',
        'https://example.test',
        '--assessment-date',
        '2026-11-27',
        '--scope',
        'injection',
        '--executive-summary',
        'Summary text',
      ],
      { env: { ...process.env, SHANNON_REPORT_META_DIR: `  ${metaDir}  ` } },
    );
    const written = JSON.parse(await readFile(path.join(metaDir, 'report.json'), 'utf8'));
    assert.equal(written.report_meta.target, 'https://example.test');
  });

  it('resolves report boundary with staging dir inside internalPath while isolating session.json, privateRoot, siblings, and symlink escapes', async () => {
    const root = await scratch('report-boundary-resolve-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const internalPath = path.join(root, 'audit', 'sess-report', '.shannon');
    const privateRoot = lanePrivateRoot(internalPath);
    const metaBaseDir = path.join(internalPath, 'report-meta');
    const attempt1Dir = path.join(metaBaseDir, 'attempt-1');
    const attempt2Dir = path.join(metaBaseDir, 'attempt-2');
    const sessionJsonPath = path.join(internalPath, 'session.json');
    const assembledReport = path.join(deliverables, 'comprehensive_security_assessment_report.input.md');
    const privateFile = path.join(privateRoot, 'injection-1', 'secret.txt');

    await mkdir(deliverables, { recursive: true });
    await mkdir(attempt1Dir, { recursive: true });
    await mkdir(attempt2Dir, { recursive: true });
    await mkdir(path.dirname(privateFile), { recursive: true });
    await writeFile(assembledReport, '# Assembled Report\n');
    await writeFile(sessionJsonPath, '{"secret":"session"}\n');
    await writeFile(privateFile, 'private-secret\n');
    await symlink(sessionJsonPath, path.join(attempt1Dir, 'escape-session.json'));

    const resolved = await resolveExecutionBoundary({
      mode: 'report',
      repoPath: repository,
      deliverablesDir: deliverables,
      internalPath,
      reportMetaBaseDir: metaBaseDir,
      reportMetaDir: attempt1Dir,
      sharded: true,
      capability: LANE_ENCLAVE_FULL_CAPABILITY,
      logger: { trace: () => {}, debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
    });
    assert.ok(resolved);
    const toolsByName = Object.fromEntries(resolved.boundary.tools.map((t) => [t.name, t]));

    await toolsByName.write.execute('w1', { path: path.join(attempt1Dir, 'report.json'), content: '{"findings":[]}\n' });
    assert.match(await readFile(path.join(attempt1Dir, 'report.json'), 'utf8'), /findings/);
    const readReport = await toolsByName.read.execute('r1', { path: assembledReport });
    assert.match(readReport.content[0].text, /Assembled Report/);

    await assert.rejects(() => toolsByName.read.execute('r2', { path: sessionJsonPath }), /Blocked/);
    await assert.rejects(() => toolsByName.read.execute('r3', { path: privateFile }), /Blocked/);
    await assert.rejects(() => toolsByName.write.execute('w2', { path: path.join(attempt2Dir, 'report.json'), content: '{}' }), /Blocked/);
    await assert.rejects(() => toolsByName.read.execute('r4', { path: path.join(attempt1Dir, 'escape-session.json') }), /Blocked/);
  });

  it('resolves auth-validation boundary allowing authStageDir writes and PLAYWRIGHT_CLI_SKILL_PATH reads while isolating session.json and siblings', async () => {
    const root = await scratch('auth-validation-boundary-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const internalPath = path.join(root, 'audit', 'sess-auth', '.shannon');
    const privateRoot = lanePrivateRoot(internalPath);
    const authBaseDir = path.join(internalPath, 'auth-state-staging');
    const attempt1Dir = path.join(authBaseDir, 'attempt-1');
    const attempt2Dir = path.join(authBaseDir, 'attempt-2');
    const sessionJsonPath = path.join(internalPath, 'session.json');
    const privateFile = path.join(privateRoot, 'auth-1', 'secret.txt');
    const skillPath = path.join(root, 'skills', 'playwright-cli', 'SKILL.md');

    await mkdir(deliverables, { recursive: true });
    await mkdir(attempt1Dir, { recursive: true });
    await mkdir(attempt2Dir, { recursive: true });
    await mkdir(path.dirname(privateFile), { recursive: true });
    await mkdir(path.dirname(skillPath), { recursive: true });
    await writeFile(sessionJsonPath, '{"secret":"session"}\n');
    await writeFile(privateFile, 'private-secret\n');
    await writeFile(skillPath, '# Playwright Skill Auth\n');

    const prevSkillEnv = process.env.PLAYWRIGHT_CLI_SKILL_PATH;
    process.env.PLAYWRIGHT_CLI_SKILL_PATH = skillPath;
    try {
      const resolved = await resolveExecutionBoundary({
        mode: 'auth-validation',
        repoPath: repository,
        deliverablesDir: deliverables,
        internalPath,
        authStageBaseDir: authBaseDir,
        authStageDir: attempt1Dir,
        sharded: true,
        capability: LANE_ENCLAVE_FULL_CAPABILITY,
        logger: { trace: () => {}, debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
      });
      assert.ok(resolved);
      assert.ok(resolved.boundary.enclosure.readablePaths.includes(path.dirname(skillPath)));
      const toolsByName = Object.fromEntries(resolved.boundary.tools.map((t) => [t.name, t]));

      await toolsByName.write.execute('w1', { path: path.join(attempt1Dir, 'auth-state.json'), content: '{"ok":true}\n' });
      assert.match(await readFile(path.join(attempt1Dir, 'auth-state.json'), 'utf8'), /ok/);
      const skillRead = await toolsByName.read.execute('r1', { path: skillPath });
      assert.match(skillRead.content[0].text, /Playwright Skill Auth/);

      await assert.rejects(() => toolsByName.read.execute('r2', { path: sessionJsonPath }), /Blocked/);
      await assert.rejects(() => toolsByName.read.execute('r3', { path: privateFile }), /Blocked/);
      await assert.rejects(() => toolsByName.write.execute('w2', { path: path.join(attempt2Dir, 'auth-state.json'), content: '{}' }), /Blocked/);
      await resolved.boundary.dispose?.();
    } finally {
      if (prevSkillEnv === undefined) delete process.env.PLAYWRIGHT_CLI_SKILL_PATH;
      else process.env.PLAYWRIGHT_CLI_SKILL_PATH = prevSkillEnv;
    }
  });

  it('omits non-existent deliverablesDir from maskedDirs in auth-validation and isolates /dev/shm + runtimeTmpDir in persistent enclave argv', async () => {
    const root = await scratch('auth-missing-deliv-');
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, '.shannon', 'deliverables');
    const internalPath = path.join(root, 'audit', 'sess-auth-missing', '.shannon');
    const authBaseDir = path.join(internalPath, 'auth-state-staging');
    const attempt1Dir = path.join(authBaseDir, 'attempt-1');
    await mkdir(repository, { recursive: true });
    await mkdir(attempt1Dir, { recursive: true });

    const resolved = await resolveExecutionBoundary({
      mode: 'auth-validation',
      repoPath: repository,
      deliverablesDir: deliverables,
      internalPath,
      authStageBaseDir: authBaseDir,
      authStageDir: attempt1Dir,
      sharded: true,
      capability: LANE_ENCLAVE_FULL_CAPABILITY,
      logger: { trace: () => {}, debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
    });
    assert.ok(resolved);
    assert.equal(resolved.boundary.enclosure.maskedDirs.includes(deliverables), false);
    assert.ok(resolved.boundary.enclosure.runtimeTmpDir);
    const persistentArgs = lanePersistentEnclaveArgs(resolved.boundary.enclosure, 'pass');
    assert.ok(persistentArgs.includes('--tmpfs') && persistentArgs.includes('/dev/shm'));
    assert.ok(persistentArgs.includes(resolved.boundary.enclosure.runtimeTmpDir));
    await resolved.boundary.dispose?.();
  });

  it('projects active exploit-lane:<class> operationalStages as running agents and miscellaneous failures in CLI derive', () => {
    const now = 10_000;
    const state = {
      status: 'running',
      currentPhase: 'exploitation',
      currentAgent: null,
      completedAgents: ['pre-recon', 'recon', 'injection-vuln', 'xss-vuln', 'auth-vuln', 'ssrf-vuln', 'authz-vuln'],
      expectedAgents: [
        'pre-recon',
        'recon',
        'injection-vuln',
        'xss-vuln',
        'auth-vuln',
        'ssrf-vuln',
        'authz-vuln',
        'injection-exploit',
        'miscellaneous-exploit',
      ],
      participatingClasses: ['injection', 'miscellaneous'],
      failedPipelines: [],
      failedAgent: null,
      error: null,
      startTime: 1000,
      agentMetrics: {},
      operationalStages: {
        'exploit-lane:injection': { key: 'exploit-lane:injection', label: 'Exploit injection', status: 'running', startedAt: 4000 },
        'exploit-lane:miscellaneous': { key: 'exploit-lane:miscellaneous', label: 'Exploit miscellaneous', status: 'failed', startedAt: 3000, durationMs: 500 },
      },
      partialReasons: [
        { code: 'class_pipeline_failed', vulnerabilityClass: 'miscellaneous', message: 'Miscellaneous failed' },
      ],
      summary: null,
    };
    const derivedStates = deriveAgentStates({
      temporalStatus: 'RUNNING',
      state,
      running: [{ agent: 'exploit-lanes', label: 'Running sharded exploit lanes', kind: 'operation', attempt: 1, startedAt: 2000 }],
    });
    assert.equal(derivedStates.get('injection-exploit'), 'running');
    assert.equal(derivedStates.get('miscellaneous-exploit'), 'failed');

    const phases = derivePipeline(
      {
        temporalStatus: 'RUNNING',
        state,
        running: [{ agent: 'exploit-lanes', label: 'Running sharded exploit lanes', kind: 'operation', attempt: 1, startedAt: 2000 }],
      },
      now,
    );
    const exploitPhase = phases.find((p) => p.key === 'exploitation');
    assert.ok(exploitPhase);
    assert.equal(exploitPhase.agents.find((a) => a.name === 'injection-exploit')?.runningElapsedMs, 6000);
    assert.equal(exploitPhase.agents.find((a) => a.name === 'miscellaneous-exploit')?.state, 'failed');
  });

  it('re-prepares sharded-exploit inputs cleanly across retries without EACCES and blocks inputs/ writes', async () => {
    const base = await scratch('reprepare-inputs-');
    const repoPath = path.join(base, 'repo');
    const deliverablesDir = path.join(repoPath, '.shannon', 'deliverables');
    const internalPath = path.join(base, 'workspaces', 'run-1', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    const instanceDir = path.join(privateRoot, 'injection', 'injection-instance-1');
    const instanceQueue = path.join(instanceDir, 'injection-instance-1_exploitation_queue.json');
    await mkdir(deliverablesDir, { recursive: true });
    await mkdir(instanceDir, { recursive: true });
    await writeFile(path.join(deliverablesDir, 'recon_deliverable.md'), 'v1');
    await writeFile(instanceQueue, '[]');

    resetLaneEnclaveProbe({ available: true, capability: LANE_ENCLAVE_FULL_CAPABILITY });
    try {
      const req = {
        mode: 'sharded-exploit',
        agentName: 'injection-exploit',
        repoPath,
        deliverablesDir,
        internalPath,
        privateRoot,
        instanceDir,
        instanceQueue,
        authStatePath: path.join(internalPath, 'auth_state.json'),
        capability: LANE_ENCLAVE_FULL_CAPABILITY,
        logger: { info() {}, warn() {}, error() {} },
      };
      const first = await resolveExecutionBoundary(req);
      assert.ok(first);
      const firstDeliverableMount = first.boundary.enclosure.bindMounts?.find((m) =>
        m.target.endsWith('recon_deliverable.md'),
      );
      assert.ok(firstDeliverableMount);
      const firstInputsDir = path.dirname(path.dirname(firstDeliverableMount.source));
      assert.equal(await readFile(firstDeliverableMount.source, 'utf8'), 'v1');
      await writeFile(path.join(deliverablesDir, 'recon_deliverable.md'), 'v2');

      const second = await resolveExecutionBoundary(req);
      assert.ok(second);
      const secondDeliverableMount = second.boundary.enclosure.bindMounts?.find((m) =>
        m.target.endsWith('recon_deliverable.md'),
      );
      assert.ok(secondDeliverableMount);
      const secondInputsDir = path.dirname(path.dirname(secondDeliverableMount.source));
      assert.notEqual(secondInputsDir, firstInputsDir, 'overlapping/retried attempts must isolate snapshot inputs');
      assert.equal(await readFile(secondDeliverableMount.source, 'utf8'), 'v2');
      const editTool = second.boundary.tools.find((t) => t.name === 'edit');
      const writeTool = second.boundary.tools.find((t) => t.name === 'write');
      assert.ok(editTool && writeTool);
      await assert.rejects(
        writeTool.execute('w-inputs', { path: path.join(secondInputsDir, 'tamper.txt'), content: 'x' }),
        /Blocked by lane isolation/,
      );
      // Verify per-instance scratchpad exists inside privateDir and is writable by write tool.
      await writeTool.execute('w-scratch-dir', {
        path: path.join(instanceDir, 'scratchpad', 'note.txt'),
        content: 'ok',
      });
      await writeTool.execute('w-scratch', { path: path.join(instanceDir, 'payload.txt'), content: 'a TOKEN b' });
      await editTool.execute('e-dollar', {
        path: path.join(instanceDir, 'payload.txt'),
        old_string: 'TOKEN',
        new_string: '$$$&$`$',
      });
      assert.equal(await readFile(path.join(instanceDir, 'payload.txt'), 'utf8'), 'a $$$&$`$ b');
      await assert.rejects(
        editTool.execute('e-empty', { path: path.join(instanceDir, 'payload.txt'), old_string: '', new_string: 'x' }),
        /non-empty old_string/,
      );
      await first.boundary.dispose?.();
      await second.boundary.dispose?.();
    } finally {
      resetLaneEnclaveProbe();
    }
  });

  it('marks terminal sharded scans non-running in deriveAgentStates and patches --no-sandbox into legacy Playwright config', async () => {
    const terminalStates = deriveAgentStates({
      temporalStatus: 'TERMINATED',
      state: {
        status: 'running',
        currentPhase: 'exploitation',
        currentAgent: null,
        completedAgents: ['pre-recon', 'recon'],
        expectedAgents: ['pre-recon', 'recon', 'injection-exploit', 'report'],
        participatingClasses: ['injection'],
        failedPipelines: [],
        failedAgent: null,
        error: null,
        startTime: 1000,
        agentMetrics: {},
        operationalStages: {
          'exploit-lane:injection': { key: 'exploit-lane:injection', label: 'Exploit injection', status: 'running', startedAt: 4000 },
        },
        partialReasons: [],
        summary: null,
      },
      running: [],
    });
    assert.notEqual(terminalStates.get('injection-exploit'), 'running');

    const base = await scratch('legacy-pw-');
    const pwDir = path.join(base, '.playwright');
    await mkdir(pwDir, { recursive: true });
    await writeFile(
      path.join(pwDir, 'cli.config.json'),
      JSON.stringify({ browser: { browserName: 'chromium', launchOptions: { headless: true, args: ['--disable-blink-features=AutomationControlled'] } } }),
    );
    const upgraded = await writePlaywrightStealthConfig(base);
    assert.equal(upgraded.result, 'wrote');
    const parsed = JSON.parse(await readFile(upgraded.configPath, 'utf8'));
    assert.ok(parsed.browser.launchOptions.args.includes('--no-sandbox'));
    assert.ok(parsed.browser.launchOptions.args.includes('--disable-dev-shm-usage'));

    // Fresh config writer also includes both container Chromium guard flags.
    const freshBase = await scratch('fresh-pw-');
    const freshWritten = await writePlaywrightStealthConfig(freshBase);
    assert.equal(freshWritten.result, 'wrote');
    const freshParsed = JSON.parse(await readFile(freshWritten.configPath, 'utf8'));
    assert.ok(freshParsed.browser.launchOptions.args.includes('--no-sandbox'));
    assert.ok(freshParsed.browser.launchOptions.args.includes('--disable-dev-shm-usage'));
  });

  it('rewrites EVERY occurrence of .shannon/scratchpad across the prompt under sharded exploit instances', async () => {
    const base = await scratch('prompt-multi-scratchpad-');
    const promptDir = path.join(base, 'prompts');
    const repoPath = path.join(base, 'repo');
    const instanceQueuePath = path.join(base, 'private', 'injection-instance-1', 'injection-instance-1_exploitation_queue.json');
    await mkdir(path.join(promptDir, 'shared'), { recursive: true });
    await writeFile(path.join(promptDir, 'shared', '_filesystem.txt'), 'Scratch: {{REPO_PATH}}/.shannon/scratchpad/notes.md');
    await writeFile(
      path.join(promptDir, 'exploit-injection.txt'),
      [
        '@include(shared/_filesystem.txt)',
        'Save screenshot to {{REPO_PATH}}/.shannon/scratchpad/injection-exploit-test.png.',
        'Read {{REPO_PATH}}/.shannon/deliverables/injection_exploitation_queue.json.',
      ].join('\n'),
    );
    const noopLog = { trace() {}, debug() {}, info() {}, warn() {}, error() {} };
    const rendered = await loadPrompt(
      'exploit-injection',
      {
        webUrl: 'https://example.test',
        repoPath,
        LANE_INSTANCE_IDS: ['INJ-01'],
        LANE_INSTANCE_QUEUE_PATH: instanceQueuePath,
      },
      null,
      false,
      noopLog,
      promptDir,
    );
    assert.equal(rendered.includes(`${repoPath}/.shannon/scratchpad`), false, 'no unrewritten .shannon/scratchpad reference may remain');
    const expectedScratchpad = path.join(path.dirname(instanceQueuePath), 'scratchpad');
    assert.equal(rendered.split(expectedScratchpad).length - 1 >= 3, true);
  });
});
