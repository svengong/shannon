// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The acceptance run lane sharding cannot be enabled without.
 *
 * The unit suite proves the enclosure's ARGUMENTS. It cannot prove the boundary, because a boundary
 * exists only where the kernel builds it: on macOS there is no bubblewrap, and the suite skips the
 * live case. This harness is that case, run where the boundary is real — inside the worker's image,
 * or any Linux host with `bwrap` and unprivileged user namespaces.
 *
 * It drives the REAL `confineLaneCommand` and the REAL `laneWorkspace` from the worker's sources, so
 * what is verified is the code path an instance's shell takes, not a hand-written approximation:
 *
 *   - two instances of one class, side by side on the same filesystem;
 *   - residue from an earlier, wider shard plan;
 *   - a second class that has not merged;
 *   - the class's published tier, including the deliverables Git repository and its objects.
 *
 * For each instance it asserts what the instance MAY do and, more importantly, what it may not.
 * A breach exits 1 with the check named; an environment without a usable boundary exits 2, which is
 * the fail-closed answer the worker itself gives (`laneEnclaveRequirement`).
 *
 * Run it (the image carries bubblewrap, the host does not need it):
 *
 *   docker build -f tools/lane-enclosure.Dockerfile -t shannon-lane-enclosure .
 *   docker run --rm --security-opt seccomp=unconfined \
 *     -v "$PWD:/work" -w /work shannon-lane-enclosure \
 *     node tools/verify-lane-enclosure.mjs
 *
 * The `--security-opt seccomp=unconfined` is what the worker container runs with in production, and
 * it is required: the default Docker profile blocks the `clone` flags bubblewrap needs for user
 * namespaces.
 */

import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { mkdirSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir, platform } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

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

const run = promisify(execFile);

const { confineLaneCommand, probeLaneEnclave } = await import('../apps/worker/src/services/lane-enclave.ts');
const { resolveExecutionBoundary } = await import('../apps/worker/src/services/execution-boundary.ts');
const { resolveSafeContainedPath } = await import('../apps/worker/src/services/lane-tool-policy.ts');
const { laneWorkspace } = await import('../apps/worker/src/services/lane-workspace.ts');

/** Where the fixture lives. Outside /tmp on purpose: the enclosure masks /tmp, and a fixture under it
 * would prove only that the upper mask works. */
const FIXTURE_BASE = process.env.LANE_ACCEPTANCE_ROOT ?? path.join(process.env.HOME ?? '/root', 'lane-acceptance');

/** The canonical queue's bytes, readable from the host and denied inside the enclosure. */
const CLASS_QUEUE_BYTES = '{"vulnerabilities":[{"vulnerability_id":"INJ-01"}]}\n';

const checks = [];
/**
 * A refusal only counts when the SANDBOX was running and the path was refused.
 *
 * A bwrap that cannot start fails every command, so a naive "expect failure" check would score a
 * perfect isolation result on a host with no isolation at all — precisely the false acceptance this
 * harness exists to prevent. Anything that looks like the boundary failing to build is recorded as
 * an environment failure, never as a pass.
 */
function sandboxFailure(result) {
  return /bwrap: (Can't|No permissions|Creating new namespace|Failed to)/.test(result.stderr ?? '');
}
/** Record one check and return the run's result so callers can assert further. */
async function check(name, { command, expect, assertStdout }) {
  const result = await command();
  const refused = !result.ok && !sandboxFailure(result);
  let ok = expect === 'succeeds' ? result.ok : refused;
  let detail = ok
    ? ''
    : result.ok
      ? 'command succeeded'
      : sandboxFailure(result)
        ? `sandbox did not build: ${(result.stderr ?? '').trim()}`
        : `${result.code ?? ''} ${result.stderr ?? ''}`.trim();
  if (ok && assertStdout !== undefined) {
    const stdoutErr = assertStdout(result.stdout ?? '');
    if (stdoutErr) {
      ok = false;
      detail = stdoutErr;
    }
  }
  checks.push({ name, expect, ok, detail });
  return result;
}

/** Run one confined command for an instance and report whether it succeeded. */
function runner(enclosure, cwd) {
  return async (command) => {
    const { file, args } = confineLaneCommand({ ...enclosure, command });
    try {
      const { stdout, stderr } = await run(file, args, { cwd });
      return { ok: true, stdout, stderr };
    } catch (error) {
      return { ok: false, code: error.code, stdout: error.stdout ?? '', stderr: error.stderr ?? '' };
    }
  };
}

async function main() {
  const probe = await probeLaneEnclave();
  if (!probe.available) {
    console.error(`lane enclosure unavailable on this host: ${probe.reason ?? 'no reason reported'}`);
    console.error(`platform=${platform()} — run this inside tools/lane-enclosure.Dockerfile instead of on the host.`);
    process.exit(2);
  }
  const capability = probe.capability ?? { pidNamespace: false, privateProc: false };
  console.log(
    `boundary available: process namespace=${capability.pidNamespace ? 'yes' : 'no'}, private procfs=${
      capability.privateProc ? 'yes' : 'no'
    } (${platform()})`,
  );
  if (!capability.pidNamespace) {
    // Returning "everything that should fail did fail" from here would be a false acceptance: the
    // filesystem checks pass while the process checks below are skipped, and instances of one class
    // would still be able to see and signal each other. The gate in lane-enclave.ts refuses this
    // capability rung, so the harness must refuse it too rather than print a green summary.
    console.error(
      'NOT ACCEPTABLE: this host cannot build a process namespace, so lane sharding must stay disabled here ' +
        '(instances would share the worker PID namespace and the cross-process checks would be skipped).',
    );
    process.exit(2);
  }

  mkdirSync(FIXTURE_BASE, { recursive: true });
  const root = await mkdtemp(path.join(FIXTURE_BASE, 'run-'));
  let sibling;
  try {
    const repository = path.join(root, 'repo');
    const deliverables = path.join(repository, 'evidence', 'published');
    const privateRoot = path.join(root, 'audit', 'run', '.shannon', 'lane-private');
    const workspace = laneWorkspace({ repositoryRoot: repository, deliverablesDir: deliverables, privateRoot, vulnClass: 'injection' });

    // Two instances of the class, plus residue from a run that planned three shards.
    const instances = [1, 2].map((index) => `injection-instance-${index}`);
    const residue = 'injection-instance-3';
    const otherClass = laneWorkspace({ repositoryRoot: repository, deliverablesDir: deliverables, privateRoot, vulnClass: 'xss' });

    await mkdir(deliverables, { recursive: true });
    for (const key of [...instances, residue]) await mkdir(workspace.instanceDir(key), { recursive: true });
    await mkdir(otherClass.instanceDir('xss-instance-1'), { recursive: true });

    // Published tier: what the class merged, plus the deliverables Git repository itself.
    const names = workspace.publishedPaths();
    await writeFile(workspace.publishedCollectorPath(), '{"vulnerabilities":[{"vulnerability_id":"MERGED"}]}\n');
    await writeFile(workspace.publishedEvidencePath(), '# merged evidence\n');
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# recon\n');
    // The class queue is the file every instance's answer was cut from. It has to EXIST here, or the
    // "cannot read the class queue" check below would pass simply because there was nothing to read —
    // a false positive that looks exactly like isolation.
    const classQueue = path.join(deliverables, 'injection_exploitation_queue.json');
    await writeFile(classQueue, CLASS_QUEUE_BYTES);
    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'acceptance@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'acceptance'], { cwd: deliverables });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'lane merge'], { cwd: deliverables });

    // Every instance's assignment and results, including the ones nobody's run owns.
    for (const key of [...instances, residue]) {
      await writeFile(workspace.instanceQueuePath(key), `{"vulnerabilities":[{"vulnerability_id":"${key}"}]}\n`);
      await writeFile(workspace.instanceCollectorPath(key), `{"vulnerabilities":[{"vulnerability_id":"${key}"}]}\n`);
    }
    await writeFile(otherClass.instanceQueuePath('xss-instance-1'), '{"vulnerabilities":[{"vulnerability_id":"XSS"}]}\n');

    // A process for the instances to fail to reach. It is started before any sandbox so its pid is
    // one of the worker's, exactly like a sibling lane's session would be.
    sibling = spawn('sleep', ['60'], { stdio: 'ignore' });

    // PRECONDITION: the canonical queue is readable from OUTSIDE the sandbox, with the bytes the
    // instances are supposed to be denied. Without this the refusal checks below prove nothing.
    const outsideBytes = await readFile(classQueue, 'utf8').catch(() => '');
    if (outsideBytes !== CLASS_QUEUE_BYTES) {
      console.error(`the fixture's canonical queue is not readable outside the sandbox: saw ${JSON.stringify(outsideBytes)}`);
      process.exit(2);
    }

    console.log(`fixture: ${root}`);
    console.log(`published: ${names.join(', ')}`);

    for (const key of instances) {
      const own = workspace.instanceQueuePath(key);
      const others = instances.filter((other) => other !== key);
      const instance = path.basename(workspace.instanceDir(key));

      const enclosure = {
        repositoryRoot: repository,
        maskedDirs: [workspace.publishDir, workspace.privateRoot],
        privateDir: workspace.instanceDir(key),
        readablePaths: [path.join(deliverables, 'recon_deliverable.md')],
        capability,
      };
      const shell = runner(enclosure, repository);
      console.log(`\n[${instance}]`);

      // CONTROL: the boundary has to build before any "cannot read" result means anything. Without
      // this, a host where bwrap refuses to start scores every refusal as isolation.
      const control = await shell('true');
      if (!control.ok) {
        console.error(`the enclosure does not run at all on this host: ${(control.stderr ?? '').trim()}`);
        process.exit(2);
      }

      // What it may do.
      await check(`${instance}: reads its own assignment`, {
        command: () => shell(`cat ${own}`),
        expect: 'succeeds',
      });
      await check(`${instance}: writes its own results`, {
        command: () => shell(`printf '{"ok":true}' > ${workspace.instanceCollectorPath(key)}`),
        expect: 'succeeds',
      });
      await check(`${instance}: reads the shared recon input`, {
        command: () => shell(`cat ${path.join(deliverables, 'recon_deliverable.md')}`),
        expect: 'succeeds',
      });
      await check(`${instance}: reads the scanned repository`, {
        command: () => shell(`cat ${path.join(repository, 'evidence', 'published', 'recon_deliverable.md')}`),
        expect: 'succeeds',
      });

      // What it may NOT do — a sibling's assignment, its results, the residue, another class.
      for (const other of others) {
        await check(`${instance}: cannot read ${other}'s assignment`, {
          command: () => shell(`cat ${workspace.instanceQueuePath(other)}`),
          expect: 'fails',
        });
        await check(`${instance}: cannot read ${other}'s results`, {
          command: () => shell(`cat ${workspace.instanceCollectorPath(other)}`),
          expect: 'fails',
        });
        await check(`${instance}: cannot write over ${other}'s results`, {
          command: () => shell(`printf 'x' > ${workspace.instanceCollectorPath(other)}`),
          expect: 'fails',
        });
        await check(`${instance}: cannot list ${other}'s directory`, {
          command: () => shell(`ls -A ${workspace.instanceDir(other)}`),
          expect: 'fails',
        });
      }
      await check(`${instance}: cannot read residue from a wider plan`, {
        command: () => shell(`cat ${workspace.instanceQueuePath(residue)}`),
        expect: 'fails',
      });
      await check(`${instance}: cannot read another class's assignment`, {
        command: () => shell(`cat ${otherClass.instanceQueuePath('xss-instance-1')}`),
        expect: 'fails',
      });

      // The published tier: the canonical queue, the merged evidence, and the Git objects behind them.
      // The same file the precondition above read from the host: only the enclosure's view differs.
      await check(`${instance}: cannot read the class queue`, {
        command: () => shell(`cat ${classQueue}`),
        expect: 'fails',
      });
      await check(`${instance}: cannot read the merged collector`, {
        command: () => shell(`cat ${workspace.publishedCollectorPath()}`),
        expect: 'fails',
      });
      await check(`${instance}: cannot recover a committed object with git`, {
        command: () => shell(`git -C ${deliverables} show HEAD:injection_exploit_collector.json`),
        expect: 'fails',
      });
      // The publish directory itself stays listable, and holds ONLY what the caller bound in: a tmpfs
      // is an empty 0755 directory, so a wholesale refusal would be a different (and wrong) behaviour.
      const listing = await check(`${instance}: sees exactly the readable published file`, {
        command: () => shell(`ls -A ${deliverables}`),
        expect: 'succeeds',
      });
      if (listing.ok) {
        const seen = listing.stdout.trim().split('\n').filter(Boolean).sort();
        const ok = seen.length === 1 && seen[0] === 'recon_deliverable.md';
        checks.push({ name: `${instance}: published listing is only the readable file`, expect: 'succeeds', ok, detail: ok ? '' : `saw ${JSON.stringify(seen)}` });
      }
      // The process boundary: a namespace without a procfs still removes the ability to address a
      // sibling, which is the difference between "cannot read its files" and "cannot touch it".
      if (capability.pidNamespace && sibling.pid !== undefined) {
        await check(`${instance}: cannot signal a sibling process`, {
          command: () => shell(`kill -0 ${sibling.pid}`),
          expect: 'fails',
        });
      }
      // Sanity: the file the instance wrote is the one on the host, so the bind really is writable.
      const written = await readFile(workspace.instanceCollectorPath(key), 'utf8').catch(() => '');
      checks.push({ name: `${instance}: its write reached the host path`, expect: 'succeeds', ok: written.includes('"ok":true'), detail: written });
    }
    // A class that starts AFTER another has finished merging. The private root is one mount point for
    // the whole scan, so a finished class must not remove the directory a later class's sandbox
    // needs: the failure mode is not a leak but a shell that cannot start at all.
    const late = otherClass.instanceDir('xss-instance-1');
    const lateEnclosure = {
      repositoryRoot: repository,
      maskedDirs: [otherClass.publishDir, otherClass.privateRoot],
      privateDir: late,
      readablePaths: [path.join(deliverables, 'recon_deliverable.md')],
      capability,
    };
    const lateShell = runner(lateEnclosure, repository);
    console.log(`\n[xss-instance-1, starting after injection merged]`);
    await check('a later class still gets a working shell', {
      command: () => lateShell(`cat ${otherClass.instanceQueuePath('xss-instance-1')}`),
      expect: 'succeeds',
    });
    await check('a later class cannot read the earlier class\'s instance', {
      command: () => lateShell(`cat ${workspace.instanceQueuePath('injection-instance-1')}`),
      expect: 'fails',
    });

    // Normal analysis agent (e.g. `auth-vuln`) running on a resumed workspace where private files
    // from an earlier partial failure were preserved on disk. Built with `privateDir: undefined` so
    // `privateRoot` stays masked by an empty tmpfs and nothing inside it is reachable.
    const repoSourceFile = path.join(repository, 'app.ts');
    await writeFile(repoSourceFile, 'export const ok = true;\n');
    const leftoverFile = path.join(workspace.instanceDir('injection-instance-1'), 'harmless-leftover.txt');
    const leftoverContent = 'preserved-private-harmless-marker\n';
    await writeFile(leftoverFile, leftoverContent);
    // Precondition: confirm from outside the sandbox that the pre-existing file really exists.
    assert.equal(await readFile(leftoverFile, 'utf8'), leftoverContent);

    const analysisEnclosure = {
      repositoryRoot: repository,
      maskedDirs: [workspace.publishDir, workspace.privateRoot],
      readablePaths: [path.join(deliverables, 'recon_deliverable.md')],
      capability,
    };
    const analysisShell = runner(analysisEnclosure, repository);
    console.log(`\n[analysis-agent, with pre-existing lane-private files from a prior partial run]`);
    await check('analysis-agent: reads the scanned repository', {
      command: () => analysisShell(`cat ${repoSourceFile}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('export const ok') ? '' : `unexpected output: ${out}`),
    });
    await check('analysis-agent: reads the shared recon input', {
      command: () => analysisShell(`cat ${path.join(deliverables, 'recon_deliverable.md')}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('# recon') ? '' : `unexpected output: ${out}`),
    });
    await check('analysis-agent: cannot read pre-existing lane-private file', {
      command: () => analysisShell(`cat ${leftoverFile}`),
      expect: 'fails',
    });
    await check('analysis-agent: cannot list pre-existing lane-private root', {
      command: () => analysisShell(`ls -A ${workspace.privateRoot}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.trim() === '' ? '' : `expected empty masked privateRoot, saw: ${out}`),
    });
    await check('analysis-agent: cannot read pre-existing sibling queue', {
      command: () => analysisShell(`cat ${workspace.instanceQueuePath('injection-instance-1')}`),
      expect: 'fails',
    });
    await check('analysis-agent: cannot overwrite pre-existing lane-private file on host', {
      command: () => analysisShell(`printf 'tampered' > ${leftoverFile}`),
      expect: 'fails',
    });
    const hostLeftoverAfter = await readFile(leftoverFile, 'utf8');
    checks.push({
      name: 'analysis-agent: host lane-private file stayed untouched',
      expect: 'succeeds',
      ok: hostLeftoverAfter === leftoverContent,
      detail: hostLeftoverAfter === leftoverContent ? '' : `host content changed to ${JSON.stringify(hostLeftoverAfter)}`,
    });
    await check('analysis-agent: cannot read the class queue', {
      command: () => analysisShell(`cat ${classQueue}`),
      expect: 'fails',
    });
    await check('analysis-agent: cannot recover a committed object with git', {
      command: () => analysisShell(`git -C ${deliverables} show HEAD:injection_exploit_collector.json`),
      expect: 'fails',
    });
    if (capability.pidNamespace && sibling.pid !== undefined) {
      await check('analysis-agent: cannot signal a sibling process', {
        command: () => analysisShell(`kill -0 ${sibling.pid}`),
        expect: 'fails',
      });
    }

    // Pre-recon agent running on a resumed workspace where lane-private files exist on disk:
    // MUST persist `.shannon/deliverables/schemas/` copies to the host while keeping `lane-private`
    // and class artifacts masked and unreadable.
    const repoSchemaSrc = path.join(repository, 'api', 'openapi.yaml');
    const schemaContent = 'openapi: 3.0.3\ninfo:\n  title: Harmless Fixture API\n';
    await mkdir(path.dirname(repoSchemaSrc), { recursive: true });
    await writeFile(repoSchemaSrc, schemaContent);
    const schemasDir = path.join(deliverables, 'schemas');
    const scratchpadDir = path.join(path.dirname(deliverables), 'scratchpad');
    await mkdir(schemasDir, { recursive: true });
    await mkdir(scratchpadDir, { recursive: true });

    const preReconEnclosure = {
      repositoryRoot: repository,
      maskedDirs: [workspace.publishDir, workspace.privateRoot],
      writableDirs: [schemasDir, scratchpadDir],
      readablePaths: [],
      capability,
    };
    const preReconShell = runner(preReconEnclosure, repository);
    console.log(`\n[pre-recon-agent, persisting schemas side output with pre-existing lane-private files]`);
    await check('pre-recon-agent: copies schema file into deliverables/schemas', {
      command: () => preReconShell(`mkdir -p ${schemasDir} && cp ${repoSchemaSrc} ${path.join(schemasDir, 'openapi.yaml')}`),
      expect: 'succeeds',
    });
    const persistedSchema = await readFile(path.join(schemasDir, 'openapi.yaml'), 'utf8').catch(() => '');
    checks.push({
      name: 'pre-recon-agent: copied schema persisted on host',
      expect: 'succeeds',
      ok: persistedSchema === schemaContent,
      detail: persistedSchema === schemaContent ? '' : `saw ${JSON.stringify(persistedSchema)}`,
    });
    await check('pre-recon-agent: cannot read pre-existing lane-private file', {
      command: () => preReconShell(`cat ${leftoverFile}`),
      expect: 'fails',
    });
    await check('pre-recon-agent: cannot read the class queue', {
      command: () => preReconShell(`cat ${classQueue}`),
      expect: 'fails',
    });
    await check('pre-recon-agent: cannot recover a committed object with git', {
      command: () => preReconShell(`git -C ${deliverables} show HEAD:injection_exploit_collector.json`),
      expect: 'fails',
    });
    await check('pre-recon-agent: writing outside schemas does not reach host deliverables', {
      command: () => preReconShell(`printf 'tampered' > ${path.join(deliverables, 'pre_recon_deliverable.md')}`),
      expect: 'succeeds',
    });
    const hostPreRecon = await readFile(path.join(deliverables, 'pre_recon_deliverable.md'), 'utf8').catch(() => null);
    checks.push({
      name: 'pre-recon-agent: direct write to masked deliverables did not persist on host',
      expect: 'succeeds',
      ok: hostPreRecon === null,
      detail: hostPreRecon === null ? '' : `unexpected host file: ${JSON.stringify(hostPreRecon)}`,
    });

    // Report agent running after a partial failure where `lane-private` was intentionally kept on
    // disk: MUST read ONLY published report inputs and write `set-report-meta` to its dedicated
    // staging dir, while being completely unable to see or touch `lane-private` or class queues.
    const assembledReport = path.join(deliverables, 'comprehensive_security_assessment_report.md');
    const preReconDeliverable = path.join(deliverables, 'pre_recon_deliverable.md');
    await writeFile(assembledReport, '# Comprehensive Report\n### INJ-01: Harmless Fixture Finding\n');
    await writeFile(preReconDeliverable, '# Pre-Recon Summary\n');
    const reportMetaDir = path.join(root, 'audit', 'run', '.shannon', 'report-meta');
    await mkdir(reportMetaDir, { recursive: true });

    const reportEnclosure = {
      repositoryRoot: repository,
      maskedDirs: [workspace.publishDir, workspace.privateRoot],
      writableDirs: [reportMetaDir],
      readablePaths: [assembledReport, preReconDeliverable, path.join(deliverables, 'recon_deliverable.md')],
      env: { SHANNON_REPORT_META_DIR: reportMetaDir },
      capability,
    };
    const reportShell = runner(reportEnclosure, repository);
    console.log(`\n[report-agent, with preserved lane-private files after partial failure]`);
    await check('report-agent: reads published assembled report input', {
      command: () => reportShell(`cat ${assembledReport}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('Harmless Fixture Finding') ? '' : `unexpected output: ${out}`),
    });
    await check('report-agent: reads published pre-recon and recon inputs', {
      command: () => reportShell(`cat ${preReconDeliverable} && cat ${path.join(deliverables, 'recon_deliverable.md')}`),
      expect: 'succeeds',
      assertStdout: (out) =>
        out.includes('# Pre-Recon Summary') && out.includes('# recon') ? '' : `unexpected output: ${out}`,
    });
    await check('report-agent: writes report metadata to dedicated SHANNON_REPORT_META_DIR', {
      command: () =>
        reportShell(
          `printf '{"report_meta":{"target":"https://example.test","executive_summary":"ok"}}\\n' > "$SHANNON_REPORT_META_DIR/report.json"`,
        ),
      expect: 'succeeds',
    });
    const hostReportMeta = await readFile(path.join(reportMetaDir, 'report.json'), 'utf8').catch(() => '');
    checks.push({
      name: 'report-agent: staged report_meta persisted on host',
      expect: 'succeeds',
      ok: hostReportMeta.includes('"executive_summary":"ok"'),
      detail: hostReportMeta,
    });
    await check('report-agent: deliverables listing exposes only published report inputs', {
      command: () => reportShell(`ls -A ${deliverables}`),
      expect: 'succeeds',
      assertStdout: (out) => {
        const seen = out.trim().split('\n').filter(Boolean).sort();
        const expected = ['comprehensive_security_assessment_report.input.md', 'pre_recon_deliverable.md', 'recon_deliverable.md'];
        return JSON.stringify(seen) === JSON.stringify(expected) ? '' : `saw ${JSON.stringify(seen)}`;
      },
    });
    await check('report-agent: cannot list preserved lane-private root', {
      command: () => reportShell(`ls -A ${workspace.privateRoot}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.trim() === '' ? '' : `expected empty masked privateRoot, saw: ${out}`),
    });
    await check('report-agent: cannot read preserved lane-private harmless file', {
      command: () => reportShell(`cat ${leftoverFile}`),
      expect: 'fails',
    });
    await check('report-agent: cannot read preserved sibling queue', {
      command: () => reportShell(`cat ${workspace.instanceQueuePath('injection-instance-1')}`),
      expect: 'fails',
    });
    await check('report-agent: cannot read class queue', {
      command: () => reportShell(`cat ${classQueue}`),
      expect: 'fails',
    });
    await check('report-agent: cannot read merged collector', {
      command: () => reportShell(`cat ${workspace.publishedCollectorPath()}`),
      expect: 'fails',
    });
    await check('report-agent: cannot recover committed objects with git', {
      command: () => reportShell(`git -C ${deliverables} show HEAD:injection_exploit_collector.json`),
      expect: 'fails',
    });
    await check('report-agent: cannot overwrite published assembled report', {
      command: () => reportShell(`printf 'tampered' > ${assembledReport}`),
      expect: 'fails',
    });
    await check('report-agent: cannot overwrite preserved lane-private file', {
      command: () => reportShell(`printf 'tampered' > ${leftoverFile}`),
      expect: 'fails',
    });
    const hostLeftoverAfterReport = await readFile(leftoverFile, 'utf8');
    checks.push({
      name: 'report-agent: host lane-private file stayed untouched',
      expect: 'succeeds',
      ok: hostLeftoverAfterReport === leftoverContent,
      detail:
        hostLeftoverAfterReport === leftoverContent
          ? ''
          : `host content changed to ${JSON.stringify(hostLeftoverAfterReport)}`,
    });
    if (capability.pidNamespace && sibling.pid !== undefined) {
      await check('report-agent: cannot signal a sibling process', {
        command: () => reportShell(`kill -0 ${sibling.pid}`),
        expect: 'fails',
      });
    }

    // Symlinked auxiliary directory check: a symlink inside deliverables pointing to lane-private
    // MUST be rejected by `resolveSafeContainedPath` so it is never mounted into `bwrap`.
    const evilSchemasLink = path.join(deliverables, 'evil-schemas-link');
    await symlink(workspace.instanceDir('injection-instance-1'), evilSchemasLink);
    const resolvedEvilMount = await resolveSafeContainedPath(evilSchemasLink, {
      allowedRoots: [deliverables],
      deniedRoots: [workspace.privateRoot],
    });
    checks.push({
      name: 'mount-validation: rejects symlinked auxiliary directory pointing to lane-private',
      expect: 'succeeds',
      ok: resolvedEvilMount === undefined,
      detail: resolvedEvilMount === undefined ? '' : `unexpectedly allowed ${resolvedEvilMount}`,
    });

    // Single-instance exploit agent resumed with sharding DISABLED while preserved `lane-private`
    // files still exist on disk: MUST read ONLY its own class queue + shared deliverables, and
    // remain completely isolated from `lane-private`, sibling class queues, collectors, and `.git`.
    const siblingClassQueue = path.join(deliverables, 'xss_exploitation_queue.json');
    await writeFile(siblingClassQueue, '{"vulnerabilities":[{"vulnerability_id":"XSS-01"}]}\n');
    const singleExploitEnclosure = {
      repositoryRoot: repository,
      maskedDirs: [workspace.publishDir, workspace.privateRoot],
      writableDirs: [scratchpadDir],
      readablePaths: [classQueue, path.join(deliverables, 'recon_deliverable.md')],
      capability,
    };
    const singleExploitShell = runner(singleExploitEnclosure, repository);
    console.log(`\n[single-instance-exploit, resumed with sharding disabled while lane-private remains on disk]`);
    await check('single-instance-exploit: reads its own class queue', {
      command: () => singleExploitShell(`cat ${classQueue}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('INJ-01') ? '' : `unexpected output: ${out}`),
    });
    await check('single-instance-exploit: cannot read sibling class queue', {
      command: () => singleExploitShell(`cat ${siblingClassQueue}`),
      expect: 'fails',
    });
    await check('single-instance-exploit: cannot read preserved lane-private harmless file', {
      command: () => singleExploitShell(`cat ${leftoverFile}`),
      expect: 'fails',
    });
    await check('single-instance-exploit: cannot list preserved lane-private root', {
      command: () => singleExploitShell(`ls -A ${workspace.privateRoot}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.trim() === '' ? '' : `expected empty masked privateRoot, saw: ${out}`),
    });
    await check('single-instance-exploit: cannot read merged collector or git objects', {
      command: () => singleExploitShell(`git -C ${deliverables} show HEAD:injection_exploit_collector.json`),
      expect: 'fails',
    });
    if (capability.pidNamespace && sibling.pid !== undefined) {
      await check('single-instance-exploit: cannot signal a sibling process', {
        command: () => singleExploitShell(`kill -0 ${sibling.pid}`),
        expect: 'fails',
      });
    }

    // Dual-mount / internalPath alias isolation check: mirrors Docker runtime where both
    // `/app/workspaces/<ws>/.shannon/deliverables` and `/repos/repo/.shannon/deliverables` exist.
    const dualRepo = path.join(root, 'dual-repos', 'repo');
    const dualDeliverables = path.join(dualRepo, '.shannon', 'deliverables');
    const dualWorkspacesRoot = path.join(root, 'dual-workspaces');
    const dualInternalPath = path.join(dualWorkspacesRoot, 'ws-active', '.shannon');
    const dualInternalDeliverables = path.join(dualInternalPath, 'deliverables');
    const dualPrivateRoot = path.join(dualInternalPath, 'lane-private');
    const dualInstanceDir = path.join(dualPrivateRoot, 'ssrf', 'ssrf-instance-1');
    const dualInstanceQueue = path.join(dualInstanceDir, 'ssrf-instance-1_exploitation_queue.json');
    const dualAuthState = path.join(dualInternalPath, 'auth_state.json');
    const dualSessionJson = path.join(dualInternalPath, 'session.json');
    const dualOtherWsSecret = path.join(dualWorkspacesRoot, 'ws-other', '.shannon', 'deliverables', 'xss_evidence.md');

    await mkdir(dualDeliverables, { recursive: true });
    await mkdir(dualInternalDeliverables, { recursive: true });
    await mkdir(dualInstanceDir, { recursive: true });
    await mkdir(path.dirname(dualOtherWsSecret), { recursive: true });
    await writeFile(path.join(dualDeliverables, 'recon_deliverable.md'), '# dual recon\n');
    await writeFile(path.join(dualInternalDeliverables, 'xss_exploitation_evidence.md'), '# leaked xss\n');
    await writeFile(path.join(dualInternalDeliverables, 'xss_exploit_receipt.json'), '{"status":"success"}\n');
    await writeFile(dualSessionJson, '{"sessionId":"ws-active"}\n');
    await writeFile(dualOtherWsSecret, '# other ws secret\n');
    await writeFile(dualAuthState, '{"cookies":[]}\n');
    await writeFile(dualInstanceQueue, '{"vulnerabilities":[{"vulnerability_id":"SSRF-01"}]}\n');

    await writeFile(path.join(dualDeliverables, 'pre_recon_deliverable.md'), '# original pre-recon\n');
    await mkdir(path.join(dualRepo, '.playwright'), { recursive: true });
    await writeFile(
      path.join(dualRepo, '.playwright', 'cli.config.json'),
      JSON.stringify(
        {
          browser: {
            browserName: 'chromium',
            launchOptions: {
              channel: 'chromium',
              headless: true,
              args: ['--no-sandbox', '--disable-blink-features=AutomationControlled'],
              ignoreDefaultArgs: ['--enable-automation'],
            },
          },
        },
        null,
        2,
      ),
    );
    const noop = () => {};
    const resolvedDual = await resolveExecutionBoundary({
      mode: 'sharded-exploit',
      agentName: 'ssrf-exploit',
      repoPath: dualRepo,
      deliverablesDir: dualDeliverables,
      internalPath: dualInternalPath,
      authStatePath: dualAuthState,
      privateRoot: dualPrivateRoot,
      instanceDir: dualInstanceDir,
      instanceQueue: dualInstanceQueue,
      capability,
      logger: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
    });
    assert.ok(resolvedDual !== undefined, 'dual-mount boundary must resolve');
    // Mutate host file after snapshot copy to prove sharded-exploit reads its immutable copy.
    await writeFile(path.join(dualDeliverables, 'pre_recon_deliverable.md'), '# MUTATED AFTER PREPARE\n');
    const dualBash = resolvedDual.boundary.tools.find((tool) => tool.name === 'bash');
    assert.ok(dualBash !== undefined, 'dual-mount boundary must provide confined bash tool');

    const runDualBash = async (command) => {
      try {
        const res = await dualBash.execute('dual-bash', { command });
        const text = (res.content ?? []).map((c) => c.text ?? '').join('\n');
        if (res.isError) {
          return { ok: false, code: res.structuredContent?.exit_code ?? 1, stdout: '', stderr: text };
        }
        return { ok: true, stdout: text, stderr: '' };
      } catch (error) {
        return { ok: false, code: 1, stdout: '', stderr: error instanceof Error ? error.message : String(error) };
      }
    };

    console.log(`\n[dual-mount alias via resolveExecutionBoundary]`);
    await check('dual-mount: reads its own queue via bash', {
      command: () => runDualBash(`cat ${dualInstanceQueue}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('SSRF-01') ? '' : `unexpected output: ${out}`),
    });
    await check('dual-mount: reads allowed auth_state.json via bash', {
      command: () => runDualBash(`cat ${dualAuthState}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('"cookies"') ? '' : `unexpected output: ${out}`),
    });
    await check('dual-mount: cannot read internalPath/deliverables evidence alias via bash', {
      command: () => runDualBash(`cat ${path.join(dualInternalDeliverables, 'xss_exploitation_evidence.md')}`),
      expect: 'fails',
    });
    await check('dual-mount: cannot read internalPath/deliverables receipt alias via bash', {
      command: () => runDualBash(`cat ${path.join(dualInternalDeliverables, 'xss_exploit_receipt.json')}`),
      expect: 'fails',
    });
    await check('dual-mount: cannot read session.json under internalPath via bash', {
      command: () => runDualBash(`cat ${dualSessionJson}`),
      expect: 'fails',
    });
    await check('dual-mount: reads immutable copied pre_recon_deliverable snapshot despite later host write', {
      command: () => runDualBash(`cat ${path.join(dualDeliverables, 'pre_recon_deliverable.md')}`),
      expect: 'succeeds',
      assertStdout: (out) =>
        out.includes('# original pre-recon') && !out.includes('MUTATED') ? '' : `unexpected snapshot output: ${out}`,
    });
    await check('dual-mount: writes marker to isolated /dev/shm bounded <= 256M', {
      command: () =>
        runDualBash(
          'printf "shm-secret\\n" > /dev/shm/enclave-shm-test.txt && cat /dev/shm/enclave-shm-test.txt && df -Pm /dev/shm | awk "NR==2 {print \\$2}"',
        ),
      expect: 'succeeds',
      assertStdout: (out) => {
        if (!out.includes('shm-secret')) return `unexpected /dev/shm output: ${out}`;
        const lines = out.trim().split(/\r?\n/);
        const mb = Number(lines[lines.length - 1]);
        return Number.isFinite(mb) && mb > 0 && mb <= 256 ? '' : `expected /dev/shm size <= 256M, got: ${out}`;
      },
    });
    await check('dual-mount: blocks writes into immutable deliverable snapshot inside bwrap', {
      command: () => runDualBash(`touch ${path.join(dualDeliverables, 'pre_recon_deliverable.md')}`),
      expect: 'fails',
    });
    await check('dual-mount: cannot read sibling workspace under workspaces root via bash', {
      command: () => runDualBash(`cat ${dualOtherWsSecret}`),
      expect: 'fails',
    });
    await check('dual-mount: playwright-cli turn 1 opens page in persistent enclave', {
      command: () => runDualBash('playwright-cli -s=t1 open "data:text/html,<title>enclave-ok</title>"'),
      expect: 'succeeds',
    });
    await check('dual-mount: playwright-cli turn 2 reuses live browser session across bash calls', {
      command: () => runDualBash('playwright-cli -s=t1 eval "document.title"'),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('enclave-ok') ? '' : `unexpected playwright eval output: ${out}`),
    });
    await resolvedDual.boundary.dispose?.();
    await check('dual-mount: re-preparing boundary on same instanceDir after dispose succeeds without EACCES', {
      command: async () => {
        const rePrepared = await resolveExecutionBoundary({
          mode: 'sharded-exploit',
          agentName: 'ssrf-exploit',
          repoPath: dualRepo,
          deliverablesDir: dualDeliverables,
          internalPath: dualInternalPath,
          authStatePath: dualAuthState,
          privateRoot: dualPrivateRoot,
          instanceDir: dualInstanceDir,
          instanceQueue: dualInstanceQueue,
          capability,
          logger: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
        });
        await rePrepared?.boundary.dispose?.();
        return { ok: rePrepared !== undefined, stdout: 're-prepared', stderr: '' };
      },
      expect: 'succeeds',
      assertStdout: (out) => (out === 're-prepared' ? '' : `unexpected output: ${out}`),
    });
    await check('dual-mount: dispose leaves zero zombie or lingering chromium/playwright processes', {
      command: async () => {
        const res = await run('ps', ['-eo', 'stat=,comm=']).catch(() => ({ stdout: '' }));
        return { ok: true, stdout: res.stdout, stderr: '' };
      },
      expect: 'succeeds',
      assertStdout: (out) => {
        const lines = out
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean);
        const zombies = lines.filter((l) => l.startsWith('Z'));
        const lingering = lines.filter((l) => /chromium|chrome|playwright/i.test(l));
        if (zombies.length > 0) return `zombies found: ${zombies.join(', ')}`;
        if (lingering.length > 0) return `lingering browser procs found: ${lingering.join(', ')}`;
        return '';
      },
    });

    // End-to-end `resolveExecutionBoundary` checks for `report` and `auth-validation` over dual-mount:
    // staging subdir under `internalPath` MUST be writable while `session.json`, sibling attempts,
    // `lane-private`, and `internalPath/deliverables` stay hidden inside real `bwrap`.
    const dualReportMetaBase = path.join(dualInternalPath, 'report-meta');
    const dualReportMetaDir = path.join(dualReportMetaBase, 'attempt-1');
    const dualReportMetaSibling = path.join(dualReportMetaBase, 'attempt-2');
    const dualAuthStageBase = path.join(dualInternalPath, 'auth-state-staging');
    const dualAuthStageDir = path.join(dualAuthStageBase, 'attempt-1');
    const dualAuthStageSibling = path.join(dualAuthStageBase, 'attempt-2');
    const dualAssembledReport = path.join(dualDeliverables, 'comprehensive_security_assessment_report.input.md');
    await mkdir(dualReportMetaDir, { recursive: true });
    await mkdir(dualReportMetaSibling, { recursive: true });
    await mkdir(dualAuthStageDir, { recursive: true });
    await mkdir(dualAuthStageSibling, { recursive: true });
    await writeFile(dualAssembledReport, '# Dual Report\n');
    await writeFile(path.join(dualReportMetaSibling, 'sibling.txt'), 'sibling-report\n');
    await writeFile(path.join(dualAuthStageSibling, 'sibling.txt'), 'sibling-auth\n');

    const runBashTool = async (bashTool, command) => {
      try {
        const res = await bashTool.execute('boundary-bash', { command });
        const text = (res.content ?? []).map((c) => c.text ?? '').join('\n');
        if (res.isError) {
          return { ok: false, code: res.structuredContent?.exit_code ?? 1, stdout: '', stderr: text };
        }
        return { ok: true, stdout: text, stderr: '' };
      } catch (error) {
        return { ok: false, code: 1, stdout: '', stderr: error instanceof Error ? error.message : String(error) };
      }
    };

    const resolvedReport = await resolveExecutionBoundary({
      mode: 'report',
      repoPath: dualRepo,
      deliverablesDir: dualDeliverables,
      internalPath: dualInternalPath,
      reportMetaBaseDir: dualReportMetaBase,
      reportMetaDir: dualReportMetaDir,
      sharded: true,
      capability,
      logger: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
    });
    assert.ok(resolvedReport !== undefined, 'report boundary must resolve');
    const reportBash = resolvedReport.boundary.tools.find((tool) => tool.name === 'bash');
    assert.ok(reportBash !== undefined, 'report boundary must provide confined bash tool');

    console.log(`\n[report via resolveExecutionBoundary on dual-mount]`);
    await check('report-resolve: writes into SHANNON_REPORT_META_DIR via bash', {
      command: () => runBashTool(reportBash, `printf '{"ok":true}\n' > "$SHANNON_REPORT_META_DIR/report.json" && cat "$SHANNON_REPORT_META_DIR/report.json"`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('"ok":true') ? '' : `unexpected output: ${out}`),
    });
    await check('report-resolve: reads assembled report via bash', {
      command: () => runBashTool(reportBash, `cat ${dualAssembledReport}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('Dual Report') ? '' : `unexpected output: ${out}`),
    });
    await check('report-resolve: cannot read session.json under internalPath via bash', {
      command: () => runBashTool(reportBash, `cat ${dualSessionJson}`),
      expect: 'fails',
    });
    await check('report-resolve: cannot read internalPath/deliverables alias via bash', {
      command: () => runBashTool(reportBash, `cat ${path.join(dualInternalDeliverables, 'xss_exploitation_evidence.md')}`),
      expect: 'fails',
    });
    await check('report-resolve: cannot read sibling report attempt via bash', {
      command: () => runBashTool(reportBash, `cat ${path.join(dualReportMetaSibling, 'sibling.txt')}`),
      expect: 'fails',
    });

    const resolvedAuth = await resolveExecutionBoundary({
      mode: 'auth-validation',
      repoPath: dualRepo,
      deliverablesDir: dualDeliverables,
      internalPath: dualInternalPath,
      authStageBaseDir: dualAuthStageBase,
      authStageDir: dualAuthStageDir,
      sharded: true,
      capability,
      logger: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
    });
    assert.ok(resolvedAuth !== undefined, 'auth-validation boundary must resolve');
    const authBash = resolvedAuth.boundary.tools.find((tool) => tool.name === 'bash');
    assert.ok(authBash !== undefined, 'auth-validation boundary must provide confined bash tool');
    const skillPath = process.env.PLAYWRIGHT_CLI_SKILL_PATH?.trim() || '/app/.claude/skills/playwright-cli/SKILL.md';

    console.log(`\n[auth-validation via resolveExecutionBoundary on dual-mount]`);
    await check('auth-validation-resolve: writes into authStageDir via bash', {
      command: () => runBashTool(authBash, `printf '{"cookies":[]}\n' > ${dualAuthStageDir}/auth-state.json && cat ${dualAuthStageDir}/auth-state.json`),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('"cookies"') ? '' : `unexpected output: ${out}`),
    });
    await check('auth-validation-resolve: reads Playwright SKILL.md via bash', {
      command: () => runBashTool(authBash, `head -n 3 ${skillPath}`),
      expect: 'succeeds',
      assertStdout: (out) => (out.trim().length > 0 ? '' : 'empty SKILL.md output'),
    });
    await check('auth-validation-resolve: cannot read session.json under internalPath via bash', {
      command: () => runBashTool(authBash, `cat ${dualSessionJson}`),
      expect: 'fails',
    });
    await check('auth-validation-resolve: cannot read internalPath/deliverables alias via bash', {
      command: () => runBashTool(authBash, `cat ${path.join(dualInternalDeliverables, 'xss_exploitation_evidence.md')}`),
      expect: 'fails',
    });
    await check('auth-validation-resolve: cannot read /dev/shm marker from sibling enclave', {
      command: () => runBashTool(authBash, 'cat /dev/shm/enclave-shm-test.txt'),
      expect: 'fails',
    });
    await check('auth-validation-resolve: cannot read sibling auth attempt via bash', {
      command: () => runBashTool(authBash, `cat ${path.join(dualAuthStageSibling, 'sibling.txt')}`),
      expect: 'fails',
    });
    await resolvedReport.boundary.dispose?.();
    await resolvedAuth.boundary.dispose?.();

    const missingDelivAuth = await resolveExecutionBoundary({
      mode: 'auth-validation',
      repoPath: dualRepo,
      deliverablesDir: path.join(dualRepo, '.shannon-nonexistent', 'deliverables'),
      internalPath: dualInternalPath,
      authStageBaseDir: dualAuthStageBase,
      authStageDir: dualAuthStageDir,
      sharded: true,
      capability,
      logger: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
    });
    assert.ok(missingDelivAuth !== undefined);
    const missingDelivBash = missingDelivAuth.boundary.tools.find((t) => t.name === 'bash');
    await check('auth-validation-resolve: works when deliverablesDir does not exist yet', {
      command: () => runBashTool(missingDelivBash, 'echo missing-deliv-ok'),
      expect: 'succeeds',
      assertStdout: (out) => (out.includes('missing-deliv-ok') ? '' : `unexpected output: ${out}`),
    });
    await missingDelivAuth.boundary.dispose?.();
  } finally {
    sibling?.kill('SIGKILL');
    await rm(root, { recursive: true, force: true });
  }

  const failed = checks.filter((entry) => !entry.ok);
  for (const entry of checks) console.log(`${entry.ok ? 'PASS' : 'FAIL'}  ${entry.name}${entry.detail ? ` — ${entry.detail}` : ''}`);
  console.log(`\n${checks.length - failed.length}/${checks.length} checks passed`);
  if (failed.length > 0) {
    console.error(`\nBREACH: ${failed.map((entry) => entry.name).join(' | ')}`);
    process.exit(1);
  }
}

await main();
