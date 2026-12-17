import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  buildLaneReceipt,
  digestBytes,
  laneReceiptPath,
  inspectCommittedLaneEvidence,
  laneReceiptVerdict,
  MAX_RECEIPT_SHARD_COUNT,
  queueFingerprintOf,
} from '../apps/worker/src/services/lane-receipt.ts';
import { LANE_INSTANCE_LIMIT } from '../apps/worker/src/types/run-limits.ts';

const FIRST_QUEUE = [
  { ID: 'INJ-01', vulnerability_type: 'SQL Injection', endpoint: '/a' },
  { ID: 'INJ-02', vulnerability_type: 'Command Injection', endpoint: '/b' },
];
// Same length, same mechanical IDs, DIFFERENT findings: the case receipt provenance exists for.
const SECOND_QUEUE = [
  { ID: 'INJ-01', vulnerability_type: 'SQL Injection', endpoint: '/z' },
  { ID: 'INJ-02', vulnerability_type: 'Command Injection', endpoint: '/y' },
];
const QUEUE_IDS = ['INJ-01', 'INJ-02'];
const COLLECTOR = '[{"vulnerability_id":"INJ-01","status":"exploited"}]\n';
const EVIDENCE = '# Injection exploitation evidence\n\nINJ-01 exploited.\n';

function receiptFor(entries = FIRST_QUEUE, evidence = { collectorBytes: COLLECTOR, evidenceBytes: EVIDENCE }) {
  return buildLaneReceipt({
    vulnClass: 'injection',
    entries,
    queueIds: QUEUE_IDS,
    shardCount: 2,
    collectorBytes: evidence.collectorBytes,
    evidenceBytes: evidence.evidenceBytes,
  });
}

function committedFor(entries = FIRST_QUEUE, evidence = { collectorBytes: COLLECTOR, evidenceBytes: EVIDENCE }) {
  return {
    vulnClass: 'injection',
    queueIds: QUEUE_IDS,
    queueFingerprint: queueFingerprintOf(entries),
    collectorBytes: evidence.collectorBytes,
    evidenceBytes: evidence.evidenceBytes,
  };
}
test('a receipt adopts evidence produced for the same queue content', () => {
  const receipt = receiptFor();
  assert.equal(laneReceiptVerdict(receipt, committedFor()), 'adopt');

  // Entry order is not a content change: the shard plan may write the queue in any order.
  assert.equal(queueFingerprintOf([...FIRST_QUEUE].reverse()), queueFingerprintOf(FIRST_QUEUE));

  // A collector may omit queue items the agent ruled false positives: publication stands.
  const sparse = receiptFor(FIRST_QUEUE, {
    collectorBytes: '[]\n',
    evidenceBytes: EVIDENCE,
  });
  assert.equal(
    laneReceiptVerdict(sparse, committedFor(FIRST_QUEUE, { collectorBytes: '[]\n', evidenceBytes: EVIDENCE })),
    'adopt',
  );
});

test('a receipt with an implausible shard count is not usable for recovery', () => {
  // Receipt upper bound must stay pinned to the worker's configured ceiling (`LANE_INSTANCE_LIMIT`).
  assert.equal(MAX_RECEIPT_SHARD_COUNT, LANE_INSTANCE_LIMIT);

  // `shardCount` decides which instances a recovery promotes, so it cannot be taken on faith: a
  // negative, fractional, zero or over-wide plan describes instances the scheduler cannot have built.
  for (const shardCount of [0, -1, 1.5, Number.NaN, 99, '2', undefined]) {
    const receipt = { ...receiptFor(), shardCount };
    assert.equal(
      laneReceiptVerdict(receipt, committedFor()),
      'unreadable',
      `shardCount ${String(shardCount)} must not describe a shard plan`,
    );
  }
  // The widest buildable plan for a 2-entry queue is 2; that stays adoptable.
  const widest = { ...receiptFor(), shardCount: QUEUE_IDS.length };
  assert.equal(laneReceiptVerdict(widest, committedFor()), 'adopt');

  // P2 regression: even when the queue has 6 entries, the worker ceiling is 5, so a receipt
  // claiming 6 shards must be rejected as unreadable while 5 shards remains adoptable.
  const sixEntries = Array.from({ length: 6 }, (_, i) => ({
    ID: `INJ-0${i + 1}`,
    vulnerability_type: 'SQL Injection',
    endpoint: `/ep-${i + 1}`,
  }));
  const sixIds = sixEntries.map((entry) => entry.ID);
  const sixCommitted = {
    vulnClass: 'injection',
    queueIds: sixIds,
    queueFingerprint: queueFingerprintOf(sixEntries),
    collectorBytes: COLLECTOR,
    evidenceBytes: EVIDENCE,
  };
  const validFive = buildLaneReceipt({
    vulnClass: 'injection',
    entries: sixEntries,
    queueIds: sixIds,
    shardCount: 5,
    collectorBytes: COLLECTOR,
    evidenceBytes: EVIDENCE,
  });
  assert.equal(laneReceiptVerdict(validFive, sixCommitted), 'adopt');
  assert.equal(
    laneReceiptVerdict({ ...validFive, shardCount: 6 }, sixCommitted),
    'unreadable',
    'shardCount above worker limit (5) must be rejected even on a 6-entry queue',
  );
});

test('a receipt only adopts the evidence committed beside it', () => {
  const receipt = receiptFor();

  // A different queue of the same shape must NOT be adopted, even though its IDs match exactly.
  assert.equal(laneReceiptVerdict(receipt, committedFor(SECOND_QUEUE)), 'reject');

  // The pairing clause: the ordinary single-session path rewrites the collector and markdown WITHOUT
  // writing a receipt, so a later run can leave an old receipt describing evidence it never saw.
  // Queue provenance alone would call that a finished class.
  // It NAMES this queue, so this is our run with the wrong bytes beside it — a damaged publication,
  // not history: 'mismatch' (which recovery reports as unverifiable) rather than 'reject' (a rerun).
  assert.equal(
    laneReceiptVerdict(receipt, committedFor(FIRST_QUEUE, { collectorBytes: '[]\n', evidenceBytes: EVIDENCE })),
    'mismatch',
  );
  assert.equal(
    laneReceiptVerdict(
      receipt,
      committedFor(FIRST_QUEUE, { collectorBytes: COLLECTOR, evidenceBytes: '# rewritten by a later run\n' }),
    ),
    'mismatch',
  );
  // Even a one-byte change to the evidence is a different document.
  assert.equal(
    laneReceiptVerdict(
      receipt,
      committedFor(FIRST_QUEUE, { collectorBytes: COLLECTOR, evidenceBytes: `${EVIDENCE} ` }),
    ),
    'mismatch',
  );

  // A different class or a different assignment is also not this run.
  assert.equal(laneReceiptVerdict(receipt, { ...committedFor(), vulnClass: 'xss' }), 'reject');
  assert.equal(laneReceiptVerdict({ ...receipt, assignedIds: ['INJ-01'] }, committedFor()), 'reject');
});

test('an unusable receipt stops recovery instead of being treated as history', () => {
  // A version 1 receipt still carries queue provenance, so it can say "this is my run" — it just
  // cannot vouch for the bytes, which is a mismatch, never a rerun over our own evidence.
  assert.equal(laneReceiptVerdict({ ...receiptFor(), schemaVersion: 1 }, committedFor()), 'mismatch');
  // A version 1 receipt for ANOTHER queue is ordinary history all the same.
  assert.equal(laneReceiptVerdict({ ...receiptFor(), schemaVersion: 1 }, committedFor(SECOND_QUEUE)), 'reject');
  assert.equal(laneReceiptVerdict(null, committedFor()), 'unreadable');
  assert.equal(laneReceiptVerdict('INJ-01', committedFor()), 'unreadable');
  // A version 2 receipt that lost its digests cannot verify anything, and guessing would bless
  // whatever evidence happens to sit in the branch.
  const { collectorSha256: _collector, ...withoutDigests } = receiptFor();
  assert.equal(laneReceiptVerdict(withoutDigests, committedFor()), 'unreadable');
  assert.equal(laneReceiptVerdict({ ...receiptFor(), schemaVersion: 3 }, committedFor()), 'unreadable');
  assert.equal(laneReceiptVerdict({ ...receiptFor(), assignedIds: 'INJ-01' }, committedFor()), 'unreadable');
});

test('an interrupted git read is never mistaken for evidence', async () => {
  // A git process that never ran, or was killed, reports `exitCode: null` while its stdout buffer can
  // still hold plausible bytes — a full commit hash, or a whole collector. Reading those as an answer
  // is what let `rev-parse` and `show` return 'adopt' from a read nobody could confirm. So every read
  // in the chain is stubbed to succeed EXCEPT the one under test, and the outcome must be
  // 'unverifiable' — never 'adopt', and never a rerun that would overwrite the evidence.
  const COMMIT = 'a'.repeat(40);
  const receipt = JSON.stringify(receiptFor());
  const tracked = ['injection_exploit_collector.json', 'injection_exploitation_evidence.md', 'injection_exploit_receipt.json'];

  const gitStub = (overrides = {}) => {
    const calls = [];
    const runner = async (args) => {
      const command = args.slice(1).join(' ');
      calls.push(command);
      const override = overrides[command];
      if (override !== undefined) return override;
      if (command === 'rev-parse --verify HEAD') return { stdout: `${COMMIT}\n`, stderr: '', exitCode: 0 };
      if (command.startsWith('ls-tree')) return { stdout: tracked.map((name) => `${name}\0`).join(''), stderr: '', exitCode: 0 };
      if (command === `show ${COMMIT}:injection_exploit_receipt.json`) return { stdout: receipt, stderr: '', exitCode: 0 };
      if (command === `show ${COMMIT}:injection_exploit_collector.json`) return { stdout: COLLECTOR, stderr: '', exitCode: 0 };
      if (command === `show ${COMMIT}:injection_exploitation_evidence.md`) return { stdout: EVIDENCE, stderr: '', exitCode: 0 };
      return { stdout: '', stderr: `unexpected git command: ${command}`, exitCode: 1 };
    };
    return { runner, calls };
  };

  const inspect = (git) =>
    inspectCommittedLaneEvidence({
      vulnClass: 'injection',
      collectorRel: 'injection_exploit_collector.json',
      evidenceRel: 'injection_exploitation_evidence.md',
      queueIds: QUEUE_IDS,
      entries: FIRST_QUEUE,
      git,
    });

  // Control: with every read confirmed, the same fixture DOES adopt — so the failures below are the
  // null exit codes and nothing else.
  const control = await inspect(gitStub().runner);
  assert.equal(control.kind, 'adopt');
  assert.equal(control.commitHash, COMMIT);

  // `rev-parse` returns a complete, valid hash but never reported an exit — the process was killed.
  const killedRevParse = await inspect(
    gitStub({ 'rev-parse --verify HEAD': { stdout: `${COMMIT}\n`, stderr: '', exitCode: null } }).runner,
  );
  assert.equal(killedRevParse.kind, 'unverifiable', 'an unconfirmed HEAD cannot be inspected, let alone adopted');

  // The message alone is not a fact. A killed `rev-parse` can leave "not a git repository" in its
  // stderr buffer exactly as easily as a live one reports it, and treating that as "nothing was ever
  // published" sent recovery back to re-run over evidence it had never read. Only git's own non-zero
  // EXIT may say the directory is not a repository.
  const killedNotARepo = await inspect(
    gitStub({
      'rev-parse --verify HEAD': {
        stdout: '',
        stderr: 'fatal: not a git repository (or any of the parent directories): .git',
        exitCode: null,
      },
    }).runner,
  );
  assert.equal(killedNotARepo.kind, 'unverifiable', 'an interrupted read may not be read as "never published"');

  // `git show` returns the whole collector but never reported an exit.
  const killedShow = await inspect(
    gitStub({
      [`show ${COMMIT}:injection_exploit_collector.json`]: { stdout: COLLECTOR, stderr: '', exitCode: null },
    }).runner,
  );
  assert.equal(killedShow.kind, 'unverifiable', 'an unconfirmed read cannot be adopted as evidence');

  // Same for the receipt and the evidence: the whole chain, not just the collector.
  for (const rel of ['injection_exploit_receipt.json', 'injection_exploitation_evidence.md']) {
    const killed = await inspect(gitStub({ [`show ${COMMIT}:${rel}`]: { stdout: 'anything', stderr: '', exitCode: null } }).runner);
    assert.equal(killed.kind, 'unverifiable', `an unconfirmed read of ${rel} cannot be adopted`);
  }

  // An unconfirmed listing must not be read as "the commit tracks nothing", which would send a run
  // with real published evidence back to re-run over it.
  const killedListing = await inspect(
    gitStub({ [`ls-tree -r -z --name-only ${COMMIT} -- injection_exploit_collector.json injection_exploitation_evidence.md injection_exploit_receipt.json`]: { stdout: '', stderr: '', exitCode: null } }).runner,
  );
  assert.equal(killedListing.kind, 'unverifiable');
});

test('receipt digests describe the exact committed bytes', () => {
  // Recovery hashes what HEAD holds, so the receipt must be built from the very strings written.
  assert.equal(receiptFor().collectorSha256, digestBytes(COLLECTOR));
  assert.equal(receiptFor().evidenceSha256, digestBytes(EVIDENCE));
  // Digesting the JSON of a parsed collector instead of its bytes would not match.
  assert.notEqual(receiptFor().collectorSha256, digestBytes(JSON.stringify(JSON.parse(COLLECTOR))));
});

test('recovery reads HEAD and refuses evidence the receipt does not describe', async (t) => {
  // Exercised against a real temporary repository, because the two cases that matter exist only in
  // git history: a receipt from an earlier sharded run paired with evidence a later run rewrote, and
  // a receipt whose bytes are damaged. Stubbing the git calls would prove nothing about either.
  const { execFile } = await import('node:child_process');
  const { mkdtemp, mkdir, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const run = promisify(execFile);

  const repo = await mkdtemp(join(tmpdir(), 'shannon-lane-recovery-'));
  t.after(() => rm(repo, { recursive: true, force: true }));
  // The deliverables folder is its own repository in Shannon, and the activity passes bare
  // filenames against it — so the fixture is a repository rooted there, not at the worktree top.
  const dir = join(repo, '.shannon/deliverables');
  await mkdir(dir, { recursive: true });
  // The runner receives a full argv with the executable first and reports git's exit status instead
  // of throwing, matching runGitCommandOutcome — recovery must see failures, not exceptions.
  const gitIn = (cwd) => async (args) => {
    try {
      const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd });
      return { stdout, stderr, exitCode: 0 };
    } catch (error) {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
    }
  };
  const git = gitIn(dir);
  await run('git', ['init', '-q'], { cwd: dir });
  await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: dir });
  await run('git', ['config', 'user.name', 'lane test'], { cwd: dir });

  const entries = [
    { ID: 'INJ-01', vulnerability_type: 'SQL Injection', endpoint: '/a' },
    { ID: 'INJ-02', vulnerability_type: 'Command Injection', endpoint: '/b' },
  ];
  const queueIds = ['INJ-01', 'INJ-02'];
  const collectorRel = 'injection_exploit_collector.json';
  const evidenceRel = 'injection_exploitation_evidence.md';
  const receiptRel = laneReceiptPath('injection');
  const published = {
    collectorBytes: '[{"vulnerability_id":"INJ-01","status":"exploited"}]\n',
    evidenceBytes: '# Injection exploitation evidence\n\nINJ-01 exploited.\n',
  };
  const receipt = buildLaneReceipt({ vulnClass: 'injection', entries, queueIds, shardCount: 2, ...published });

  const commit = async (files, message) => {
    for (const [name, content] of Object.entries(files)) await writeFile(join(dir, name), content);
    await run('git', ['add', '-A'], { cwd: dir });
    await run('git', ['commit', '-qm', message], { cwd: dir });
  };
  const inspect = () =>
    inspectCommittedLaneEvidence({ vulnClass: 'injection', collectorRel, evidenceRel, queueIds, entries, git });

  await commit(
    { [collectorRel]: published.collectorBytes, [evidenceRel]: published.evidenceBytes, [receiptRel]: JSON.stringify(receipt) },
    'lane merge',
  );
  const adopted = await inspect();
  assert.equal(adopted.kind, 'adopt');
  assert.equal(adopted.commitHash, (await run('git', ['rev-parse', 'HEAD'], { cwd: dir })).stdout.trim());
  assert.equal(adopted.shardCount, 2, 'recovery must learn the published shard count from the receipt');

  // The ordinary single-session path rewrites both files and writes no receipt. The old receipt is
  // still in history and still names this queue, so queue provenance alone would adopt a class whose
  // published evidence came from somewhere else entirely. Because the receipt NAMES this queue, this
  // is a damaged publication of our own run — re-running would overwrite it, so it must stop.
  await commit({ [evidenceRel]: '# rewritten by the ordinary single-session path\n' }, 'single-session evidence');
  const mixed = await inspect();
  assert.equal(mixed.kind, 'unverifiable');
  assert.match(mixed.reason, /does not match the evidence committed/);

  // A different queue with the same mechanical IDs is likewise not this run.
  await commit({ [evidenceRel]: published.evidenceBytes }, 'restore evidence for the digest check');
  const otherQueue = [entries[0], { ...entries[1], endpoint: '/elsewhere' }];
  const other = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel,
    evidenceRel,
    queueIds,
    entries: otherQueue,
    git,
  });
  assert.equal(other.kind, 'rerun');

  // A HEAD that exists but whose bytes git cannot produce is damage too: it is not "never published".
  // Simulated by deleting the blob objects the commit points at, which is what a pruned or corrupted
  // object store looks like from the outside.
  // The previous commit restored the exact published bytes, so HEAD is adoptable again here.
  assert.equal((await inspect()).kind, 'adopt');
  for (const rel of [collectorRel, evidenceRel, receiptRel]) {
    const sha = (await run('git', ['rev-parse', `HEAD:${rel}`], { cwd: dir })).stdout.trim();
    await rm(join(dir, '.git', 'objects', sha.slice(0, 2), sha.slice(2)), { force: true });
  }
  const unreadable = await inspect();
  assert.equal(unreadable.kind, 'unverifiable');
  assert.match(unreadable.reason, /could not be read/);
  await run('git', ['reset', '-q', '--hard', 'HEAD'], { cwd: dir });

  // A damaged receipt is not history: the evidence in the branch cannot be described, so adoption
  // and re-running are both wrong and the caller must fail instead. The collector and evidence are
  // rewritten in this commit so git re-hashes the blobs the fixture pruned above.
  await commit(
    {
      [collectorRel]: published.collectorBytes,
      [evidenceRel]: published.evidenceBytes,
      [receiptRel]: 'not json',
    },
    'corrupt receipt',
  );
  const damaged = await inspect();
  assert.equal(damaged.kind, 'unverifiable');

  // A receipt that parses but lost the digests cannot verify anything either.
  const { collectorSha256: _collector, evidenceSha256: _evidence, ...withoutDigests } = receipt;
  await commit({ [receiptRel]: JSON.stringify(withoutDigests) }, 'receipt without digests');
  assert.equal((await inspect()).kind, 'unverifiable');

  // And a class that never published simply runs.
  const empty = await mkdtemp(join(tmpdir(), 'shannon-lane-empty-'));
  t.after(() => rm(empty, { recursive: true, force: true }));
  await run('git', ['init', '-q'], { cwd: empty });
  await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: empty });
  await run('git', ['config', 'user.name', 'lane test'], { cwd: empty });
  await writeFile(join(empty, 'unrelated.md'), 'x\n');
  await run('git', ['add', '-A'], { cwd: empty });
  await run('git', ['commit', '-qm', 'initial'], { cwd: empty });
  const fresh = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel,
    evidenceRel,
    queueIds,
    entries,
    git: gitIn(empty),
  });
  assert.equal(fresh.kind, 'rerun');
  assert.match(fresh.reason, /no complete published evidence/);
});

test('recovery reads, verifies and reports a single immutable commit', async (t) => {
  // A concurrent commit can move HEAD between the resolve and the reads. The old code followed the
  // ref, so it verified one commit's bytes and then reported another commit's hash — a promotion
  // pointed at a commit that published nothing.
  const { execFile } = await import('node:child_process');
  const { mkdtemp, mkdir, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const run = promisify(execFile);

  const entries = [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection', endpoint: '/a' }];
  const queueIds = ['INJ-01'];
  const collectorRel = 'injection_exploit_collector.json';
  const evidenceRel = 'injection_exploitation_evidence.md';
  const receiptRel = laneReceiptPath('injection');
  const collectorBytes = '[{"vulnerability_id":"INJ-01","status":"exploited"}]\n';
  const evidenceBytes = '# Injection exploitation evidence\n\nINJ-01 exploited.\n';
  const receipt = buildLaneReceipt({
    vulnClass: 'injection',
    entries,
    queueIds,
    shardCount: 1,
    collectorBytes,
    evidenceBytes,
  });
  const publishedFiles = {
    [collectorRel]: collectorBytes,
    [evidenceRel]: evidenceBytes,
    [receiptRel]: JSON.stringify(receipt),
  };

  const newRepo = async (prefix) => {
    const root = await mkdtemp(join(tmpdir(), prefix));
    t.after(() => rm(root, { recursive: true, force: true }));
    const dir = join(root, '.shannon/deliverables');
    await mkdir(dir, { recursive: true });
    await run('git', ['init', '-q'], { cwd: dir });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: dir });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: dir });
    const commit = async (files, message) => {
      for (const [name, content] of Object.entries(files)) await writeFile(join(dir, name), content);
      await run('git', ['add', '-A'], { cwd: dir });
      await run('git', ['commit', '-qm', message], { cwd: dir });
      return (await run('git', ['rev-parse', 'HEAD'], { cwd: dir })).stdout.trim();
    };
    const base = async (args) => {
      try {
        const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd: dir });
        return { stdout, stderr, exitCode: 0 };
      } catch (error) {
        return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
      }
    };
    return { dir, commit, base, run };
  };

  // Case 1: HEAD is the commit that published the evidence, and a concurrent commit rewrites that
  // evidence the moment HEAD is resolved. Reads must stay on the resolved commit, so this still
  // adopts — and reports the hash whose bytes were read.
  const one = await newRepo('shannon-lane-moves-head-');
  const published = await one.commit(publishedFiles, 'lane merge');
  const rewritten = await one.commit({ [evidenceRel]: '# rewritten by a later single-session run\n' }, 'later run');
  await one.run('git', ['reset', '-q', '--hard', published], { cwd: one.dir });
  let moved = false;
  const movingRunner = async (args) => {
    const outcome = await one.base(args);
    if (!moved && args[1] === 'rev-parse') {
      moved = true;
      await one.run('git', ['reset', '-q', '--hard', rewritten], { cwd: one.dir });
    }
    return outcome;
  };
  const pinned = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel,
    evidenceRel,
    queueIds,
    entries,
    git: movingRunner,
  });
  assert.equal(moved, true);
  assert.equal(pinned.kind, 'adopt');
  assert.equal(pinned.commitHash, published);
  // The adopted hash is the one whose bytes the receipt describes, not whatever HEAD became.
  assert.equal(
    (await one.run('git', ['show', `${pinned.commitHash}:${evidenceRel}`], { cwd: one.dir })).stdout,
    evidenceBytes,
  );

  // Case 2: the resolved commit publishes nothing while the repo's newer commit does. Following the
  // ref would adopt the newer bytes under the older hash; pinned reads must simply see no evidence.
  const two = await newRepo('shannon-lane-empty-head-');
  const empty = await two.commit({ 'unrelated.md': 'x\n' }, 'before any lane ran');
  const withEvidence = await two.commit(publishedFiles, 'lane merge');
  await two.run('git', ['reset', '-q', '--hard', empty], { cwd: two.dir });
  let swapped = false;
  const swapRunner = async (args) => {
    const outcome = await two.base(args);
    if (!swapped && args[1] === 'rev-parse') {
      swapped = true;
      await two.run('git', ['reset', '-q', '--hard', withEvidence], { cwd: two.dir });
    }
    return outcome;
  };
  const stale = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel,
    evidenceRel,
    queueIds,
    entries,
    git: swapRunner,
  });
  assert.equal(stale.kind, 'rerun');
  assert.match(stale.reason, /no complete published evidence/);
});

test('a git read failure is unverifiable, only absent history is a rerun', async (t) => {
  // "Nothing was published" and "the read failed" lead to opposite decisions: re-running over
  // unreadable evidence overwrites a record nobody can vouch for, so they must not share an outcome.
  const { execFile } = await import('node:child_process');
  const { mkdtemp, mkdir, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const run = promisify(execFile);

  const entries = [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection', endpoint: '/a' }];
  const options = {
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries,
  };

  // An I/O style failure from the resolve is NOT empty history.
  const ioFailure = await inspectCommittedLaneEvidence({
    ...options,
    git: async () => ({ stdout: '', stderr: 'fatal: unable to read .git/HEAD: Input/output error', exitCode: 128 }),
  });
  assert.equal(ioFailure.kind, 'unverifiable');
  assert.match(ioFailure.reason, /HEAD could not be resolved/);

  // A silent failure with no stderr is likewise not evidence of an empty repository.
  const silent = await inspectCommittedLaneEvidence({
    ...options,
    git: async () => ({ stdout: '', stderr: '', exitCode: null }),
  });
  assert.equal(silent.kind, 'unverifiable');

  // A repository with no commits yet really has published nothing.
  const root = await mkdtemp(join(tmpdir(), 'shannon-lane-unborn-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const dir = join(root, '.shannon/deliverables');
  await mkdir(dir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: dir });
  const unbornRunner = async (args) => {
    try {
      const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd: dir });
      return { stdout, stderr, exitCode: 0 };
    } catch (error) {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
    }
  };
  const unborn = await inspectCommittedLaneEvidence({ ...options, git: unbornRunner });
  assert.equal(unborn.kind, 'rerun');
  assert.match(unborn.reason, /no commit history/);

  // A directory that is not a repository at all is the same situation.
  const plain = await mkdtemp(join(tmpdir(), 'shannon-lane-norepo-'));
  t.after(() => rm(plain, { recursive: true, force: true }));
  const notARepo = await inspectCommittedLaneEvidence({
    ...options,
    git: async (args) => {
      try {
        const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd: plain });
        return { stdout, stderr, exitCode: 0 };
      } catch (error) {
        return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
      }
    },
  });
  assert.equal(notARepo.kind, 'rerun');
  assert.match(notARepo.reason, /no commit history/);
});

// --- lane input parking: the isolation boundary is file placement, not argument text ------------

test('a corrupt ref is unverifiable while an unborn repository is a rerun', async (t) => {
  const { mkdir, mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const { execFile } = await import('node:child_process');
  const { inspectCommittedLaneEvidence } = await import('../apps/worker/src/services/lane-receipt.ts');

  const run = promisify(execFile);
  const options = {
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries: [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection' }],
  };
  const runnerIn = (cwd) => async (args) => {
    try {
      const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd });
      return { stdout, stderr, exitCode: 0 };
    } catch (error) {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
    }
  };

  // An unborn repository has genuinely published nothing: rerun is the correct conclusion.
  const unbornRoot = await mkdtemp(join(tmpdir(), 'shannon-lane-unborn-ref-'));
  t.after(() => rm(unbornRoot, { recursive: true, force: true }));
  const unbornDir = join(unbornRoot, '.shannon', 'deliverables');
  await mkdir(unbornDir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: unbornDir });
  const unborn = await inspectCommittedLaneEvidence({ ...options, git: runnerIn(unbornDir) });
  assert.equal(unborn.kind, 'rerun');
  assert.match(unborn.reason, /no commit history/);

  // A repository that HAS commits but whose branch ref is corrupt reports the same
  // "Needed a single revision" as an empty one, so that message cannot decide. Re-running here would
  // silently discard evidence the class already published.
  const corruptRoot = await mkdtemp(join(tmpdir(), 'shannon-lane-corrupt-ref-'));
  t.after(() => rm(corruptRoot, { recursive: true, force: true }));
  const corruptDir = join(corruptRoot, '.shannon', 'deliverables');
  await mkdir(corruptDir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: corruptDir });
  await writeFile(join(corruptDir, 'recon_deliverable.md'), '# recon\n');
  await run('git', ['add', '-A'], { cwd: corruptDir });
  await run(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'publish'],
    { cwd: corruptDir },
  );
  const { stdout: branch } = await run('git', ['symbolic-ref', '--short', 'HEAD'], { cwd: corruptDir });
  // Corrupt the ref the same way a bad write or a truncated pack would: the branch now names garbage.
  await writeFile(join(corruptDir, '.git', 'refs', 'heads', branch.trim()), 'not-a-sha\n');

  const corrupt = await inspectCommittedLaneEvidence({ ...options, git: runnerIn(corruptDir) });
  assert.equal(corrupt.kind, 'unverifiable');
  assert.match(corrupt.reason, /HEAD could not be resolved/);
});

test('a deleted branch ref keeps its evidence and is reported unverifiable, not never-published', async (t) => {
  const { mkdir, mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const { execFile } = await import('node:child_process');
  const { inspectCommittedLaneEvidence } = await import('../apps/worker/src/services/lane-receipt.ts');

  const run = promisify(execFile);
  const options = {
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries: [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection' }],
  };
  const runnerIn = (cwd) => async (args) => {
    try {
      const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd });
      return { stdout, stderr, exitCode: 0 };
    } catch (error) {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
    }
  };

  const root = await mkdtemp(join(tmpdir(), 'shannon-lane-lost-ref-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const dir = join(root, '.shannon', 'deliverables');
  await mkdir(dir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: dir });
  await writeFile(join(dir, 'recon_deliverable.md'), '# recon\n');
  await run('git', ['add', '-A'], { cwd: dir });
  await run('git', ['-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'publish'], { cwd: dir });
  const { stdout: branch } = await run('git', ['symbolic-ref', '--short', 'HEAD'], { cwd: dir });

  // Remove the only ref. The commit and its evidence are still in the object database and readable
  // by hash — `rev-list --all --count` returns 0 here precisely because it only counts commits
  // reachable from EXISTING refs, so a count of 0 does NOT mean nothing was published.
  await run('git', ['update-ref', '-d', `refs/heads/${branch.trim()}`], { cwd: dir });
  const { stdout: count } = await run('git', ['rev-list', '--all', '--count'], { cwd: dir });
  assert.equal(count.trim(), '0');

  const verdict = await inspectCommittedLaneEvidence({ ...options, git: runnerIn(dir) });
  // Rerunning would overwrite evidence that is still recoverable, so this must NOT be a rerun.
  assert.equal(verdict.kind, 'unverifiable');
  assert.match(verdict.reason, /HEAD could not be resolved/);
});

test('a first attempt that appears to have published nothing is only a rerun when no commit exists', async (t) => {
  const { mkdir, mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const { execFile } = await import('node:child_process');
  const { inspectCommittedLaneEvidence } = await import('../apps/worker/src/services/lane-receipt.ts');

  const run = promisify(execFile);
  const options = {
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries: [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection' }],
  };
  const runnerIn = (cwd) => async (args) => {
    try {
      const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd });
      return { stdout, stderr, exitCode: 0 };
    } catch (error) {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
    }
  };

  // Staged but never committed: blobs exist, no commit object does. Nothing was published, so a
  // rerun is correct — this is the case the object probe must still allow.
  const root = await mkdtemp(join(tmpdir(), 'shannon-lane-staged-only-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const dir = join(root, '.shannon', 'deliverables');
  await mkdir(dir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: dir });
  await writeFile(join(dir, 'recon_deliverable.md'), '# recon\n');
  await run('git', ['add', '-A'], { cwd: dir });

  const verdict = await inspectCommittedLaneEvidence({ ...options, git: runnerIn(dir) });
  assert.equal(verdict.kind, 'rerun');
  assert.match(verdict.reason, /no commit history/);
});

test('an interrupted listing is unverifiable, never "nothing was published"', async () => {
  // An interrupted `ls-tree` (spawn never ran or was killed) reports exitCode null and empty stdout.
  // Empty output is exactly what "this commit tracks none of these files" looks like, so treating it
  // as absence would re-run the class over evidence that may well be there.
  const { inspectCommittedLaneEvidence } = await import('../apps/worker/src/services/lane-receipt.ts');

  const runner = async (args) => {
    if (args[1] === 'rev-parse') return { stdout: 'a'.repeat(40), stderr: '', exitCode: 0 };
    if (args[1] === 'ls-tree') return { stdout: '', stderr: '', exitCode: null };
    return { stdout: '', stderr: 'unexpected call', exitCode: 1 };
  };

  const verdict = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries: [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection' }],
    git: runner,
  });
  assert.equal(verdict.kind, 'unverifiable');
  assert.match(verdict.reason, /did not complete/);
});

test('a receipt whose evidence is only partly committed is unverifiable, not a rerun', async (t) => {
  // The merge step writes receipt + collector + evidence in one commit. A receipt without its
  // evidence is a publication that started and did not finish — the one case where re-running would
  // quietly replace a partial record.
  const { execFile } = await import('node:child_process');
  const { mkdir, mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const { inspectCommittedLaneEvidence } = await import('../apps/worker/src/services/lane-receipt.ts');

  const run = promisify(execFile);
  const runnerIn = (cwd) => async (args) => {
    try {
      const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd });
      return { stdout, stderr, exitCode: 0 };
    } catch (error) {
      return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
    }
  };

  const root = await mkdtemp(join(tmpdir(), 'shannon-lane-partial-publication-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const dir = join(root, '.shannon', 'deliverables');
  await mkdir(dir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: dir });
  // Receipt only: the collector and the markdown never made it into the commit.
  await writeFile(
    join(dir, 'injection_exploit_receipt.json'),
    JSON.stringify({
      schemaVersion: 2,
      vulnClass: 'injection',
      queueFingerprint: 'f'.repeat(64),
      assignedIds: ['INJ-01'],
      shardCount: 2,
      collectorSha256: 'a'.repeat(64),
      evidenceSha256: 'b'.repeat(64),
    }),
  );
  await run('git', ['add', '-A'], { cwd: dir });
  await run('git', ['-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'partial'], { cwd: dir });

  const verdict = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries: [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection' }],
    git: runnerIn(dir),
  });
  assert.equal(verdict.kind, 'unverifiable');
  assert.match(verdict.reason, /names evidence missing from/);
  assert.match(verdict.reason, /injection_exploit_collector\.json/);
});

test('laneReceiptVerdict accepts renumberedEvidenceSha256 and transient git failures mark retryable: true', async (t) => {
  const { digestBytes, inspectCommittedLaneEvidence, laneReceiptVerdict } = await import(
    '../apps/worker/src/services/lane-receipt.ts'
  );
  const renumberedMd = '# Dense Renumbered Evidence\n';
  const receipt = {
    ...receiptFor(),
    renumberedEvidenceSha256: digestBytes(renumberedMd),
  };
  assert.equal(
    laneReceiptVerdict(receipt, {
      vulnClass: 'injection',
      queueIds: QUEUE_IDS,
      queueFingerprint: receipt.queueFingerprint,
      collectorBytes: COLLECTOR,
      evidenceBytes: renumberedMd,
    }),
    'adopt',
  );

  const eagain = await inspectCommittedLaneEvidence({
    vulnClass: 'injection',
    collectorRel: 'injection_exploit_collector.json',
    evidenceRel: 'injection_exploitation_evidence.md',
    queueIds: ['INJ-01'],
    entries: [{ ID: 'INJ-01', vulnerability_type: 'SQL Injection' }],
    git: async () => ({
      stdout: '',
      stderr: 'error: cannot fork: EAGAIN resource temporarily unavailable',
      exitCode: 128,
    }),
  });
  assert.equal(eagain.kind, 'unverifiable');
  assert.equal(eagain.retryable, true);

  const { isTransientGitReadFailure } = await import('../apps/worker/src/services/lane-receipt.ts');
  assert.equal(isTransientGitReadFailure('fatal: unable to open object: Too many open files', 128), true);
  assert.equal(isTransientGitReadFailure('fatal: unable to read tree: Input/output error', 128), true);

  // computeRenumber must not stamp `renumberedEvidenceSha256` when the receipt does not match
  // the committed collector/evidence digests it claims to describe.
  const { execFile } = await import('node:child_process');
  const { mkdir, mkdtemp, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { promisify } = await import('node:util');
  const run = promisify(execFile);
  const { computeRenumber } = await import('../apps/worker/dist/services/renumber-core.js');
  const root = await mkdtemp(join(tmpdir(), 'shannon-renumber-receipt-guard-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const delivDir = join(root, '.shannon', 'deliverables');
  await mkdir(delivDir, { recursive: true });
  await run('git', ['init', '-q'], { cwd: delivDir });
  const queueBytes = `${JSON.stringify({ vulnerabilities: [] })}\n`;
  await writeFile(join(delivDir, 'injection_exploitation_queue.json'), queueBytes);
  await writeFile(
    join(delivDir, 'injection_reconciliation_manifest.json'),
    JSON.stringify({
      session_id: 's1',
      vulnerability_class: 'injection',
      schema_version: 1,
      producer_queue: { path: 'injection_exploitation_queue.json', blob_sha: 'a'.repeat(40) },
      consumer_files: [{ path: 'injection_exploitation_queue.json', sha256: digestBytes(queueBytes) }],
      input_digests: [
        { artifactKind: 'producer-observations', sha256: 'a'.repeat(64) },
        { artifactKind: 'supplemental-observations', sha256: 'b'.repeat(64) },
        { artifactKind: 'fixed-tasks', sha256: 'c'.repeat(64) },
      ],
      lineage: {},
    }),
  );
  await writeFile(join(delivDir, 'injection_exploit_collector.json'), '[]\n');
  await writeFile(join(delivDir, 'injection_exploitation_evidence.md'), '# Tampered Evidence\n');
  await writeFile(
    join(delivDir, 'injection_exploit_receipt.json'),
    JSON.stringify({
      schemaVersion: 2,
      vulnClass: 'injection',
      queueFingerprint: 'f'.repeat(64),
      assignedIds: ['INJ-01'],
      shardCount: 2,
      collectorSha256: digestBytes('[]\n'),
      evidenceSha256: '0'.repeat(64),
    }),
  );
  await run('git', ['add', '-A'], { cwd: delivDir });
  await run('git', ['-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'mismatched receipt'], {
    cwd: delivDir,
  });
  const products = await computeRenumber(delivDir, 'injection');
  assert.ok(products !== null);
  assert.equal(products.updatedReceipt, undefined, 'mismatched receipt must not be laundered by renumbering');
});
