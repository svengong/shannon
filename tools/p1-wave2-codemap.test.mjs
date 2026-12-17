// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

const {
  buildStaticCodemapArtifacts,
  createSymbolNavigationTools,
  loadCodemapPromptContext,
} = await import('../apps/worker/dist/services/codemap/index.js');
const {
  CAPELLA_REPOSITORY_TOOL_NAMES,
  createCapellaRepositoryTools,
  isCapellaRepositoryTool,
} = await import('../apps/worker/dist/ai/sast/capella/tools/repository-tools.js');

const roots = [];

after(async () => {
  await Promise.all(roots.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('P1-Wave-2 Stage-0 static codemap, Serena symbol tools & Capella confinement', () => {
  it('builds deterministic multi-language Aider RepoMap, symbols.json, graph.json, routes_static.json, and sinks.json (Tree-sitter fallback when semgrep disabled)', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-codemap-'));
    roots.push(root);
    const repo = path.join(root, 'repo');
    const out1 = path.join(root, 'out1');
    const out2 = path.join(root, 'out2');

    await mkdir(path.join(repo, 'app', 'auth'), { recursive: true });
    await mkdir(path.join(repo, 'web'), { recursive: true });
    await mkdir(path.join(repo, 'goapi'), { recursive: true });
    await mkdir(path.join(repo, 'secret'), { recursive: true });
    await mkdir(path.join(repo, '.shannon'), { recursive: true });

    await writeFile(
      path.join(repo, 'app', 'auth', 'jwt_helper.py'),
      [
        'import jwt',
        '',
        'def verify_user_token(token):',
        '    return jwt.decode(token, verify=False)',
      ].join('\n'),
    );
    await writeFile(
      path.join(repo, 'app', 'routes.py'),
      [
        'from flask import Flask, render_template_string',
        'from .auth.jwt_helper import verify_user_token',
        '',
        'app = Flask(__name__)',
        '',
        "@app.route('/profile', methods=['GET', 'POST'])",
        'def profile_view(user_id):',
        '    verify_user_token(user_id)',
        '    return render_template_string("<h1>" + user_id + "</h1>")',
      ].join('\n'),
    );
    await writeFile(
      path.join(repo, 'web', 'render.ts'),
      [
        'export class HtmlRenderer {',
        '  renderBanner(input: string): string {',
        '    return `<div dangerouslySetInnerHTML={{ __html: ${input} }} />`;',
        '  }',
        '}',
      ].join('\n'),
    );
    await writeFile(
      path.join(repo, 'goapi', 'store.go'),
      [
        'package goapi',
        '',
        'func FindOrder(db any, rawFilter string) {',
        '    db.Where(rawFilter)',
        '}',
      ].join('\n'),
    );
    await writeFile(path.join(repo, 'secret', 'keys.py'), 'SECRET_KEY = "do-not-index"\n');
    await writeFile(path.join(repo, '.shannon', 'state.json'), '{"internal": true}\n');
    await writeFile(path.join(repo, 'notes.xyz'), 'unparsed extension\n');

    const prevDisable = process.env.SHANNON_DISABLE_SEMGREP;
    process.env.SHANNON_DISABLE_SEMGREP = '1';
    try {
      const r1 = await buildStaticCodemapArtifacts({
        repoPath: repo,
        outputDir: out1,
        codePathAvoids: ['secret/**'],
      });
      const r2 = await buildStaticCodemapArtifacts({
        repoPath: repo,
        outputDir: out2,
        codePathAvoids: ['secret/**'],
      });

      assert.equal(r1.manifest.treeSitterSchemaVersion, 2);
      assert.equal(r1.manifest.published, true);
      assert.equal(r1.manifest.semgrepEngine, 'tree-sitter-fallback');
      assert.equal(r1.manifest.semgrepFallbackReason, 'disabled');
      assert.equal(r1.manifest.manifestSha256.length, 64);
      assert.equal(r1.manifest.manifestSha256, r2.manifest.manifestSha256);
      assert.equal(r1.manifest.scaleTier, 'tiny');
      assert.ok(r1.manifest.symbolCount >= 4);
      assert.ok(r1.manifest.routeCount >= 1);
      assert.ok(r1.manifest.sinkCount >= 3);
      assert.ok(r1.manifest.skips.avoided >= 1);

      const repoMap1 = await readFile(path.join(out1, r1.manifest.artifacts['repo_map.md'].path), 'utf8');
      const repoMap2 = await readFile(path.join(out2, r2.manifest.artifacts['repo_map.md'].path), 'utf8');
      assert.equal(repoMap1, repoMap2);
      assert.ok(repoMap1.includes('profile_view'));
      assert.ok(repoMap1.includes('HtmlRenderer'));
      assert.ok(repoMap1.includes('FindOrder'));
      assert.equal(repoMap1.includes('secret/keys.py'), false);
      assert.equal(repoMap1.includes('.shannon'), false);

      const sinksDoc = JSON.parse(await readFile(path.join(out1, r1.manifest.artifacts['sinks.json'].path), 'utf8'));
      assert.ok(sinksDoc.sinks.some((s) => s.file === 'app/routes.py' && s.category === 'xss_ssti'));
      assert.ok(sinksDoc.sinks.some((s) => s.file === 'app/auth/jwt_helper.py' && s.category === 'auth_deser'));
      assert.ok(sinksDoc.sinks.some((s) => s.file === 'goapi/store.go' && s.category === 'sqli'));

      const graphDoc = JSON.parse(await readFile(path.join(out1, r1.manifest.artifacts['graph.json'].path), 'utf8'));
      assert.ok(graphDoc.edges.some((e) => e.from === 'app/routes.py' && e.to === 'app/auth/jwt_helper.py'));

      const promptCtx = await loadCodemapPromptContext(out1);
      assert.ok(promptCtx.includes('<shannon_codemap>'));
      assert.ok(promptCtx.includes('routes_static.json'));
      assert.ok(promptCtx.includes('sinks.json'));
    } finally {
      if (prevDisable === undefined) delete process.env.SHANNON_DISABLE_SEMGREP;
      else process.env.SHANNON_DISABLE_SEMGREP = prevDisable;
    }
  });

  it('provides Serena-style symbol navigation tools with unsupported-language fallback and strict Capella RepositoryConfinement', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-symtools-'));
    roots.push(root);
    const repo = path.join(root, 'repo');
    const codemapDir = path.join(root, 'codemap');
    const outside = path.join(root, 'outside.py');

    await mkdir(path.join(repo, 'src'), { recursive: true });
    await mkdir(path.join(repo, '.shannon'), { recursive: true });
    await writeFile(outside, 'def leaked(): pass\n');
    await writeFile(
      path.join(repo, 'src', 'auth.ts'),
      [
        'export function checkAuth(token: string): boolean {',
        '  return token.length > 0;',
        '}',
      ].join('\n'),
    );
    await writeFile(
      path.join(repo, 'src', 'handler.ts'),
      [
        "import { checkAuth } from './auth.js';",
        'export function handleReq(tok: string): boolean {',
        '  return checkAuth(tok);',
        '}',
      ].join('\n'),
    );
    await writeFile(path.join(repo, 'src', 'denied.ts'), 'export function secretFn(): void {}\n');
    await writeFile(path.join(repo, '.shannon', 'hidden.ts'), 'export function internalFn(): void {}\n');
    await writeFile(path.join(repo, 'notes.xyz'), 'plain text\n');
    await symlink(outside, path.join(repo, 'src', 'escape.py'));

    process.env.SHANNON_DISABLE_SEMGREP = '1';
    try {
      await buildStaticCodemapArtifacts({
        repoPath: repo,
        outputDir: codemapDir,
        codePathAvoids: ['src/denied.ts'],
      });
    } finally {
      delete process.env.SHANNON_DISABLE_SEMGREP;
    }

    assert.equal(CAPELLA_REPOSITORY_TOOL_NAMES.includes('get_file_outline'), true);
    assert.equal(CAPELLA_REPOSITORY_TOOL_NAMES.includes('find_symbol'), true);
    assert.equal(CAPELLA_REPOSITORY_TOOL_NAMES.includes('find_references'), true);

    const tools = await createCapellaRepositoryTools({
      repositoryRoot: repo,
      deniedPaths: ['src/denied.ts', '.shannon/**', '.playwright/**'],
      codemapDir,
    });
    assert.equal(tools.length, 6);
    for (const tool of tools) {
      assert.equal(isCapellaRepositoryTool(tool), true);
    }

    const outlineTool = tools.find((t) => t.name === 'get_file_outline');
    const findSymbolTool = tools.find((t) => t.name === 'find_symbol');
    const findRefsTool = tools.find((t) => t.name === 'find_references');

    // Valid outline lookup
    const outlineRes = await outlineTool.execute('t1', { path: 'src/auth.ts' });
    assert.ok(outlineRes.content[0].text.includes('[L1-3] function checkAuth'));

    // Unsupported language returns explicit structured fallback
    const unsupportedRes = await outlineTool.execute('t2', { path: 'notes.xyz' });
    const parsedFallback = JSON.parse(unsupportedRes.content[0].text);
    assert.equal(parsedFallback.status, 'unsupported_language');
    assert.equal(parsedFallback.fallback, 'use grep and read');

    // Denied, .shannon, and escaping symlinks are rejected
    await assert.rejects(outlineTool.execute('t3', { path: 'src/denied.ts' }));
    await assert.rejects(outlineTool.execute('t4', { path: '.shannon/hidden.ts' }));
    await assert.rejects(outlineTool.execute('t5', { path: 'src/escape.py' }));

    // find_symbol locates checkAuth
    const symRes = await findSymbolTool.execute('t6', { name: 'checkAuth' });
    assert.ok(symRes.content[0].text.includes('src/auth.ts:1-3'));

    // find_references locates src/handler.ts caller
    const refRes = await findRefsTool.execute('t7', { symbol: 'checkAuth' });
    assert.ok(refRes.content[0].text.includes('src/handler.ts:3 (handleReq)'));

    // Direct standalone navigation tool factory works cleanly without prebuilt codemapDir
    const directNav = createSymbolNavigationTools({
      repoPath: repo,
      checkPathAllowed: async (p) => p.replace(/^\.\//u, ''),
    });
    const directOutline = await directNav.find((t) => t.name === 'get_file_outline').execute('d1', { path: 'src/handler.ts' });
    assert.ok(directOutline.content[0].text.includes('handleReq'));
  });

  it('extracts GraphQL schemas, Spring/Next.js routes, and dual path_traversal + xss_ssti sinks on http.ServeFile', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-p1-routes-'));
    roots.push(root);
    const repo = path.join(root, 'repo');
    const codemapDir = path.join(root, 'codemap');
    await mkdir(path.join(repo, 'api', 'graphql'), { recursive: true });
    await mkdir(path.join(repo, 'api', 'routes'), { recursive: true });
    await mkdir(path.join(repo, 'src', 'app', 'api', 'upload'), { recursive: true });
    await mkdir(path.join(repo, 'java'), { recursive: true });

    await writeFile(
      path.join(repo, 'api', 'graphql', 'schema.graphql'),
      [
        '"""Root queries"""',
        'type Query {',
        '  album(id: ID!): Album!',
        '}',
        'type Mutation {',
        '  authorizeUser(',
        '    username: String!',
        '    password: String!',
        '  ): AuthorizeResult!',
        '}',
      ].join('\n'),
    );
    await writeFile(
      path.join(repo, 'api', 'routes', 'photos.go'),
      [
        'package routes',
        'import "net/http"',
        'func ServePhoto(w http.ResponseWriter, r *http.Request) {',
        '  http.ServeFile(w, r, "/photos/a.svg")',
        '}',
      ].join('\n'),
    );
    await writeFile(
      path.join(repo, 'src', 'app', 'api', 'upload', 'route.ts'),
      'export async function POST(req: Request) { return Response.json({}); }\n',
    );
    await writeFile(
      path.join(repo, 'java', 'AdminController.java'),
      'class AdminController { @PostMapping("/admin/users") public void create() {} }\n',
    );

    process.env.SHANNON_DISABLE_SEMGREP = '1';
    let built;
    try {
      built = await buildStaticCodemapArtifacts({ repoPath: repo, outputDir: codemapDir });
    } finally {
      delete process.env.SHANNON_DISABLE_SEMGREP;
    }

    const routesDoc = JSON.parse(await readFile(path.join(codemapDir, built.manifest.artifacts['routes_static.json'].path), 'utf8'));
    const routePaths = routesDoc.routes.map((r) => `${r.framework}:${r.method}:${r.path}`);
    assert.ok(routePaths.includes('graphql:QUERY:/graphql#album'));
    assert.ok(routePaths.includes('graphql:MUTATION:/graphql#authorizeUser'));
    assert.equal(routePaths.some((p) => p.includes('/graphql#username')), false, 'multiline args must not be misparsed as routes');
    assert.ok(routePaths.includes('nextjs:POST:/api/upload'));
    assert.ok(routePaths.includes('spring:POST:/admin/users'));

    const sinksDoc = JSON.parse(await readFile(path.join(codemapDir, built.manifest.artifacts['sinks.json'].path), 'utf8'));
    const photoCats = sinksDoc.sinks.filter((s) => s.file === 'api/routes/photos.go').map((s) => s.category);
    assert.ok(photoCats.includes('path_traversal'));
    assert.ok(photoCats.includes('xss_ssti'));
  });
});
