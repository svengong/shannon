// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import type ParserNamespace from 'web-tree-sitter';
import type { ParsedSourceSignals, RouteRecord, SinkConfidence, SinkRecord, SymbolEntry, SymbolKind } from './types.js';

type ParserConstructor = typeof ParserNamespace;
type ParserInstance = ParserNamespace;
type SyntaxNode = ParserNamespace.SyntaxNode;

const require = createRequire(import.meta.url);

let parserInitPromise: Promise<ParserConstructor> | null = null;
const loadedLanguages = new Map<string, Promise<ParserNamespace.Language | null>>();

const EXTENSION_TO_GRAMMAR: Readonly<Record<string, string>> = {
  '.py': 'python',
  '.pyw': 'python',
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.ts': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.tsx': 'tsx',
  '.go': 'go',
  '.java': 'java',
  '.php': 'php',
  '.phtml': 'php',
  '.rb': 'ruby',
  '.c': 'c',
  '.h': 'c',
  '.cc': 'cpp',
  '.cpp': 'cpp',
  '.cxx': 'cpp',
  '.hpp': 'cpp',
  '.rs': 'rust',
  '.cs': 'c_sharp',
  '.kt': 'kotlin',
  '.kts': 'kotlin',
  '.sh': 'bash',
};

const FUNCTION_NODE_TYPES = new Set([
  'function_definition',
  'function_declaration',
  'generator_function_declaration',
  'method_definition',
  'method_declaration',
  'constructor_declaration',
  'function_item',
  'method',
  'singleton_method',
]);

const CONTAINER_NODE_TYPES = new Set([
  'class_definition',
  'class_declaration',
  'interface_declaration',
  'type_alias_declaration',
  'enum_declaration',
  'trait_declaration',
  'struct_item',
  'enum_item',
  'trait_item',
  'impl_item',
  'type_spec',
  'class',
  'module',
]);

const CALL_NODE_TYPES = new Set([
  'call',
  'call_expression',
  'method_invocation',
  'function_call_expression',
  'member_call_expression',
]);

const IMPORT_NODE_TYPES = new Set([
  'import_statement',
  'import_from_statement',
  'import_spec',
  'import_declaration',
  'preproc_include',
  'use_declaration',
  'namespace_use_declaration',
]);

const IDENT_STOPWORDS = new Set([
  'self',
  'this',
  'cls',
  'true',
  'false',
  'null',
  'None',
  'True',
  'False',
  'undefined',
  'string',
  'number',
  'boolean',
  'object',
  'void',
  'any',
  'int',
  'str',
  'bool',
  'err',
  'ctx',
  'req',
  'res',
  'app',
  'fmt',
  'len',
  'print',
  'console',
  'log',
]);

export function grammarForFile(relPath: string): string | null {
  const ext = path.posix.extname(relPath.toLowerCase());
  return EXTENSION_TO_GRAMMAR[ext] ?? null;
}

async function getParserConstructor(): Promise<ParserConstructor> {
  if (!parserInitPromise) {
    parserInitPromise = (async () => {
      try {
        const ParserCtor = require('web-tree-sitter') as ParserConstructor;
        await ParserCtor.init();
        return ParserCtor;
      } catch (error) {
        parserInitPromise = null;
        throw error;
      }
    })();
  }
  return parserInitPromise;
}

async function loadGrammar(grammarName: string): Promise<ParserNamespace.Language | null> {
  let pending = loadedLanguages.get(grammarName);
  if (!pending) {
    pending = (async () => {
      try {
        const ParserCtor = await getParserConstructor();
        const wasmPath = require.resolve(`tree-sitter-wasms/out/tree-sitter-${grammarName}.wasm`);
        return await ParserCtor.Language.load(wasmPath);
      } catch {
        loadedLanguages.delete(grammarName);
        return null;
      }
    })();
    loadedLanguages.set(grammarName, pending);
  }
  const resolved = await pending;
  if (!resolved) {
    loadedLanguages.delete(grammarName);
  }
  return resolved;
}

function compactSignature(node: SyntaxNode, sourceLines: readonly string[]): string {
  const firstLine = (sourceLines[node.startPosition.row] ?? '').trim();
  const bodyCut = firstLine.replace(/\{[\s\S]*$/u, '').trim();
  const collapsed = bodyCut.replace(/\s+/gu, ' ');
  return collapsed.length > 160 ? `${collapsed.slice(0, 157)}...` : collapsed;
}

function extractNodeName(node: SyntaxNode): string | null {
  const named = node.childForFieldName('name') ?? node.childForFieldName('declarator') ?? node.childForFieldName('type');
  if (named) {
    if (named.type === 'function_declarator' || named.type === 'pointer_declarator') {
      const inner = extractNodeName(named);
      if (inner) return inner;
    }
    const text = named.text.trim();
    const match = /[A-Za-z_][A-Za-z0-9_$]*/u.exec(text);
    if (match) return match[0];
  }
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i);
    if (!child) continue;
    if (
      child.type === 'identifier' ||
      child.type === 'type_identifier' ||
      child.type === 'property_identifier' ||
      child.type === 'field_identifier' ||
      child.type === 'constant'
    ) {
      return child.text.trim();
    }
  }
  return null;
}

function inferSymbolKind(node: SyntaxNode, hasClassParent: boolean): SymbolKind {
  if (node.type === 'type_spec') {
    const typeChild = node.childForFieldName('type');
    if (typeChild?.type === 'struct_type') return 'struct';
    if (typeChild?.type === 'interface_type') return 'interface';
    return 'type';
  }
  if (node.type.includes('interface') || node.type.includes('trait')) return 'interface';
  if (node.type.includes('struct')) return 'struct';
  if (node.type.includes('type_alias')) return 'type';
  if (node.type === 'module') return 'module';
  if (CONTAINER_NODE_TYPES.has(node.type)) return 'class';
  if (hasClassParent || node.type === 'method_definition' || node.type === 'method_declaration') {
    return 'method';
  }
  return 'function';
}

function enclosingSymbolAtLine(symbols: readonly SymbolEntry[], line: number): string {
  let best: SymbolEntry | undefined;
  for (const sym of symbols) {
    if (line >= sym.startLine && line <= sym.endLine) {
      if (!best || sym.endLine - sym.startLine <= best.endLine - best.startLine) {
        best = sym;
      }
    }
  }
  return best ? (best.parent ? `${best.parent}.${best.name}` : best.name) : '<module>';
}

function makeSinkId(file: string, line: number, category: string, ruleId: string): string {
  return createHash('sha256').update(`${file}:${line}:${category}:${ruleId}`).digest('hex').slice(0, 12);
}

interface SinkRulePattern {
  readonly ruleId: string;
  readonly category: string;
  readonly confidence: SinkConfidence;
  readonly pattern: RegExp;
  readonly matchNonCallLine?: boolean;
}

const STRUCTURAL_SINK_PATTERNS: readonly SinkRulePattern[] = [
  { ruleId: 'ts.sqli.execute-or-raw', category: 'sqli', confidence: 'high', pattern: /\.(?:execute|executemany|raw|Raw|Exec|Query|QueryRow|Where)\s*\(/u },
  { ruleId: 'ts.sqli.gorm-find', category: 'sqli', confidence: 'medium', pattern: /\.Find\s*\(\s*[^,)]+,\s*[^")][^)]*\)/u },
  { ruleId: 'ts.cmdi.exec', category: 'cmdi', confidence: 'high', pattern: /\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output)|child_process\.(?:exec|execSync)|exec\.Command|shell_exec|Runtime\.getRuntime\(\)\.exec)\s*\(/u },
  { ruleId: 'ts.ssti.template-string', category: 'xss_ssti', confidence: 'high', pattern: /\b(?:render_template_string|Markup)\s*\(/u },
  { ruleId: 'ts.xss.jinja-safe', category: 'xss_ssti', confidence: 'high', pattern: /\|\s*safe\b/u },
  { ruleId: 'ts.xss.dom-sink', category: 'xss_ssti', confidence: 'high', pattern: /\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\(|\binsertAdjacentHTML\s*\(/u },
  { ruleId: 'ts.xss.go-template-unsafe', category: 'xss_ssti', confidence: 'medium', pattern: /\btemplate\.(?:HTML|JS|HTMLAttr)\s*\(/u },
  { ruleId: 'ts.xss.file-serve-mime', category: 'xss_ssti', confidence: 'medium', pattern: /\b(?:http\.ServeFile|flask\.send_file|send_file)\s*\(|\.\bsendFile\s*\(/u },
  { ruleId: 'ts.path.file-serve', category: 'path_traversal', confidence: 'medium', pattern: /\b(?:http\.ServeFile|send_file|os\.Open|os\.ReadFile|fs\.readFile(?:Sync)?|file_get_contents)\s*\(|\.\bsendFile\s*\(/u },
  { ruleId: 'ts.ssrf.outbound', category: 'ssrf', confidence: 'medium', pattern: /\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|http\.(?:Get|NewRequest)|axios\.(?:get|post)|fetch)\s*\(/u },
  { ruleId: 'ts.auth.deser-jwt', category: 'auth_deser', confidence: 'high', pattern: /\b(?:pickle\.loads?|yaml\.(?:unsafe_)?load|unserialize)\s*\(|jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|verify_signature['"]?\s*:\s*False)|\b(?:http\.SetCookie|jwt\.Parse|jwt\.verify|bcrypt\.CompareHashAndPassword|md5\.(?:New|Sum)|sha1\.New|hashlib\.md5)\s*\(|\bdocument\.cookie\s*=|\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/u },
  { ruleId: 'ts.auth.ws-check-origin', category: 'auth_deser', confidence: 'medium', pattern: /\bCheckOrigin\s*:\s*func\b/u, matchNonCallLine: true },
];

const ROUTE_DECORATOR_RE = /@(?:app|bp|blueprint|router|api)\.(route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"](?:[^)]*methods\s*=\s*\[([^\]]+)\])?/iu;
const SPRING_MAPPING_RE = /@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\((?:[^)]*?(?:value|path)?\s*=?\s*['"]([^'"]+)['"])?/u;
const DJANGO_PATH_RE = /\b(?:re_)?path\s*\(\s*r?['"]([^'"]+)['"]\s*,\s*([A-Za-z0-9_.]+)/u;
const NEXTJS_EXPORT_HANDLER_RE = /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\b/u;
const EXPRESS_CHI_ROUTE_RE = /\b(?:app|router|r|[a-zA-Z_][A-Za-z0-9_]*Router)\.(get|post|put|delete|patch|Handle|HandleFunc|Get|Post|Put|Delete|GET|POST|PUT|DELETE)\s*\(\s*['"]([^'"]+)['"]/u;
const STDLIB_HTTP_ROUTE_RE = /\bhttp\.HandleFunc\s*\(\s*['"]([^'"]+)['"]\s*,\s*([A-Za-z0-9_.$]+)/u;
const GO_GRAPHQL_RESOLVER_RE = /^\s*func\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*?([A-Za-z_][A-Za-z0-9_]*)Resolver\s*\)\s*([A-Z][A-Za-z0-9_]*)\s*\(/u;
const GQL_DECORATOR_RE = /@(Mutation|Query)\s*\(/u;

const GRAPHQL_BUILTIN_SCALARS = new Set(['String', 'Int', 'Float', 'Boolean', 'ID']);
const GRAPHQL_SENSITIVE_FIELD_RE =
  /(?:owner|user|token|secret|password|share|album|media|path|email|role|admin|key|account|org|tenant)/iu;
const GRAPHQL_ROOT_TYPES = new Set(['Query', 'Mutation', 'Subscription']);

function parseGraphqlSchemaFile(relPath: string, lines: readonly string[]): ParsedSourceSignals {
  const routes: RouteRecord[] = [];
  const symbols: SymbolEntry[] = [];
  const referencedNames = new Set<string>();
  let activeBlock: { kind: 'type' | 'interface'; name: string; startLine: number; headerSig: string } | null = null;
  let inBlockComment = false;
  let braceDepth = 0;
  let parenDepth = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i] ?? '';
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const tripleQuotes = (trimmed.match(/"""/gu) || []).length;
    if (tripleQuotes % 2 === 1) {
      inBlockComment = !inBlockComment;
      continue;
    }
    if (inBlockComment || tripleQuotes >= 2 || /^"[^"]*"$/u.test(trimmed)) continue;

    if (!activeBlock) {
      const typeMatch = /^(?:extend\s+)?(type|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b/u.exec(trimmed);
      if (typeMatch) {
        const blockKind = typeMatch[1] as 'type' | 'interface';
        const typeName = typeMatch[2]!;
        const headerSig = trimmed.replace(/\{[\s\S]*$/u, '').trim().slice(0, 160);
        activeBlock = { kind: blockKind, name: typeName, startLine: lineNo, headerSig };
        braceDepth = (trimmed.match(/\{/gu) || []).length - (trimmed.match(/\}/gu) || []).length;
        parenDepth = 0;
        if (trimmed.includes('}') && braceDepth <= 0) {
          symbols.push({
            name: typeName,
            kind: blockKind === 'interface' ? 'interface' : 'class',
            file: relPath,
            signature: headerSig,
            startLine: lineNo,
            endLine: lineNo,
          });
          activeBlock = null;
        }
        continue;
      }
      continue;
    }

    if (braceDepth <= 0 && !trimmed.includes('{')) {
      symbols.push({
        name: activeBlock.name,
        kind: activeBlock.kind === 'interface' ? 'interface' : 'class',
        file: relPath,
        signature: activeBlock.headerSig,
        startLine: activeBlock.startLine,
        endLine: Math.max(activeBlock.startLine, lineNo - 1),
      });
      activeBlock = null;
      continue;
    }

    if (braceDepth === 1 && parenDepth === 0) {
      const fieldMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|:)/u.exec(trimmed);
      if (fieldMatch) {
        const fieldName = fieldMatch[1]!;
        const sig = trimmed.replace(/#.*$/u, '').trim().slice(0, 160);
        symbols.push({
          name: fieldName,
          kind: 'method',
          file: relPath,
          signature: sig,
          startLine: lineNo,
          endLine: lineNo,
          parent: activeBlock.name,
        });

        const colonIdx = trimmed.lastIndexOf(':');
        const returnTypeRaw = colonIdx >= 0 ? trimmed.slice(colonIdx + 1) : '';
        const returnTypeMatch = /([A-Za-z_][A-Za-z0-9_]*)/u.exec(returnTypeRaw);
        const returnType = returnTypeMatch?.[1];
        if (returnType && !GRAPHQL_BUILTIN_SCALARS.has(returnType)) {
          referencedNames.add(returnType);
        }

        if (GRAPHQL_ROOT_TYPES.has(activeBlock.name)) {
          routes.push({
            file: relPath,
            line: lineNo,
            method: activeBlock.name.toUpperCase(),
            path: `/graphql#${fieldName}`,
            handler: fieldName,
            framework: 'graphql',
          });
        } else if (
          (returnType !== undefined && !GRAPHQL_BUILTIN_SCALARS.has(returnType)) ||
          GRAPHQL_SENSITIVE_FIELD_RE.test(fieldName)
        ) {
          routes.push({
            file: relPath,
            line: lineNo,
            method: 'FIELD',
            path: `/graphql#${activeBlock.name}.${fieldName}`,
            handler: `${activeBlock.name}.${fieldName}`,
            framework: 'graphql',
          });
        }
      }
    }

    parenDepth += (trimmed.match(/\(/gu) || []).length - (trimmed.match(/\)/gu) || []).length;
    if (parenDepth < 0) parenDepth = 0;
    braceDepth += (trimmed.match(/\{/gu) || []).length - (trimmed.match(/\}/gu) || []).length;
    if (braceDepth <= 0) {
      symbols.push({
        name: activeBlock.name,
        kind: activeBlock.kind === 'interface' ? 'interface' : 'class',
        file: relPath,
        signature: activeBlock.headerSig,
        startLine: activeBlock.startLine,
        endLine: lineNo,
      });
      activeBlock = null;
      parenDepth = 0;
    }
  }

  if (activeBlock) {
    symbols.push({
      name: activeBlock.name,
      kind: activeBlock.kind === 'interface' ? 'interface' : 'class',
      file: relPath,
      signature: activeBlock.headerSig,
      startLine: activeBlock.startLine,
      endLine: Math.max(activeBlock.startLine, lines.length),
    });
  }

  symbols.sort((a, b) => (a.startLine !== b.startLine ? a.startLine - b.startLine : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  return {
    file: relPath,
    language: 'graphql',
    lines: lines.length,
    supported: true,
    parseStatus: 'parsed',
    syntaxError: false,
    symbols,
    imports: [],
    referencedNames: [...referencedNames].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    routes,
    sinks: [],
  };
}

function collectRoutesFromLines(relPath: string, language: string, lines: readonly string[], symbols: readonly SymbolEntry[]): RouteRecord[] {
  const routes: RouteRecord[] = [];
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const text = lines[i] ?? '';
    const decMatch = ROUTE_DECORATOR_RE.exec(text);
    if (decMatch) {
      const methods = decMatch[3]
        ? decMatch[3].replace(/['"\s]/gu, '').toUpperCase()
        : decMatch[1]!.toUpperCase() === 'ROUTE'
          ? 'GET'
          : decMatch[1]!.toUpperCase();
      routes.push({
        file: relPath,
        line: lineNo,
        method: methods,
        path: decMatch[2]!,
        handler: enclosingSymbolAtLine(symbols, lineNo + 1),
        framework: language === 'python' ? 'flask/fastapi' : language,
      });
      continue;
    }
    const springMatch = SPRING_MAPPING_RE.exec(text);
    if (springMatch && language === 'java') {
      const verb = springMatch[1]!.toUpperCase();
      routes.push({
        file: relPath,
        line: lineNo,
        method: verb === 'REQUEST' ? 'ANY' : verb,
        path: springMatch[2] ?? '/',
        handler: enclosingSymbolAtLine(symbols, lineNo + 1),
        framework: 'spring',
      });
      continue;
    }
    const djangoMatch = language === 'python' ? DJANGO_PATH_RE.exec(text) : null;
    if (djangoMatch) {
      routes.push({
        file: relPath,
        line: lineNo,
        method: 'ANY',
        path: `/${djangoMatch[1]!.replace(/^\/+/u, '')}`,
        handler: djangoMatch[2]!,
        framework: 'django',
      });
      continue;
    }
    const nextMatch = (language === 'typescript' || language === 'tsx' || language === 'javascript') ? NEXTJS_EXPORT_HANDLER_RE.exec(text) : null;
    if (nextMatch) {
      routes.push({
        file: relPath,
        line: lineNo,
        method: nextMatch[1]!,
        path: `/${relPath.replace(/^(?:src\/)?app\//u, '').replace(/\/?route\.[^/]+$/u, '')}`,
        handler: nextMatch[1]!,
        framework: 'nextjs',
      });
      continue;
    }
    const gqlResMatch = language === 'go' ? GO_GRAPHQL_RESOLVER_RE.exec(text) : null;
    if (gqlResMatch) {
      const receiverStem = gqlResMatch[1]!;
      const fieldName = gqlResMatch[2]!;
      const stemLower = receiverStem.toLowerCase();
      if (stemLower === 'mutation' || stemLower === 'query' || stemLower === 'subscription') {
        routes.push({
          file: relPath,
          line: lineNo,
          method: stemLower.toUpperCase(),
          path: `/graphql#${fieldName}`,
          handler: fieldName,
          framework: 'graphql',
        });
      } else {
        const typeName = `${receiverStem[0]!.toUpperCase()}${receiverStem.slice(1)}`;
        const handler = `${typeName}.${fieldName}`;
        routes.push({
          file: relPath,
          line: lineNo,
          method: 'FIELD',
          path: `/graphql#${handler}`,
          handler,
          framework: 'graphql',
        });
      }
      continue;
    }
    const gqlDecMatch = GQL_DECORATOR_RE.exec(text);
    if (gqlDecMatch) {
      const sym = enclosingSymbolAtLine(symbols, lineNo + 1);
      routes.push({
        file: relPath,
        line: lineNo,
        method: gqlDecMatch[1]!.toUpperCase(),
        path: `/graphql#${sym}`,
        handler: sym,
        framework: 'graphql',
      });
      continue;
    }
    const expMatch = EXPRESS_CHI_ROUTE_RE.exec(text);
    if (expMatch) {
      routes.push({
        file: relPath,
        line: lineNo,
        method: expMatch[1]!.toUpperCase().replace('HANDLEFUNC', 'ANY').replace('HANDLE', 'ANY'),
        path: expMatch[2]!,
        handler: enclosingSymbolAtLine(symbols, lineNo),
        framework: language === 'go' ? 'chi/gin/mux' : 'express',
      });
      continue;
    }
    const goHttpMatch = STDLIB_HTTP_ROUTE_RE.exec(text);
    if (goHttpMatch) {
      routes.push({
        file: relPath,
        line: lineNo,
        method: 'ANY',
        path: goHttpMatch[1]!,
        handler: goHttpMatch[2]!,
        framework: 'net/http',
      });
    }
  }
  return routes;
}

export async function parseFileSymbolsAndSignals(relPath: string, content: string): Promise<ParsedSourceSignals> {
  const lines = content.replace(/\r\n?/gu, '\n').split('\n');
  const grammarName = grammarForFile(relPath);
  if (!grammarName) {
    if (/\.(?:graphql|gql)$/iu.test(relPath)) {
      return parseGraphqlSchemaFile(relPath, lines);
    }
    return {
      file: relPath,
      language: path.posix.extname(relPath).replace(/^\./u, '') || 'unknown',
      lines: lines.length,
      supported: false,
      parseStatus: 'unsupported',
      syntaxError: false,
      symbols: [],
      imports: [],
      referencedNames: [],
      routes: [],
      sinks: [],
    };
  }

  const language = await loadGrammar(grammarName);
  if (!language) {
    return {
      file: relPath,
      language: grammarName,
      lines: lines.length,
      supported: false,
      parseStatus: 'grammar_failed',
      syntaxError: false,
      symbols: [],
      imports: [],
      referencedNames: [],
      routes: [],
      sinks: [],
    };
  }

  const ParserCtor = await getParserConstructor();
  const parser: ParserInstance = new ParserCtor();
  const symbols: SymbolEntry[] = [];
  const imports = new Set<string>();
  const refCounts = new Set<string>();
  const callLines = new Set<number>();
  let syntaxError = false;

  try {
    parser.setLanguage(language);
    const tree = parser.parse(content);
    try {
      syntaxError = Boolean(tree.rootNode.hasError);
      const visit = (node: SyntaxNode, parentClass: string | undefined, pendingDecorators: readonly string[]): void => {
        if (node.type === 'decorated_definition') {
          const decorators: string[] = [];
          for (let i = 0; i < node.namedChildCount; i++) {
            const ch = node.namedChild(i);
            if (!ch) continue;
            if (ch.type === 'decorator') {
              decorators.push(ch.text.trim().split('\n')[0] ?? '');
            } else {
              visit(ch, parentClass, decorators);
            }
          }
          return;
        }

        if (IMPORT_NODE_TYPES.has(node.type)) {
          const text = node.text.trim();
          const stringLiterals = [...text.matchAll(/['"<]([^'"<>]+)['">]/gu)].map((m) => m[1]!);
          for (const lit of stringLiterals) imports.add(lit);
          if (grammarName === 'python') {
            const pyFrom = /^\s*from\s+([A-Za-z0-9_.]+)\s+import\b/u.exec(text);
            if (pyFrom?.[1]) imports.add(pyFrom[1]);
            const pyImp = /^\s*import\s+([A-Za-z0-9_.]+)/u.exec(text);
            if (pyImp?.[1]) imports.add(pyImp[1]);
          }
        }

        if (CALL_NODE_TYPES.has(node.type)) {
          callLines.add(node.startPosition.row + 1);
        }

        if (
          node.type === 'identifier' ||
          node.type === 'type_identifier' ||
          node.type === 'property_identifier' ||
          node.type === 'field_identifier'
        ) {
          const ident = node.text.trim();
          if (ident.length >= 2 && ident.length <= 80 && !IDENT_STOPWORDS.has(ident)) {
            refCounts.add(ident);
          }
        }

        let nextParentClass = parentClass;
        if (CONTAINER_NODE_TYPES.has(node.type)) {
          const name = extractNodeName(node);
          if (name) {
            symbols.push({
              name,
              kind: inferSymbolKind(node, parentClass !== undefined),
              file: relPath,
              signature: compactSignature(node, lines),
              startLine: node.startPosition.row + 1,
              endLine: node.endPosition.row + 1,
              ...(pendingDecorators.length > 0 && { decorators: pendingDecorators }),
              ...(parentClass !== undefined && { parent: parentClass }),
            });
            nextParentClass = name;
          }
        } else if (FUNCTION_NODE_TYPES.has(node.type)) {
          const name = extractNodeName(node);
          if (name) {
            symbols.push({
              name,
              kind: inferSymbolKind(node, parentClass !== undefined),
              file: relPath,
              signature: compactSignature(node, lines),
              startLine: node.startPosition.row + 1,
              endLine: node.endPosition.row + 1,
              ...(pendingDecorators.length > 0 && { decorators: pendingDecorators }),
              ...(parentClass !== undefined && { parent: parentClass }),
            });
          }
        }

        // Top-level `const handler = (...) => ...` in JS/TS
        if (node.type === 'variable_declarator' && parentClass === undefined) {
          const nameNode = node.childForFieldName('name');
          const valueNode = node.childForFieldName('value');
          if (nameNode && valueNode && (valueNode.type === 'arrow_function' || valueNode.type === 'function_expression')) {
            const name = nameNode.text.trim();
            if (/^[A-Za-z_][A-Za-z0-9_$]*$/u.test(name)) {
              symbols.push({
                name,
                kind: 'function',
                file: relPath,
                signature: compactSignature(node, lines),
                startLine: node.startPosition.row + 1,
                endLine: valueNode.endPosition.row + 1,
              });
            }
          }
        }

        for (let i = 0; i < node.namedChildCount; i++) {
          const child = node.namedChild(i);
          if (child) visit(child, nextParentClass, []);
        }
      };

      visit(tree.rootNode, undefined, []);
    } finally {
      tree.delete();
    }
  } finally {
    parser.delete();
  }

  // Deduplicate symbols by (name, startLine, kind) in deterministic order
  const seenSym = new Set<string>();
  const uniqueSymbols: SymbolEntry[] = [];
  for (const sym of symbols) {
    const key = `${sym.kind}:${sym.name}:${sym.startLine}`;
    if (seenSym.has(key)) continue;
    seenSym.add(key);
    uniqueSymbols.push(sym);
  }
  uniqueSymbols.sort((a, b) => (a.startLine !== b.startLine ? a.startLine - b.startLine : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  // Built-in Tree-sitter structural sink pass (prioritizing AST call lines + template filters)
  const sinks: SinkRecord[] = [];
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#')) continue;
    for (const rule of STRUCTURAL_SINK_PATTERNS) {
      if (
        !rule.matchNonCallLine &&
        rule.category !== 'xss_ssti' &&
        !callLines.has(lineNo) &&
        grammarName !== 'python' &&
        grammarName !== 'php'
      ) {
        continue;
      }
      const match = rule.pattern.exec(rawLine);
      if (match) {
        sinks.push({
          id: makeSinkId(relPath, lineNo, rule.category, rule.ruleId),
          file: relPath,
          line: lineNo,
          col: match.index + 1,
          enclosing_symbol: enclosingSymbolAtLine(uniqueSymbols, lineNo),
          category: rule.category,
          engine: 'tree-sitter',
          rule_id: rule.ruleId,
          confidence: rule.confidence,
          snippet: trimmed.slice(0, 180),
        });
      }
    }
  }

  const routes = collectRoutesFromLines(relPath, grammarName, lines, uniqueSymbols);
  // Filter out symbols defined in the same file from referencedNames
  const definedHere = new Set(uniqueSymbols.map((s) => s.name));
  const referencedNames = [...refCounts]
    .filter((name) => !definedHere.has(name))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return {
    file: relPath,
    language: grammarName,
    lines: lines.length,
    supported: true,
    parseStatus: syntaxError ? 'partial' : 'parsed',
    syntaxError,
    symbols: uniqueSymbols,
    imports: [...imports].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    referencedNames,
    routes,
    sinks,
  };
}
