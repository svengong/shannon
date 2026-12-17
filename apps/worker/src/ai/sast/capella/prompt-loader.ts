// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import Handlebars from 'handlebars';
import { readPromptOverrideSync } from '../../../services/prompt-overrides.js';
import { CapellaRetryableError, ConfigurationError } from './errors.js';
import { CAPELLA_PROMPT_CONTEXT_KEYS } from './prompt-context.js';

/** Transient I/O only; a missing or malformed asset is configuration, not retryable. */
const RETRYABLE_PROMPT_IO_CODES = new Set(['EAGAIN', 'EBUSY', 'EIO', 'EMFILE', 'ENFILE', 'ENOMEM']);

export const CAPELLA_PROMPT_IDS = [
  'sast.capella.architecture',
  'sast.capella.threat_model',
  'sast.capella.plan',
  'sast.capella.triage',
  'sast.capella.research',
  'sast.capella.dedupe',
  'sast.capella.review',
  'sast.capella.critic',
  'sast.capella.confirm',
  'sast.capella.calibrate',
] as const;

export type CapellaPromptId = (typeof CAPELLA_PROMPT_IDS)[number];

export const CAPELLA_SYSTEM_PROMPT_IDS = [
  'architecture',
  'threat_model',
  'plan',
  'triage',
  'triage_repair',
  'research',
  'dedupe',
  'review',
  'critic',
  'confirm',
  'calibrate',
] as const;

export type CapellaSystemPromptId = (typeof CAPELLA_SYSTEM_PROMPT_IDS)[number];

export const DEFAULT_CAPELLA_SYSTEM_PROMPTS: Readonly<Record<CapellaSystemPromptId, string>> = {
  architecture:
    'You are the knowledge-base synthesizer of a security audit. Describe the security-relevant architecture ' +
    'of the codebase and return the complete knowledge base as structured output.',
  threat_model:
    'You are the security architect of a security audit. Synthesize the threat model from the supplied knowledge ' +
    'base and return the deployment-intent verdict as its own field.',
  plan:
    'You are the strategist of a security audit. Produce an adaptive review roadmap that covers the production ' +
    'code and return it as structured output.',
  triage: 'You are a rapid triage auditor. Classify every assigned file and optimize for recall.',
  triage_repair: 'You are a rapid triage repair auditor. Classify every assigned file and optimize for recall.',
  research:
    'You are a deep security auditor. Audit the assigned hotspots and report each finding through ' +
    'report_finding. A finding without one bare CWE cannot be reported.',
  dedupe: 'You consolidate duplicate security findings. Findings at different lines in the same file are distinct.',
  review:
    "You are the independent validator. Assume every finding is false until the source disproves it. Ignore the finder's prose reasoning.",
  critic: 'You are the production-viability expert. Adopt a skeptical stance and independently re-verify each survivor.',
  confirm:
    'You statically confirm survivors against source. This engine has no execution sandbox, so reached-sink source evidence is required.',
  calibrate: 'You calibrate report-only risk scores. Do not change exported severity, status, or export eligibility.',
};

export interface RenderCapellaPromptOptions {
  readonly pipelineTestingMode?: boolean;
}

export interface CapellaPromptLoader {
  render(
    promptId: CapellaPromptId,
    context?: Readonly<Record<string, unknown>>,
    options?: RenderCapellaPromptOptions,
  ): string;
  renderSystemPrompt(systemId: CapellaSystemPromptId, fallback?: string): string;
}

/** Create an isolated loader that registers Capella-owned partials and checks global prompt overrides. */
export function createCapellaPromptLoader(promptRoot: string, overrideDir?: string): CapellaPromptLoader {
  const handlebars = Handlebars.create();
  const partialsDir = join(promptRoot, 'partials');
  const cache = new Map<string, Handlebars.TemplateDelegate>();

  let partialFiles: string[];
  try {
    partialFiles = readdirSync(partialsDir)
      .filter((file) => /^capella-[A-Za-z0-9._-]+\.hbs$/.test(file))
      .sort();
  } catch (error) {
    throw promptReadError(error, 'PROMPT_PARTIALS_UNAVAILABLE');
  }

  for (const file of partialFiles) {
    const name = basename(file, '.hbs');
    const override = readPromptOverrideSync(`partials/${name}`, overrideDir);
    const body = override?.user_template ?? readPromptFile(join(partialsDir, file));
    handlebars.registerPartial(name, body);
  }

  return {
    render(
      promptId: CapellaPromptId,
      context: Readonly<Record<string, unknown>> = {},
      options: RenderCapellaPromptOptions = {},
    ): string {
      if (!(CAPELLA_PROMPT_IDS as readonly string[]).includes(promptId)) {
        throw new ConfigurationError('Unknown Capella prompt id');
      }
      for (const requiredKey of CAPELLA_PROMPT_CONTEXT_KEYS[promptId]) {
        if (!(requiredKey in context)) {
          throw new ConfigurationError(`Capella prompt context is missing ${requiredKey}`);
        }
      }
      const override = readPromptOverrideSync(promptId, overrideDir);
      let template: Handlebars.TemplateDelegate | undefined;
      if (override?.user_template !== undefined) {
        try {
          template = handlebars.compile(override.user_template, { noEscape: true });
        } catch (error) {
          if (error instanceof ConfigurationError || error instanceof CapellaRetryableError) throw error;
          throw new ConfigurationError('Required Capella prompt asset is invalid', 'PROMPT_COMPILE_FAILED');
        }
      } else {
        const relative = promptId.replace(/\./g, '/');
        const suffix = options.pipelineTestingMode === true ? '.test.hbs' : '.prompt.hbs';
        const filePath = join(promptRoot, `${relative}${suffix}`);
        template = cache.get(filePath);
        if (!template) {
          try {
            template = handlebars.compile(readPromptFile(filePath), { noEscape: true });
          } catch (error) {
            if (error instanceof ConfigurationError || error instanceof CapellaRetryableError) throw error;
            throw new ConfigurationError('Required Capella prompt asset is invalid', 'PROMPT_COMPILE_FAILED');
          }
          cache.set(filePath, template);
        }
      }
      try {
        return template(context);
      } catch {
        throw new ConfigurationError('Required Capella prompt asset is invalid', 'PROMPT_RENDER_FAILED');
      }
    },
    renderSystemPrompt(systemId: CapellaSystemPromptId, fallback?: string): string {
      if (!(CAPELLA_SYSTEM_PROMPT_IDS as readonly string[]).includes(systemId)) {
        throw new ConfigurationError(`Unknown Capella system prompt id: ${String(systemId)}`);
      }
      const canonicalId = `sast.capella.${systemId}`;
      const override = readPromptOverrideSync(canonicalId, overrideDir);
      if (override?.system_prompt !== undefined && override.system_prompt.trim().length > 0) {
        return override.system_prompt;
      }
      const systemPath = join(promptRoot, 'sast', 'capella', `${systemId}.system.txt`);
      if (existsSync(systemPath)) {
        const diskContent = readPromptFile(systemPath).trim();
        if (diskContent.length > 0) {
          return diskContent;
        }
      }
      return fallback ?? DEFAULT_CAPELLA_SYSTEM_PROMPTS[systemId];
    },
  };
}

function readPromptFile(filePath: string): string {
  try {
    return readFileSync(filePath, 'utf8');
  } catch (error) {
    throw promptReadError(error, 'PROMPT_ASSET_UNAVAILABLE');
  }
}

function promptReadError(error: unknown, unavailableCode: string): Error {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  if (code && RETRYABLE_PROMPT_IO_CODES.has(code)) {
    return new CapellaRetryableError('Capella prompt assets could not be read', 'PROMPT_IO');
  }
  return new ConfigurationError('Required Capella prompt asset is unavailable', unavailableCode);
}
