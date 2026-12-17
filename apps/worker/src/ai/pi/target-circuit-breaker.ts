// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import type { InlineExtension } from '@earendil-works/pi-coding-agent';

const TARGET_UNREACHABLE_RE =
  /(?:Failed to connect|Connection refused|Couldn't connect to server|Empty reply from server|ECONNREFUSED|ERR_CONNECTION_REFUSED|connection reset by peer|exit code (?:7|52|56)\b)/i;

const HTTP_RESPONSE_RE = /\bHTTP\/[0-9.]+\s+[1-5][0-9]{2}\b/i;

function extractTextContent(content: ReadonlyArray<{ readonly type?: string; readonly text?: string }> | undefined): string {
  if (!Array.isArray(content)) return '';
  return content
    .filter((block) => block.type === 'text' && typeof block.text === 'string')
    .map((block) => block.text ?? '')
    .join('\n');
}

/**
 * Tracks consecutive connection-refused / target-down `bash` tool failures within an
 * exploit agent session and injects an actionable circuit-breaker directive so the agent
 * stops burning turns polling a crashed target and records blocked items cleanly.
 */
export function createTargetUnreachableCircuitBreakerExtension(threshold = 5): {
  readonly extension: InlineExtension;
  readonly getConsecutiveFailures: () => number;
  readonly isTripped: () => boolean;
} {
  let consecutiveFailures = 0;
  let tripped = false;

  const extension: InlineExtension = (pi) => {
    pi.on('tool_result', async (event) => {
      if (event.toolName !== 'bash') return undefined;
      const text = extractTextContent(event.content as Array<{ type?: string; text?: string }>);
      const hasHttpResponse = HTTP_RESPONSE_RE.test(text);
      const looksUnreachable = TARGET_UNREACHABLE_RE.test(text);

      // Treat an actual HTTP status line alongside no target-down signal, or a clean non-error bash
      // call without unreachable patterns, as evidence the target or non-network command succeeded.
      if (!looksUnreachable || (hasHttpResponse && !event.isError)) {
        consecutiveFailures = 0;
        return undefined;
      }

      consecutiveFailures += 1;
      if (consecutiveFailures < threshold) {
        return undefined;
      }

      tripped = true;
      const warning =
        `\n\n[TARGET_CIRCUIT_BREAKER]: Detected ${consecutiveFailures} consecutive target-unreachable / ` +
        'connection-refused bash failures. The target service appears DOWN. Stop repeating network/curl/sleep ' +
        'probes immediately: finalize all unverified queue items as `status: "blocked"` ' +
        '(`current_blocker: "Target service unreachable (connection refused)"`) using static source code `evidence_refs` ' +
        '(`{ "ref": "HEAD", "path": "...", "start_line": ..., "end_line": ... }`), and exit cleanly.';

      return {
        content: [...(event.content ?? []), { type: 'text' as const, text: warning }],
      };
    });
  };

  return {
    extension,
    getConsecutiveFailures: () => consecutiveFailures,
    isTripped: () => tripped,
  };
}
