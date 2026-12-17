// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Canonical workspace ownership and lock-ordering authority gate.
 *
 * Centralizes lock acquisition order (`withGitRepoLock` outer -> `withWorkspaceLock` inner)
 * and active workflow ownership verification so callers across Temporal activities,
 * reconciliation stages, and workspace mutations never drift in lock order or ownership checks.
 */

import { fileExists, readJson } from '../utils/file-io.js';
import {
  resolveActiveWorkspaceWorkflowId,
  type WorkspaceOwnerSessionShape,
  WorkspaceSupersededError,
  withWorkspaceLock,
} from '../utils/workspace-lock.js';
import { withGitRepoLock } from './git-manager.js';

export type WorkspaceAuthoritySpec =
  | {
      readonly auditSession: {
        isActiveWorkflow(workflowId?: string): Promise<boolean>;
        withWorkspaceLock<T>(operation: () => Promise<T>): Promise<T>;
      };
      readonly workflowId: string | undefined;
      readonly gitLock?: boolean;
    }
  | {
      readonly lockFile: string;
      readonly sessionPath: string;
      readonly workflowId: string | undefined;
      readonly gitLock?: boolean;
      readonly allowMissingSession?: boolean;
    };

/**
 * Execute `operation` inside the canonical `(withGitRepoLock?) -> withWorkspaceLock` critical
 * section after proving that `spec.workflowId` is still the active workspace owner.
 */
export async function withActiveWorkspaceAuthority<T>(
  spec: WorkspaceAuthoritySpec,
  operation: () => Promise<T>,
): Promise<T> {
  const runUnderLock = async (): Promise<T> => {
    if ('auditSession' in spec) {
      return await spec.auditSession.withWorkspaceLock(async () => {
        if (!(await spec.auditSession.isActiveWorkflow(spec.workflowId))) {
          throw new WorkspaceSupersededError(spec.workflowId);
        }
        return await operation();
      });
    }

    return await withWorkspaceLock(spec.lockFile, async () => {
      if (
        spec.workflowId === undefined ||
        (spec.allowMissingSession === true && !(await fileExists(spec.sessionPath)))
      ) {
        return await operation();
      }
      const session = await readJson<WorkspaceOwnerSessionShape>(spec.sessionPath);
      const activeWorkflowId = resolveActiveWorkspaceWorkflowId(session);
      if (activeWorkflowId !== undefined && spec.workflowId !== activeWorkflowId) {
        throw new WorkspaceSupersededError(spec.workflowId, activeWorkflowId);
      }
      return await operation();
    });
  };

  if (spec.gitLock === true) {
    return await withGitRepoLock(runUnderLock);
  }
  return await runUnderLock();
}
