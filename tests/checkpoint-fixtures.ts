/** A partition holding a finding of every kind §11's checks make across records, shared by the checkpoint tests. */

import type { SealedRecord } from 'auditable-mcp-sdk';
import { A2aAuditHost, type IssuedAuthentication } from '../src/audit-host';
import { createAuditEndpointHandler } from '../src/endpoint-handler';
import { executionReport } from '../src/execution-report';
import { AMCP_SPEC_VERSION, Countersign, Level } from '../src/models';
import { InMemorySessionStore, type SessionState } from '../src/session-store';
import type { A2aVerifyReport, SessionEvidence } from '../src/verify';

export const TASK = 'task-1';

class Clock {
  #n = 0;
  now(): string {
    this.#n += 1;
    return new Date(Date.UTC(2026, 9, 15, 0, 0, this.#n)).toISOString();
  }
}

export function id(n: number): string {
  return `0199a3e1-0000-7000-8000-${n.toString(16).padStart(12, '0')}`;
}

export function event(sessionId: string, n: number, outcome = 'attempted') {
  return {
    id: id(n),
    spec_version: AMCP_SPEC_VERSION,
    ts: '2026-10-15T00:00:00.000Z',
    session_id: sessionId,
    action_type: 'db.read',
    mutates: false,
    egress: false,
    target_resource: { kind: 'table', ref: 'customers' },
    action_context: { large: 'x'.repeat(64) },
    outcome,
  };
}

export function report(sessionId: string, n: number, attemptId: string) {
  return executionReport(
    { id: id(n), ts: '2026-10-15T00:00:00.000Z', sessionId, attemptId, execution: 'not-performed' },
    'attempted',
  );
}

/**
 * A partition of two sessions holding a finding of every kind §11's checks make across records: a report naming
 * no accepted attempt, a second report on one attempt, records after a close, and attempts resolved after the end.
 */
export async function eventful(): Promise<{ records: SealedRecord[]; sessions: SessionEvidence[] }> {
  const host = A2aAuditHost.create('client-a', Level.L1, Countersign.NONE, {
    store: new InMemorySessionStore(),
    clock: new Clock(),
  });
  const handler = createAuditEndpointHandler(host);
  const open = async () => {
    const { sessionId, authentication } = await host.openSession({
      delegate: 'https://agent.example',
      expiresAt: '2026-11-15T00:00:00Z',
    });
    return {
      sessionId,
      send: async (body: unknown, auth: IssuedAuthentication = authentication) =>
        handler(
          new Request('https://audit.example/a2a', {
            method: 'POST',
            headers: { authorization: `${auth.scheme} ${auth.credentials}` },
            body: JSON.stringify(body),
          }),
        ),
    };
  };
  const first = await open();
  const second = await open();
  await first.send({ taskId: TASK, event: event(first.sessionId, 1) });
  await second.send({ taskId: TASK, event: event(second.sessionId, 10) });
  await first.send({ taskId: TASK, event: report(first.sessionId, 2, id(99)) });
  await first.send({ taskId: TASK, event: report(first.sessionId, 3, id(1)) });
  await second.send({ taskId: TASK, event: event(second.sessionId, 11) });
  await first.send({ taskId: TASK, event: report(first.sessionId, 4, id(1)) });
  await first.send({ taskId: TASK, close: true });
  await first.send({ taskId: TASK, event: event(first.sessionId, 1, 'success') });
  await host.endSession(second.sessionId);
  await second.send({ taskId: TASK, event: event(second.sessionId, 10, 'success') });
  await second.send({ taskId: TASK, event: report(second.sessionId, 12, id(11)) });
  const sessions = [first.sessionId, second.sessionId].map((sessionId) => host.session(sessionId) as SessionState);
  return { records: host.records(), sessions };
}

export function compared(report: A2aVerifyReport): unknown {
  const { checkpoint: _checkpoint, amcp, ...rest } = report;
  const { checkpoint: _amcpCheckpoint, ...amcpRest } = amcp;
  return { ...rest, amcp: amcpRest };
}
