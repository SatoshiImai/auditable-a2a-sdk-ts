/** Going on from where a verification of a partition stopped reports what one of the whole partition would (§11). */

import { AmcpUsageError, type SealedRecord } from 'auditable-mcp-sdk';
import { describe, expect, it } from 'vitest';
import { A2aAuditHost, type IssuedAuthentication } from '../src/audit-host';
import { createAuditEndpointHandler } from '../src/endpoint-handler';
import { executionReport } from '../src/execution-report';
import { AMCP_SPEC_VERSION, Countersign, Level } from '../src/models';
import { InMemorySessionStore, type SessionState } from '../src/session-store';
import { type A2aVerifyCheckpoint, type A2aVerifyReport, type SessionEvidence, verifyA2aLedger } from '../src/verify';

const TASK = 'task-1';

class Clock {
  #n = 0;
  now(): string {
    this.#n += 1;
    return new Date(Date.UTC(2026, 9, 15, 0, 0, this.#n)).toISOString();
  }
}

function id(n: number): string {
  return `0199a3e1-0000-7000-8000-${n.toString(16).padStart(12, '0')}`;
}

function event(sessionId: string, n: number, outcome = 'attempted') {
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

function report(sessionId: string, n: number, attemptId: string) {
  return executionReport(
    { id: id(n), ts: '2026-10-15T00:00:00.000Z', sessionId, attemptId, execution: 'not-performed' },
    'attempted',
  );
}

/**
 * A partition of two sessions holding a finding of every kind §11's checks make across records: a report naming
 * no accepted attempt, a second report on one attempt, records after a close, and attempts resolved after the end.
 */
async function eventful(): Promise<{ records: SealedRecord[]; sessions: SessionEvidence[] }> {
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

function compared(report: A2aVerifyReport): unknown {
  const { checkpoint: _checkpoint, amcp, ...rest } = report;
  const { checkpoint: _amcpCheckpoint, ...amcpRest } = amcp;
  return { ...rest, amcp: amcpRest };
}

function inPieces(records: SealedRecord[], sessions: SessionEvidence[], cuts: number[]): A2aVerifyReport {
  let checkpoint: A2aVerifyCheckpoint | undefined;
  let result: A2aVerifyReport | undefined;
  let start = 0;
  for (const end of [...cuts, records.length]) {
    result = verifyA2aLedger(records.slice(start, end), sessions, checkpoint ? { resumeFrom: checkpoint } : {});
    checkpoint = result.checkpoint;
    start = end;
  }
  if (result === undefined) throw new Error('no piece');
  return result;
}

describe('verifyA2aLedger going on from a checkpoint', () => {
  it('finds something in the partition, so the comparisons below compare findings', async () => {
    const { records, sessions } = await eventful();
    const whole = verifyA2aLedger(records, sessions);
    expect(whole.findings.length).toBeGreaterThan(1);
    expect(whole.recordsAfterClose.length).toBeGreaterThan(0);
    expect(whole.resolvedAfterEnd.length).toBeGreaterThan(0);
  });

  it('reports what the whole partition reports, wherever it is cut', async () => {
    const { records, sessions } = await eventful();
    const whole = compared(verifyA2aLedger(records, sessions));
    for (let cut = 0; cut <= records.length; cut += 1) {
      expect(compared(inPieces(records, sessions, [cut])), `cut at ${cut}`).toEqual(whole);
    }
  });

  it('reports what the whole partition reports when it goes on record by record', async () => {
    const { records, sessions } = await eventful();
    const cuts = records.map((_record, index) => index).slice(1);
    expect(compared(inPieces(records, sessions, cuts))).toEqual(compared(verifyA2aLedger(records, sessions)));
  });

  it('reads the sessions as they stand when it goes on: an end recorded since is applied to every record', async () => {
    const { records, sessions } = await eventful();
    const before = sessions.map(({ end: _end, anomalies: _anomalies, ...rest }) => rest);
    const first = verifyA2aLedger(records.slice(0, 5), before);
    const resumed = verifyA2aLedger(records.slice(5), sessions, { resumeFrom: first.checkpoint });
    expect(compared(resumed)).toEqual(compared(verifyA2aLedger(records, sessions)));
  });

  it('refuses a position made up outside a verification', async () => {
    const { records, sessions } = await eventful();
    const madeUp = { count: 1, computedDigest: '0'.repeat(64) } as A2aVerifyCheckpoint;
    expect(() => verifyA2aLedger(records.slice(1), sessions, { resumeFrom: madeUp })).toThrow(AmcpUsageError);
  });

  it('refuses to go on under another countersignature requirement', async () => {
    const { records, sessions } = await eventful();
    const first = verifyA2aLedger(records.slice(0, 3), sessions);
    expect(() =>
      verifyA2aLedger(records.slice(3), sessions, { resumeFrom: first.checkpoint, countersignatureRequired: true }),
    ).toThrow(AmcpUsageError);
  });

  it('refuses to go on once a Level-2 session first appears', async () => {
    const { records, sessions } = await eventful();
    const first = verifyA2aLedger(records.slice(0, 3), sessions);
    const withLevel2 = [...sessions, { sessionId: 'level-2-session', level: Level.L2 }];
    expect(() => verifyA2aLedger(records.slice(3), withLevel2, { resumeFrom: first.checkpoint })).toThrow(
      AmcpUsageError,
    );
  });

  it('refuses to go on once a session holding records before the checkpoint is passed otherwise', async () => {
    const { records, sessions } = await eventful();
    const first = verifyA2aLedger(records.slice(0, 4), sessions);
    const [one, ...others] = sessions;
    if (one === undefined) throw new Error('no session');
    const snapshot = [{ ...one, keySnapshot: { keys: [] }, attestationKeys: 'https://agent.example/keys' }, ...others];
    expect(() => verifyA2aLedger(records.slice(4), snapshot, { resumeFrom: first.checkpoint })).toThrow(AmcpUsageError);
    expect(() => verifyA2aLedger(records.slice(4), others, { resumeFrom: first.checkpoint })).toThrow(AmcpUsageError);
  });

  it('goes on when a session is first seen after the checkpoint', async () => {
    const { records, sessions } = await eventful();
    const [one] = sessions;
    if (one === undefined) throw new Error('no session');
    const firstSession = records.filter((record) => record.event.session_id === one.sessionId);
    const cut = records.indexOf(firstSession[0] as SealedRecord) + 1;
    const first = verifyA2aLedger(records.slice(0, cut), [one]);
    const resumed = verifyA2aLedger(records.slice(cut), sessions, { resumeFrom: first.checkpoint });
    expect(compared(resumed)).toEqual(compared(verifyA2aLedger(records, sessions)));
  });

  it('reads what a record carried when it was read, whatever the caller changes afterwards', async () => {
    const { records, sessions } = await eventful();
    const copies = records.map((record) => structuredClone(record));
    const first = verifyA2aLedger(copies.slice(0, 6), sessions);
    for (const record of copies.slice(0, 6)) {
      const context = record.event.action_context;
      if (typeof context === 'object' && context !== null) (context as Record<string, unknown>).attemptId = 'changed';
    }
    const resumed = verifyA2aLedger(copies.slice(6), sessions, { resumeFrom: first.checkpoint });
    expect(compared(resumed)).toEqual(compared(verifyA2aLedger(records, sessions)));
  });

  it('reads every entry passed under one session id when it compares the sessions', async () => {
    const { records, sessions } = await eventful();
    const [one, ...others] = sessions;
    if (one === undefined) throw new Error('no session');
    const unversioned = { sessionId: one.sessionId, level: Level.L1 };
    const first = verifyA2aLedger(records.slice(0, 4), [{ ...one, keySnapshot: { keys: [] } }, unversioned, ...others]);
    expect(() =>
      verifyA2aLedger(records.slice(4), [one, unversioned, ...others], { resumeFrom: first.checkpoint }),
    ).toThrow(AmcpUsageError);
  });
});
