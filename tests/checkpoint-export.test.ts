/** A checkpoint of a partition kept outside the process and read back goes on as the one it was exported from. */

import { AmcpUsageError, CheckpointRefused, exportCheckpoint, type SealedRecord } from 'auditable-mcp-sdk';
import { describe, expect, it } from 'vitest';
import packageJson from '../package.json';
import {
  type A2aVerifyCheckpoint,
  type A2aVerifyReport,
  exportA2aCheckpoint,
  importA2aCheckpoint,
  type SessionEvidence,
  verifyA2aLedger,
} from '../src/verify';
import { VERSION } from '../src/version';
import { compared, eventful } from './checkpoint-fixtures';

const CONTEXT = 'tenant-a/partition-1';

function kept(checkpoint: A2aVerifyCheckpoint): A2aVerifyCheckpoint {
  return importA2aCheckpoint(exportA2aCheckpoint(checkpoint, { context: CONTEXT }), {
    trust: 'storage',
    context: CONTEXT,
  });
}

function inPieces(
  records: SealedRecord[],
  sessions: SessionEvidence[],
  cuts: number[],
  keep: boolean,
): A2aVerifyReport {
  let checkpoint: A2aVerifyCheckpoint | undefined;
  let result: A2aVerifyReport | undefined;
  let start = 0;
  for (const end of [...cuts, records.length]) {
    const from = checkpoint && keep ? kept(checkpoint) : checkpoint;
    result = verifyA2aLedger(records.slice(start, end), sessions, from ? { resumeFrom: from } : {});
    checkpoint = result.checkpoint;
    start = end;
  }
  if (result === undefined) throw new Error('no piece');
  return result;
}

async function exported(
  cut: number,
): Promise<{ serialized: string; records: SealedRecord[]; sessions: SessionEvidence[] }> {
  const { records, sessions } = await eventful();
  const checkpoint = verifyA2aLedger(records.slice(0, cut), sessions).checkpoint;
  return { serialized: exportA2aCheckpoint(checkpoint, { context: CONTEXT }), records, sessions };
}

function rewritten(serialized: string, change: (written: Record<string, unknown>) => void): string {
  const written = JSON.parse(serialized) as Record<string, unknown>;
  change(written);
  return JSON.stringify(written);
}

describe('verifyA2aLedger going on from a checkpoint kept outside the process', () => {
  it('reports what the whole partition reports, wherever it is cut', async () => {
    const { records, sessions } = await eventful();
    const whole = compared(verifyA2aLedger(records, sessions));
    for (let cut = 0; cut <= records.length; cut += 1) {
      expect(compared(inPieces(records, sessions, [cut], true)), `cut at ${cut}`).toEqual(whole);
    }
  });

  it('reports what going on in the process reports, record by record', async () => {
    const { records, sessions } = await eventful();
    const cuts = records.map((_record, index) => index).slice(1);
    const keptAll = compared(inPieces(records, sessions, cuts, true));

    expect(keptAll).toEqual(compared(inPieces(records, sessions, cuts, false)));
    expect(keptAll).toEqual(compared(verifyA2aLedger(records, sessions)));
  });

  it('writes back the very text it read, wherever it is cut', async () => {
    const { records } = await eventful();
    for (let cut = 0; cut <= records.length; cut += 1) {
      const { serialized } = await exported(cut);
      const read = importA2aCheckpoint(serialized, { trust: 'storage', context: CONTEXT });
      expect(exportA2aCheckpoint(read, { context: CONTEXT }), `cut at ${cut}`).toBe(serialized);
    }
  });

  it('reads the sessions as they stand when it goes on, and refuses a session passed otherwise', async () => {
    const { serialized, records, sessions } = await exported(5);
    const resumeFrom = importA2aCheckpoint(serialized, { trust: 'storage', context: CONTEXT });
    const resumed = verifyA2aLedger(records.slice(5), sessions, { resumeFrom });

    expect(compared(resumed)).toEqual(compared(verifyA2aLedger(records, sessions)));
    expect(() => verifyA2aLedger(records.slice(5), sessions.slice(1), { resumeFrom })).toThrow(AmcpUsageError);
  });
});

describe('a checkpoint of a partition refused on export or import', () => {
  it('is exported only when a verification returned it, under a context', async () => {
    const { records, sessions } = await eventful();
    const checkpoint = verifyA2aLedger(records, sessions).checkpoint;

    expect(() => exportA2aCheckpoint({ count: 1, computedDigest: '0'.repeat(64) }, { context: CONTEXT })).toThrow(
      CheckpointRefused,
    );
    expect(() => exportA2aCheckpoint(checkpoint, { context: '' })).toThrow(CheckpointRefused);
  });

  it('is imported only when the caller trusts its storage, under the context it was exported under', async () => {
    const { serialized } = await exported(5);

    expect(() => importA2aCheckpoint(serialized, { context: CONTEXT } as never)).toThrow(CheckpointRefused);
    expect(() => importA2aCheckpoint(serialized, { trust: 'storage', context: 'tenant-a/partition-2' })).toThrow(
      CheckpointRefused,
    );
  });

  it.each([
    ['another format', (w: Record<string, unknown>) => (w.format = 'auditable-a2a-checkpoint/2')],
    ['another SDK version', (w: Record<string, unknown>) => (w.sdk = 'auditable-a2a-sdk-ts@0.1.3')],
    ['another language', (w: Record<string, unknown>) => (w.sdk = `auditable-a2a-sdk-python@${VERSION}`)],
    ['a count its a-MCP checkpoint does not hold', (w: Record<string, unknown>) => (w.count = 1)],
    [
      'an a-MCP checkpoint under another context',
      (w: Record<string, unknown>) => {
        const amcp = JSON.parse(w.amcp as string) as Record<string, unknown>;
        amcp.context = 'tenant-a/partition-2';
        w.amcp = JSON.stringify(amcp);
      },
    ],
    ['no a-MCP checkpoint', (w: Record<string, unknown>) => delete (w as { amcp?: unknown }).amcp],
    ['a state missing a field', (w: Record<string, unknown>) => delete (w.state as { level2?: unknown }).level2],
  ])('is refused when it carries %s', async (_name, change) => {
    const { serialized } = await exported(5);

    expect(() => importA2aCheckpoint(rewritten(serialized, change), { trust: 'storage', context: CONTEXT })).toThrow(
      CheckpointRefused,
    );
  });

  it('is not an a-MCP checkpoint, nor its a-MCP checkpoint one of it', async () => {
    const { records, sessions } = await eventful();
    const checkpoint = verifyA2aLedger(records, sessions).checkpoint;

    expect(() => exportCheckpoint(checkpoint, { context: CONTEXT })).toThrow(CheckpointRefused);
  });
});

describe('a checkpoint of a partition, read back whole or not at all', () => {
  it('is refused when it carries less of what was read than its a-MCP checkpoint counts', async () => {
    const { serialized } = await exported(5);
    const cut = rewritten(serialized, (w) => (w.state as { read: unknown[] }).read.pop());

    expect(() => importA2aCheckpoint(cut, { trust: 'storage', context: CONTEXT })).toThrow(CheckpointRefused);
  });

  it('is refused as CheckpointRefused, however deep it nests', async () => {
    const { serialized } = await exported(5);
    const digest = (JSON.parse(serialized) as { computedDigest: string }).computedDigest;
    const deep = serialized.replaceAll(JSON.stringify(digest), `${'['.repeat(100_000)}"x"${']'.repeat(100_000)}`);

    expect(() => importA2aCheckpoint(deep, { trust: 'storage', context: CONTEXT })).toThrow(CheckpointRefused);
  });

  it('is written under the package version, so an upgrade sets every kept checkpoint aside', () => {
    expect(VERSION).toBe(packageJson.version);
  });
});
