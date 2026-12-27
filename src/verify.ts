/**
 * Verification of a Client's ledger (§11): a-MCP's verification (a-MCP §11.4) with per-session key snapshots,
 * then §11's checks per session. A session of an unimplemented or unrecorded version is reported unchecked.
 */

import {
  AmcpUsageError,
  CheckpointRefused,
  type CountersignatureChecker,
  type ExpectedIdentity,
  exportCheckpoint,
  importCheckpoint,
  KeyRegistryVerifier,
  KeyRole,
  type SealedRecord,
  type SignatureChecker,
  type VerifyCheckpoint,
  type VerifyReport,
  verifyLedger,
} from 'auditable-mcp-sdk';
import { EXECUTION_REPORT_ACTION_TYPE, isExecutionReport } from './execution-report';
import { registryFromJwks } from './keys';
import { Countersign, EXTENSION_URI, Level } from './models';
import type { SessionState } from './session-store';
import { VERSION } from './version';

/** This extension's findings (§11), each with the a-MCP Tier-1 code a consumer that knows only a-MCP reads. */
export const A2aFinding = {
  ATTEMPT_AFTER_END: 'timberlandchapel.com/a2a-attempt-after-end',
  REPORT_UNMATCHED: 'timberlandchapel.com/a2a-report-unmatched',
  REPORT_DUPLICATED: 'timberlandchapel.com/a2a-report-duplicated',
} as const;
export type A2aFinding = (typeof A2aFinding)[keyof typeof A2aFinding];

export const TIER1_FALLBACK: Record<A2aFinding, string> = {
  [A2aFinding.ATTEMPT_AFTER_END]: 'replay-detected',
  [A2aFinding.REPORT_UNMATCHED]: 'orphaned-outcome',
  [A2aFinding.REPORT_DUPLICATED]: 'replay-detected',
};

export interface Finding {
  code: A2aFinding | 'signature-invalid';
  /** The Tier-1 code to read it as (a-MCP §7.6); `signature-invalid` is one itself. */
  tier1: string;
  sessionId: string;
  seq: number;
  id: string;
  detail: string;
}

/** What the verifier needs of a session from outside the chain (§11 Inputs). */
export type SessionEvidence = Pick<SessionState, 'sessionId' | 'level'> &
  Partial<
    Pick<
      SessionState,
      'version' | 'countersign' | 'attestationKeys' | 'keySnapshot' | 'boundKeyId' | 'end' | 'anomalies'
    >
  >;

/** A record sealed in a session after the Server Agent closed it, to be read against the reason for the close. */
export interface RecordAfterClose {
  sessionId: string;
  seq: number;
  id: string;
}

export interface A2aVerifyReport {
  /** a-MCP's verification of the partition (a-MCP §11.4). */
  amcp: VerifyReport;
  /** This extension's findings (§11 Checks). */
  findings: Finding[];
  /** Accepted attempts the audit host recorded `unresolved-attempt` and that were resolved after the end (§5.4, §11 check 4). */
  resolvedAfterEnd: string[];
  /** Records sealed after an end caused by a close, listed apart from the findings (§11 check 2, §13.7). */
  recordsAfterClose: RecordAfterClose[];
  /** Checks that applied and could not run, for lack of an input (§11 Inputs). */
  unchecked: string[];
  /** True when neither a-MCP nor this extension found anything and nothing was left unchecked. */
  complete: boolean;
  /** Where this verification stopped, to go on from with `resumeFrom` once the partition has grown. */
  checkpoint: A2aVerifyCheckpoint;
}

/**
 * Where a verification of a partition stopped (a-MCP's checkpoint, and what §11's checks read of each record), so
 * that a later verification of the records sealed since reports what one of the whole partition would.
 *
 * Opaque, and made only by `verifyA2aLedger`: it always stands on a partition this verifier recomputed from
 * genesis. §11's checks are run again over every record read, against the sessions as they stand then, since a
 * session that has since ended changes what they find; only a-MCP's recomputation goes on from where it stopped.
 */
export interface A2aVerifyCheckpoint {
  /** How many records the verification has read: the `seq` the next record must carry. */
  readonly count: number;
  /** The recomputed `record_hash` of the last record read. */
  readonly computedDigest: string;
}

/** What §11's checks read of a record: the fields they compare, and nothing of what an operation carried. */
type ReadRecord = Pick<SealedRecord, 'seq'> & { event: Record<string, unknown> };

interface A2aCheckpointState {
  amcp: VerifyCheckpoint;
  read: readonly ReadRecord[];
  countersignatureRequired: boolean;
  /** For each session a record before the checkpoint belongs to, what its signatures were checked against. */
  checkedAgainst: ReadonlyMap<string, string>;
  /** Whether any Level-2 session was passed, which decides whether a-MCP had a signature checker. */
  level2: boolean;
}

/** A value as one string, its object keys in order, so two equal snapshots read alike. */
function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stable(value[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'undefined';
}

/**
 * What a session's records were checked against (§5.1): its level, the version it was opened for, and its key
 * snapshot; or that it was not passed at all. a-MCP does not check again what came before a checkpoint, so a
 * session whose answer would differ now cannot be gone on with.
 */
function checkedAgainstOf(sessions: readonly SessionEvidence[], sessionId: string): string {
  // Every entry passed under the id: which of them a checker is built from is the verifier's to choose.
  const entries = sessions.filter((session) => session.sessionId === sessionId);
  if (entries.length === 0) return 'absent';
  return stable(
    entries.map((session) => [
      session.level,
      session.version ?? null,
      session.attestationKeys ?? null,
      session.keySnapshot ?? null,
    ]),
  );
}

// A checkpoint is a frozen handle; its state is held here, out of the caller's reach, so it cannot be made up.
const checkpointStates = new WeakMap<A2aVerifyCheckpoint, A2aCheckpointState>();

const READ_FIELDS = ['id', 'session_id', 'key_id', 'outcome', 'action_type'] as const;
// An execution report is read whole by `isExecutionReport`; it is small, and fixed by §8.6.
const REPORT_FIELDS = ['mutates', 'egress', 'target_resource', 'action_context'] as const;

function readOf(record: SealedRecord): ReadRecord {
  const event: Record<string, unknown> = {};
  const source: unknown = record.event;
  if (!isRecord(source)) return { seq: record.seq, event };
  const fields: readonly string[] =
    source.action_type === EXECUTION_REPORT_ACTION_TYPE ? [...READ_FIELDS, ...REPORT_FIELDS] : READ_FIELDS;
  for (const field of fields) {
    // A copy: a caller that changes its records afterwards does not change what a later verification reads.
    if (field in source) event[field] = structuredClone(source[field]);
  }
  return { seq: record.seq, event };
}

export interface VerifyA2aOptions {
  anchoredDigest?: string;
  /**
   * Go on from where an earlier verification of the same partition stopped: pass the `checkpoint` its report
   * returned, and in `records` only the records sealed since. The report is the one a verification of the whole
   * partition would return. Pass the same checker and out-of-band inputs as the verification that made it.
   */
  resumeFrom?: A2aVerifyCheckpoint;
  countersignatureChecker?: CountersignatureChecker;
  /** Whether every record must be countersigned; by default, whether any session was opened with `countersign: "host"`. */
  countersignatureRequired?: boolean;
  /** The identity the partition is expected to hold, passed to a-MCP's verification (a-MCP §10.10). */
  expectedIdentity?: ExpectedIdentity;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Verify a partition of a Client's ledger and the sessions sealed in it (§11).
 *
 * @param records The partition's sealed records, in order.
 * @param sessions What the audit host keeps for each session (§5.1, §5.4).
 */
export function verifyA2aLedger(
  records: SealedRecord[],
  sessions: readonly SessionEvidence[],
  options: VerifyA2aOptions = {},
): A2aVerifyReport {
  const unchecked: string[] = [];
  const bySession = new Map(sessions.map((session) => [session.sessionId, session]));
  const known = sessions.filter((session) => {
    if (session.version === undefined) {
      unchecked.push(`version of session ${session.sessionId}: not recorded`);
      return false;
    }
    if (session.version !== EXTENSION_URI) {
      unchecked.push(`session ${session.sessionId}: version ${session.version} is not implemented`);
      return false;
    }
    return true;
  });

  // §5.1: each Level-2 record verifies against the snapshot of its own session.
  const checkers = new Map<string, SignatureChecker>();
  for (const session of known) {
    if (session.level !== Level.L2) continue;
    if (session.attestationKeys === undefined || session.keySnapshot === undefined) {
      unchecked.push(`signatures of session ${session.sessionId}: no key snapshot`);
      continue;
    }
    let verifier: KeyRegistryVerifier;
    try {
      verifier = new KeyRegistryVerifier(registryFromJwks(session.attestationKeys, session.keySnapshot, KeyRole.TOOL));
    } catch {
      unchecked.push(`signatures of session ${session.sessionId}: the key snapshot is not a conforming key set`);
      continue;
    }
    checkers.set(session.sessionId, verifier.check);
  }
  const anyLevel2 = sessions.some((session) => session.level === Level.L2);
  // A session without a checker is reported unchecked above, not judged invalid.
  const signatureChecker: SignatureChecker | undefined = anyLevel2
    ? (event) => {
        const checker = checkers.get(String(event.session_id));
        return checker === undefined ? true : checker(event);
      }
    : undefined;
  const countersignatureRequired =
    options.countersignatureRequired ?? sessions.some((session) => session.countersign === Countersign.HOST);
  const resumed = resumedState(options.resumeFrom, countersignatureRequired, sessions, anyLevel2);

  const amcp = verifyLedger(records, {
    ...(resumed === undefined ? {} : { resumeFrom: resumed.amcp }),
    ...(options.anchoredDigest === undefined ? {} : { anchoredDigest: options.anchoredDigest }),
    ...(options.countersignatureChecker === undefined
      ? {}
      : { countersignatureChecker: options.countersignatureChecker }),
    countersignatureRequired,
    ...(options.expectedIdentity === undefined ? {} : { expectedIdentity: options.expectedIdentity }),
    ...(signatureChecker === undefined ? {} : { signatureChecker }),
  });

  const findings: Finding[] = [];
  const resolvedAfterEnd: string[] = [];
  const recordsAfterClose: RecordAfterClose[] = [];
  const add = (code: A2aFinding, session: SessionEvidence, record: ReadRecord, detail: string) =>
    findings.push({
      code,
      tier1: TIER1_FALLBACK[code],
      sessionId: session.sessionId,
      seq: record.seq,
      id: String(record.event.id),
      detail,
    });

  // §11's checks read every record of the partition, those read before the checkpoint included.
  const read: ReadRecord[] = [...(resumed?.read ?? []), ...records.map(readOf)];
  const sealedIn = (sessionId: string) => read.filter((record) => record.event.session_id === sessionId);

  for (const session of known) {
    const own = sealedIn(session.sessionId);

    // Check 1: under Level 2, every record of the session is under the bound key.
    if (session.level === Level.L2) {
      if (session.boundKeyId === undefined) {
        if (own.length > 0) unchecked.push(`bound key of session ${session.sessionId}: not recorded`);
      } else {
        for (const record of own) {
          if (record.event.key_id !== session.boundKeyId) {
            findings.push({
              code: 'signature-invalid',
              tier1: 'signature-invalid',
              sessionId: session.sessionId,
              seq: record.seq,
              id: String(record.event.id),
              detail: `under key ${String(record.event.key_id)}, not the session's bound key (§5.1)`,
            });
          }
        }
      }
    }

    // Check 2: nothing sealed after the end that the end refuses.
    if (session.end === undefined) {
      if (own.length > 0) unchecked.push(`end of session ${session.sessionId}: not recorded`);
    } else {
      const lastSeq = session.end.lastSeq ?? -1;
      for (const record of own.filter((candidate) => candidate.seq > lastSeq)) {
        const isReport = record.event.action_type === EXECUTION_REPORT_ACTION_TYPE;
        if (record.event.outcome === 'attempted' && !isReport) {
          add(
            A2aFinding.ATTEMPT_AFTER_END,
            session,
            record,
            `attempt sealed after the session ended at seq ${lastSeq}`,
          );
        }
        if (session.end.cause === 'close') {
          recordsAfterClose.push({ sessionId: session.sessionId, seq: record.seq, id: String(record.event.id) });
        }
      }
    }

    // Check 3: each execution report names an accepted attempt of the session, once.
    const reported = new Map<string, number>();
    for (const record of own) {
      const event = record.event;
      if (event.action_type !== EXECUTION_REPORT_ACTION_TYPE || event.outcome !== 'attempted') continue;
      // A report the Server Agent aborted was not accepted, and a new one may follow it (§8.6).
      if (own.some((candidate) => candidate.event.id === event.id && candidate.event.outcome === 'aborted')) continue;
      const context = isRecord(event.action_context) ? event.action_context : {};
      const attemptId = context.attemptId;
      // An execution report is never itself the subject of one (§8.6).
      const attempt = own.find(
        (candidate) =>
          candidate.event.id === attemptId &&
          candidate.event.outcome === 'attempted' &&
          candidate.event.action_type !== EXECUTION_REPORT_ACTION_TYPE &&
          candidate.seq < record.seq,
      );
      const resolvedByOutcome = own.some(
        (candidate) => candidate.event.id === attemptId && candidate.event.outcome !== 'attempted',
      );
      if (
        attempt === undefined ||
        resolvedByOutcome ||
        !isExecutionReport(event) ||
        event.session_id !== session.sessionId
      ) {
        add(
          A2aFinding.REPORT_UNMATCHED,
          session,
          record,
          `reports on ${String(attemptId)}, no accepted unresolved attempt of this session`,
        );
        continue;
      }
      const count = (reported.get(String(attemptId)) ?? 0) + 1;
      reported.set(String(attemptId), count);
      if (count > 1) {
        add(A2aFinding.REPORT_DUPLICATED, session, record, `a second accepted report on ${String(attemptId)}`);
      }
    }

    // Check 4: an unresolved attempt resolved after the end is resolved, not a contradiction.
    if (session.anomalies === undefined && session.end !== undefined) {
      unchecked.push(`anomaly set of session ${session.sessionId}: not recorded`);
    }
    for (const anomaly of session.anomalies ?? []) {
      if (anomaly.kind !== 'unresolved-attempt') continue;
      const resolved = own.some(
        (record) =>
          (record.event.id === anomaly.id && record.event.outcome !== 'attempted') ||
          (record.event.action_type === EXECUTION_REPORT_ACTION_TYPE &&
            isRecord(record.event.action_context) &&
            record.event.action_context.attemptId === anomaly.id),
      );
      if (resolved) resolvedAfterEnd.push(anomaly.id);
    }
  }

  for (const record of read) {
    const sessionId = record.event.session_id;
    if (typeof sessionId === 'string' && !bySession.has(sessionId)) {
      unchecked.push(`session ${sessionId}: no session record`);
    }
  }

  const amcpCheckpoint = amcp.checkpoint;
  if (amcpCheckpoint === undefined) {
    throw new Error('a-MCP returned no checkpoint; auditable-mcp-sdk 0.5.1 or later is required');
  }
  const checkpoint: A2aVerifyCheckpoint = Object.freeze({
    count: amcpCheckpoint.count,
    computedDigest: amcpCheckpoint.computedDigest,
  });
  const checkedAgainst = new Map<string, string>();
  for (const record of read) {
    // Named as the signature checker names a record's session.
    const sessionId = String(record.event.session_id);
    if (!checkedAgainst.has(sessionId)) {
      checkedAgainst.set(sessionId, checkedAgainstOf(sessions, sessionId));
    }
  }
  checkpointStates.set(checkpoint, {
    amcp: amcpCheckpoint,
    read,
    countersignatureRequired,
    checkedAgainst,
    level2: anyLevel2,
  });
  return {
    amcp,
    findings,
    resolvedAfterEnd,
    recordsAfterClose,
    unchecked: [...new Set(unchecked)],
    complete: amcp.complete && findings.length === 0 && unchecked.length === 0,
    checkpoint,
  };
}

function resumedState(
  checkpoint: A2aVerifyCheckpoint | undefined,
  countersignatureRequired: boolean,
  sessions: readonly SessionEvidence[],
  level2: boolean,
): A2aCheckpointState | undefined {
  if (checkpoint === undefined) return undefined;
  const state = checkpointStates.get(checkpoint);
  if (state === undefined) {
    throw new AmcpUsageError('resumeFrom must be the checkpoint a verification returned, not a made-up position');
  }
  // Whether every record must be countersigned decides what a-MCP found before the checkpoint, so a partition
  // whose sessions now require it is verified whole.
  if (state.countersignatureRequired !== countersignatureRequired) {
    throw new AmcpUsageError(
      'resumeFrom was made under another countersignature requirement; verify the whole partition instead',
    );
  }
  if (state.level2 !== level2) {
    throw new AmcpUsageError(
      'resumeFrom was made with another answer to whether any Level-2 session is passed, so the signatures before it ' +
        'were checked otherwise; verify the whole partition instead',
    );
  }
  for (const [sessionId, then] of state.checkedAgainst) {
    if (checkedAgainstOf(sessions, sessionId) !== then) {
      throw new AmcpUsageError(
        `session ${sessionId} is not passed as it was when resumeFrom was made (its level, version or key snapshot, ` +
          'or whether it is passed at all); verify the whole partition instead',
      );
    }
  }
  return state;
}

/** Exporting a checkpoint of `verifyA2aLedger`. */
export interface ExportA2aCheckpointOptions {
  /**
   * What the checkpoint is of, as the caller names it (the partition): an import must name it alike. It tells one
   * partition's checkpoint from another's; it is stored as written and defends nothing.
   */
  context: string;
}

/** Importing a checkpoint of `verifyA2aLedger`. */
export interface ImportA2aCheckpointOptions {
  /**
   * The caller trusts where the checkpoint was kept as it trusts this verifier's memory. Required: nothing in the
   * text proves this verifier computed it, so whoever can write the store can make it say anything.
   */
  trust: 'storage';
  /** As named when it was exported. */
  context: string;
}

const CHECKPOINT_FORMAT = 'auditable-a2a-checkpoint/1';
const CHECKPOINT_SDK = `auditable-a2a-sdk-ts@${VERSION}`;

/** A value written as JSON as it is, or refused: one JSON would not give back alike. */
function jsonValue(value: unknown, where: string): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new CheckpointRefused(`${where} is a number JSON cannot hold`);
    return value;
  }
  if (Array.isArray(value)) return value.map((item, index) => jsonValue(item, `${where}[${index}]`));
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, jsonValue(item, `${where}.${key}`)]),
    );
  }
  throw new CheckpointRefused(`${where} is a ${typeof value} JSON cannot hold`);
}

function contextOf(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new CheckpointRefused('a checkpoint is exported and imported under a context, a non-empty string');
  }
  return value;
}

function objectOf(value: unknown, where: string): Record<string, unknown> {
  if (!isRecord(value)) throw new CheckpointRefused(`${where} is not an object`);
  return value;
}

function arrayOf(value: unknown, where: string): unknown[] {
  if (!Array.isArray(value)) throw new CheckpointRefused(`${where} is not an array`);
  return value;
}

/**
 * Write a checkpoint `verifyA2aLedger` returned as text, to be kept outside this process and read back by
 * `importA2aCheckpoint` in a process running this same SDK version. It carries a-MCP's checkpoint, exported under the
 * same context, and what §11's checks read of each record, so it grows with the partition.
 *
 * @throws {CheckpointRefused} If `checkpoint` is not one a verification returned, `context` is empty, or a record
 *   read holds a value JSON cannot hold.
 */
export function exportA2aCheckpoint(checkpoint: A2aVerifyCheckpoint, options: ExportA2aCheckpointOptions): string {
  const state = checkpointStates.get(checkpoint);
  if (state === undefined) {
    throw new CheckpointRefused('only a checkpoint a verification returned is exported');
  }
  const context = contextOf(options?.context);
  return JSON.stringify({
    format: CHECKPOINT_FORMAT,
    sdk: CHECKPOINT_SDK,
    context,
    count: checkpoint.count,
    computedDigest: jsonValue(checkpoint.computedDigest, 'the computed digest'),
    amcp: exportCheckpoint(state.amcp, { context }),
    state: {
      read: jsonValue(
        state.read.map((record) => ({ seq: record.seq, event: record.event })),
        'a record read',
      ),
      countersignatureRequired: state.countersignatureRequired,
      checkedAgainst: [...state.checkedAgainst],
      level2: state.level2,
    },
  });
}

/**
 * Read a checkpoint `exportA2aCheckpoint` wrote back, as one to pass as `resumeFrom`: going on from it reports what
 * going on from the checkpoint that was exported would. The caller vouches for where it was kept
 * (`trust: 'storage'`); its a-MCP checkpoint is read back under the same trust and context.
 *
 * @throws {CheckpointRefused} If `trust` is not `'storage'`, `context` differs or is empty, or the text was not
 *   written by `exportA2aCheckpoint` of this SDK version over a-MCP of the version this SDK runs on.
 */
export function importA2aCheckpoint(serialized: string, options: ImportA2aCheckpointOptions): A2aVerifyCheckpoint {
  try {
    return a2aCheckpointFrom(serialized, options);
  } catch (error) {
    if (error instanceof CheckpointRefused) throw error;
    // A text nested past what the engine can walk, or otherwise not of this SDK's form.
    throw new CheckpointRefused(`a checkpoint does not read back: ${error instanceof Error ? error.name : 'error'}`);
  }
}

function a2aCheckpointFrom(serialized: string, options: ImportA2aCheckpointOptions): A2aVerifyCheckpoint {
  if (options?.trust !== 'storage') {
    throw new CheckpointRefused("a checkpoint is imported only when the caller trusts its storage (trust: 'storage')");
  }
  const context = contextOf(options.context);
  if (typeof serialized !== 'string') throw new CheckpointRefused('a checkpoint is text');
  let parsed: unknown;
  try {
    parsed = JSON.parse(serialized);
  } catch {
    throw new CheckpointRefused('a checkpoint is not JSON');
  }
  const written = objectOf(parsed, 'a checkpoint');
  if (written.format !== CHECKPOINT_FORMAT) {
    throw new CheckpointRefused(`a checkpoint of format ${String(written.format)} is not one this SDK reads`);
  }
  if (written.sdk !== CHECKPOINT_SDK) {
    throw new CheckpointRefused(`a checkpoint written by ${String(written.sdk)} is read back only by that SDK`);
  }
  if (written.context !== context) {
    throw new CheckpointRefused('a checkpoint is imported under the context it was exported under');
  }
  if (typeof written.amcp !== 'string') throw new CheckpointRefused('a checkpoint carries a-MCP checkpoint as text');
  const amcp = importCheckpoint(written.amcp, { trust: 'storage', context });
  if (written.count !== amcp.count || JSON.stringify(written.computedDigest) !== JSON.stringify(amcp.computedDigest)) {
    throw new CheckpointRefused('a checkpoint does not say the count and digest its a-MCP checkpoint holds');
  }
  const state = objectOf(written.state, 'state');
  const read = arrayOf(state.read, 'state.read').map((item, index) => {
    const record = objectOf(item, `state.read[${index}]`);
    if (record.seq === undefined) throw new CheckpointRefused(`state.read[${index}].seq is missing`);
    return { seq: record.seq as number, event: objectOf(record.event, `state.read[${index}].event`) };
  });
  if (read.length !== amcp.count) {
    throw new CheckpointRefused(
      'a checkpoint does not carry what was read of every record its a-MCP checkpoint counts',
    );
  }
  const checkedAgainst = new Map(
    arrayOf(state.checkedAgainst, 'state.checkedAgainst').map((item, index) => {
      const pair = arrayOf(item, `state.checkedAgainst[${index}]`);
      if (pair.length !== 2 || typeof pair[0] !== 'string' || typeof pair[1] !== 'string') {
        throw new CheckpointRefused(`state.checkedAgainst[${index}] is not a pair of strings`);
      }
      return [pair[0], pair[1]] as const;
    }),
  );
  if (typeof state.countersignatureRequired !== 'boolean' || typeof state.level2 !== 'boolean') {
    throw new CheckpointRefused('state is not of the form this SDK writes');
  }
  const checkpoint: A2aVerifyCheckpoint = Object.freeze({ count: amcp.count, computedDigest: amcp.computedDigest });
  checkpointStates.set(checkpoint, {
    amcp,
    read,
    countersignatureRequired: state.countersignatureRequired,
    checkedAgainst,
    level2: state.level2,
  });
  return checkpoint;
}
