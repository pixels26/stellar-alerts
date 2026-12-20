/**
 * Milestone-Based Escrowed Contract Payment Tracker (#1153).
 *
 * Links off-chain project milestone schedules to on-chain escrow funding
 * (Soroban escrow contract or Stellar claimable balance) and to the release
 * transactions that pay each milestone tranche. The state machine is pure and
 * is exercised directly by tests; the tracker service persists programs and
 * reconciles incoming release events idempotently.
 */
import { prisma } from '../../lib/prisma';
import { deliverUserAlert, escapeTelegramHtml } from '../stellar/alert-delivery';
import { parseStroops, formatXlm } from '../stellar/amounts';

export type MilestoneProgramStatus =
  | 'DRAFT'
  | 'FUNDED'
  | 'PARTIALLY_RELEASED'
  | 'COMPLETED'
  | 'DISPUTED';

export type MilestoneTrancheStatus = 'PENDING' | 'RELEASED' | 'DISPUTED';

export const MILESTONE_TRANSITIONS: Record<MilestoneProgramStatus, MilestoneProgramStatus[]> = {
  DRAFT: ['FUNDED'],
  FUNDED: ['PARTIALLY_RELEASED', 'COMPLETED', 'DISPUTED'],
  PARTIALLY_RELEASED: ['PARTIALLY_RELEASED', 'COMPLETED', 'DISPUTED'],
  COMPLETED: [],
  DISPUTED: ['COMPLETED'],
};

export function canTransition(from: MilestoneProgramStatus, to: MilestoneProgramStatus): boolean {
  if (from === to) return from === 'PARTIALLY_RELEASED';
  return MILESTONE_TRANSITIONS[from].includes(to);
}

export function assertTransition(from: MilestoneProgramStatus, to: MilestoneProgramStatus): void {
  if (!canTransition(from, to)) {
    throw new MilestoneStateError(`Invalid milestone program transition ${from} -> ${to}`);
  }
}

export class MilestoneStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MilestoneStateError';
  }
}

export interface TrancheState {
  id: string;
  position: number;
  title: string;
  amount: string;
  status: MilestoneTrancheStatus;
}

export interface EscrowReleaseEvent {
  /** On-chain transaction hash of the release (also the idempotency key). */
  txHash: string;
  /** Amount released, in the program's asset decimal string. */
  amount: string;
  /** Optional explicit tranche (id or position) from the escrow event. */
  trancheId?: string;
  tranchePosition?: number;
  ledgerSeq?: number;
}

export interface ProgramState {
  id: string;
  workspaceId: string;
  freelancerId: string;
  clientId?: string | null;
  asset: string;
  status: MilestoneProgramStatus;
  tranches: TrancheState[];
}

/**
 * Derives the program status from its tranches once the program is funded.
 * A dispute on any tranche freezes the program in DISPUTED; otherwise the
 * program advances to COMPLETED when every tranche is released.
 */
export function deriveProgramStatus(tranches: TrancheState[], funded: boolean): MilestoneProgramStatus {
  if (!funded) return 'DRAFT';
  if (tranches.some((t) => t.status === 'DISPUTED')) return 'DISPUTED';
  if (tranches.length > 0 && tranches.every((t) => t.status === 'RELEASED')) return 'COMPLETED';
  if (tranches.some((t) => t.status === 'RELEASED')) return 'PARTIALLY_RELEASED';
  return 'FUNDED';
}

function sameAmount(a: string, b: string): boolean {
  const left = parseStroops(a);
  const right = parseStroops(b);
  if (left !== null && right !== null) return left === right;
  return a.trim() === b.trim();
}

/**
 * Finds the pending tranche that a release event pays. An explicit tranche id
 * or position wins; otherwise the lowest-positioned pending tranche with an
 * exact amount match is used. Returns null when nothing matches (e.g. a
 * duplicate or an unexpected transfer).
 */
export function matchPendingTranche(event: EscrowReleaseEvent, tranches: TrancheState[]): TrancheState | null {
  const pending = tranches.filter((t) => t.status === 'PENDING').sort((a, b) => a.position - b.position);
  if (event.trancheId !== undefined) {
    return pending.find((t) => t.id === event.trancheId) ?? null;
  }
  if (event.tranchePosition !== undefined) {
    return pending.find((t) => t.position === event.tranchePosition) ?? null;
  }
  return pending.find((t) => sameAmount(t.amount, event.amount)) ?? null;
}

export interface ReconcileResult {
  applied: boolean;
  reason?: 'DUPLICATE' | 'NO_PENDING_TRANCHE' | 'DISPUTED' | 'NOT_FUNDED';
  programStatus: MilestoneProgramStatus;
  tranche?: TrancheState;
  newlyCompleted?: boolean;
}

/**
 * Pure reconciliation step: applies one release event to the in-memory state.
 * The caller persists the returned mutation. Duplicate tx hashes are rejected
 * before any tranche is touched.
 */
export function reconcileReleaseEvent(
  program: ProgramState,
  event: EscrowReleaseEvent,
  seenTxHashes: Set<string>,
): ReconcileResult {
  if (seenTxHashes.has(event.txHash)) {
    return { applied: false, reason: 'DUPLICATE', programStatus: program.status };
  }
  if (program.status === 'DRAFT') {
    return { applied: false, reason: 'NOT_FUNDED', programStatus: program.status };
  }
  if (program.status === 'DISPUTED') {
    return { applied: false, reason: 'DISPUTED', programStatus: program.status };
  }
  const tranche = matchPendingTranche(event, program.tranches);
  if (!tranche) {
    return { applied: false, reason: 'NO_PENDING_TRANCHE', programStatus: program.status };
  }

  tranche.status = 'RELEASED';
  const nextStatus = deriveProgramStatus(program.tranches, true);
  assertTransition(program.status, nextStatus);
  const previous = program.status;
  program.status = nextStatus;
  seenTxHashes.add(event.txHash);
  return {
    applied: true,
    programStatus: nextStatus,
    tranche,
    newlyCompleted: previous !== 'COMPLETED' && nextStatus === 'COMPLETED',
  };
}

export interface CreateProgramInput {
  workspaceId: string;
  freelancerId: string;
  clientId?: string;
  title?: string;
  escrowContractId?: string;
  claimableBalanceId?: string;
  asset: string;
  milestones: Array<{ title: string; amount: string }>;
}

export interface PendingAlert {
  userId: string;
  event: string;
  severity: string;
  telegramHtml: string;
  payload: Record<string, unknown>;
}

export function buildAlert(alert: PendingAlert): PendingAlert {
  return alert;
}

/**
 * Persists milestone programs and reconciles escrow release events. Prisma
 * access is deliberately untyped (`as any`) because the generated client in
 * this repo predates these models; schema.prisma carries the definitions.
 */
export class MilestoneEscrowTracker {
  constructor(
    private readonly notify: (alert: PendingAlert) => Promise<unknown> = (alert) =>
      deliverUserAlert(alert.userId, alert.payload, alert.telegramHtml),
    private readonly db: any = prisma,
  ) {}

  async createProgram(input: CreateProgramInput): Promise<ProgramState> {
    if (input.milestones.length === 0) throw new MilestoneStateError('At least one milestone is required');
    for (const m of input.milestones) {
      if (parseStroops(m.amount) === null || parseStroops(m.amount)! <= 0n) {
        throw new MilestoneStateError(`Invalid milestone amount: ${m.amount}`);
      }
    }
    const total = input.milestones.reduce((sum, m) => sum + (parseStroops(m.amount) ?? 0n), 0n);
    const program = await this.db.milestoneEscrowProgram.create({
      data: {
        workspaceId: input.workspaceId,
        freelancerId: input.freelancerId,
        clientId: input.clientId ?? null,
        title: input.title ?? null,
        escrowContractId: input.escrowContractId ?? null,
        claimableBalanceId: input.claimableBalanceId ?? null,
        asset: input.asset,
        totalAmount: formatXlm(total),
        status: 'DRAFT',
        milestones: {
          create: input.milestones.map((m, index) => ({
            position: index,
            title: m.title,
            amount: formatXlm(parseStroops(m.amount)!),
            status: 'PENDING',
          })),
        },
      },
      include: { milestones: { orderBy: { position: 'asc' } } },
    });
    return this.toState(program);
  }

  async markFunded(programId: string, txHash: string): Promise<ReconcileResult> {
    const row = await this.requireProgram(programId);
    const program = this.toState(row);
    assertTransition(program.status, 'FUNDED');
    program.status = 'FUNDED';
    await this.db.milestoneEscrowProgram.update({
      where: { id: programId },
      data: { status: 'FUNDED', fundedTxHash: txHash, fundedAt: new Date() },
    });
    await this.recordEvent(programId, { txHash, type: 'FUNDED' });
    await this.notify(
      this.alertFor(program, {
        event: 'MILESTONE_ESCROW_FUNDED',
        severity: 'INFO',
        subject: 'Client funded the escrow',
        detail: `${formatXlm(parseStroops(row.totalAmount) ?? 0n)} ${program.asset}`,
        txHash,
      }),
    );
    return { applied: true, programStatus: 'FUNDED' };
  }

  async reconcileRelease(programId: string, event: EscrowReleaseEvent): Promise<ReconcileResult> {
    const row = await this.requireProgram(programId);
    const program = this.toState(row);
    const prior = await this.db.milestoneEscrowEvent.findMany({
      where: { programId, type: 'RELEASE' },
      select: { txHash: true },
    });
    const seen = new Set<string>((prior ?? []).map((e: { txHash: string }) => e.txHash));
    const result = reconcileReleaseEvent(program, event, seen);
    if (!result.applied || !result.tranche) return result;

    await this.db.$transaction([
      this.db.milestoneEscrowTranche.update({
        where: { id: result.tranche.id },
        data: { status: 'RELEASED', releasedTxHash: event.txHash, releasedAt: new Date() },
      }),
      this.db.milestoneEscrowProgram.update({
        where: { id: programId },
        data: { status: program.status },
      }),
      this.db.milestoneEscrowEvent.create({
        data: {
          programId,
          txHash: event.txHash,
          type: 'RELEASE',
          amount: formatXlm(parseStroops(event.amount) ?? 0n),
          trancheId: result.tranche.id,
          ledgerSeq: event.ledgerSeq ?? null,
        },
      }),
    ]);

    await this.notify(
      this.alertFor(program, {
        event: result.newlyCompleted ? 'MILESTONE_PROGRAM_COMPLETED' : 'MILESTONE_TRANCHE_RELEASED',
        severity: result.newlyCompleted ? 'HIGH' : 'INFO',
        subject: result.newlyCompleted
          ? 'All milestone tranches released'
          : `Milestone tranche released: ${result.tranche.title}`,
        detail: `${formatXlm(parseStroops(event.amount) ?? 0n)} ${program.asset}`,
        txHash: event.txHash,
      }),
    );
    return result;
  }

  async markDisputed(programId: string, reason: string, trancheId?: string): Promise<ReconcileResult> {
    const row = await this.requireProgram(programId);
    const program = this.toState(row);
    assertTransition(program.status, 'DISPUTED');
    const target = trancheId
      ? program.tranches.find((t) => t.id === trancheId)
      : program.tranches.find((t) => t.status === 'PENDING');
    if (trancheId && !target) throw new MilestoneStateError('Unknown tranche');
    if (target) {
      target.status = 'DISPUTED';
      await this.db.milestoneEscrowTranche.update({
        where: { id: target.id },
        data: { status: 'DISPUTED', disputedAt: new Date(), disputeReason: reason },
      });
    }
    program.status = 'DISPUTED';
    await this.db.milestoneEscrowProgram.update({ where: { id: programId }, data: { status: 'DISPUTED' } });
    await this.recordEvent(programId, {
      txHash: `dispute:${programId}:${target?.id ?? 'program'}:${Date.now()}`,
      type: 'DISPUTED',
      trancheId: target?.id,
    });
    await this.notify(
      this.alertFor(program, {
        event: 'MILESTONE_DISPUTED',
        severity: 'HIGH',
        subject: 'A milestone tranche was disputed',
        detail: reason,
      }),
    );
    return { applied: true, programStatus: 'DISPUTED', tranche: target };
  }

  async getProgram(programId: string): Promise<ProgramState | null> {
    const row = await this.db.milestoneEscrowProgram.findUnique({
      where: { id: programId },
      include: { milestones: { orderBy: { position: 'asc' } } },
    });
    return row ? this.toState(row) : null;
  }

  private async requireProgram(programId: string): Promise<any> {
    const row = await this.db.milestoneEscrowProgram.findUnique({
      where: { id: programId },
      include: { milestones: { orderBy: { position: 'asc' } } },
    });
    if (!row) throw new MilestoneStateError('Milestone program not found');
    return row;
  }

  private async recordEvent(
    programId: string,
    event: { txHash: string; type: string; trancheId?: string },
  ): Promise<void> {
    await this.db.milestoneEscrowEvent.create({
      data: {
        programId,
        txHash: event.txHash,
        type: event.type,
        trancheId: event.trancheId ?? null,
      },
    });
  }

  private toState(row: any): ProgramState {
    return {
      id: row.id,
      workspaceId: row.workspaceId,
      freelancerId: row.freelancerId,
      clientId: row.clientId ?? null,
      asset: row.asset,
      status: row.status as MilestoneProgramStatus,
      tranches: (row.milestones ?? []).map((m: any) => ({
        id: m.id,
        position: m.position,
        title: m.title,
        amount: m.amount,
        status: m.status as MilestoneTrancheStatus,
      })),
    };
  }

  private alertFor(
    program: ProgramState,
    info: { event: string; severity: string; subject: string; detail: string; txHash?: string },
  ): PendingAlert {
    const text = `${info.subject}: ${program.id} (${info.detail})`;
    return {
      userId: program.freelancerId,
      event: info.event,
      severity: info.severity,
      telegramHtml: `<b>${escapeTelegramHtml(info.subject)}</b>\n${escapeTelegramHtml(text)}`,
      payload: {
        event: info.event,
        severity: info.severity,
        programId: program.id,
        workspaceId: program.workspaceId,
        status: program.status,
        asset: program.asset,
        detail: info.detail,
        txHash: info.txHash,
      },
    };
  }
}

export const milestoneEscrowTracker = new MilestoneEscrowTracker();
