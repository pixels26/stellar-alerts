import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../lib/prisma', () => ({ prisma: {} }));
vi.mock('../../stellar/alert-delivery', () => ({
  deliverUserAlert: vi.fn(),
  escapeTelegramHtml: (v: string) => v,
}));

import {
  MilestoneEscrowTracker,
  MilestoneStateError,
  assertTransition,
  canTransition,
  deriveProgramStatus,
  matchPendingTranche,
  reconcileReleaseEvent,
  type ProgramState,
} from '../milestone-tracker.service';

function state(overrides: Partial<ProgramState> = {}): ProgramState {
  return {
    id: 'prog-1',
    workspaceId: 'ws-1',
    freelancerId: 'user-1',
    clientId: 'client-1',
    asset: 'USDC',
    status: 'FUNDED',
    tranches: [
      { id: 't1', position: 0, title: 'Design', amount: '100.0000000', status: 'PENDING' },
      { id: 't2', position: 1, title: 'Build', amount: '200.0000000', status: 'PENDING' },
      { id: 't3', position: 2, title: 'Launch', amount: '300.0000000', status: 'PENDING' },
    ],
    ...overrides,
  };
}

describe('milestone state machine', () => {
  it('allows only valid program transitions', () => {
    expect(canTransition('DRAFT', 'FUNDED')).toBe(true);
    expect(canTransition('DRAFT', 'COMPLETED')).toBe(false);
    expect(canTransition('FUNDED', 'PARTIALLY_RELEASED')).toBe(true);
    expect(canTransition('COMPLETED', 'DISPUTED')).toBe(false);
    expect(() => assertTransition('DRAFT', 'DISPUTED')).toThrow(MilestoneStateError);
  });

  it('derives the program status from tranches', () => {
    const tranches = state().tranches;
    expect(deriveProgramStatus(tranches, false)).toBe('DRAFT');
    expect(deriveProgramStatus(tranches, true)).toBe('FUNDED');
    tranches[0].status = 'RELEASED';
    expect(deriveProgramStatus(tranches, true)).toBe('PARTIALLY_RELEASED');
    tranches[1].status = 'DISPUTED';
    expect(deriveProgramStatus(tranches, true)).toBe('DISPUTED');
    tranches[1].status = 'RELEASED';
    tranches[2].status = 'RELEASED';
    expect(deriveProgramStatus(tranches, true)).toBe('COMPLETED');
  });

  it('matches pending tranches by explicit id, position or exact amount', () => {
    const tranches = state().tranches;
    expect(matchPendingTranche({ txHash: 'a', amount: '1', trancheId: 't2' }, tranches)?.id).toBe('t2');
    expect(matchPendingTranche({ txHash: 'a', amount: '1', tranchePosition: 2 }, tranches)?.id).toBe('t3');
    expect(matchPendingTranche({ txHash: 'a', amount: '200' }, tranches)?.id).toBe('t2');
    expect(matchPendingTranche({ txHash: 'a', amount: '999' }, tranches)).toBeNull();
  });

  it('reconciles releases, advances status and ignores duplicate tx hashes', () => {
    const program = state();
    const seen = new Set<string>();

    const first = reconcileReleaseEvent(program, { txHash: 'tx-1', amount: '100' }, seen);
    expect(first).toMatchObject({ applied: true, programStatus: 'PARTIALLY_RELEASED', newlyCompleted: false });
    expect(program.tranches[0].status).toBe('RELEASED');

    const duplicate = reconcileReleaseEvent(program, { txHash: 'tx-1', amount: '100' }, seen);
    expect(duplicate).toMatchObject({ applied: false, reason: 'DUPLICATE' });

    reconcileReleaseEvent(program, { txHash: 'tx-2', amount: '200' }, seen);
    const last = reconcileReleaseEvent(program, { txHash: 'tx-3', amount: '300' }, seen);
    expect(last).toMatchObject({ applied: true, programStatus: 'COMPLETED', newlyCompleted: true });
  });

  it('rejects reconciliation before funding or while disputed', () => {
    const draft = state({ status: 'DRAFT' });
    expect(reconcileReleaseEvent(draft, { txHash: 'x', amount: '100' }, new Set()).reason).toBe('NOT_FUNDED');
    const disputed = state({ status: 'DISPUTED' });
    expect(reconcileReleaseEvent(disputed, { txHash: 'x', amount: '100' }, new Set()).reason).toBe('DISPUTED');
  });
});

function fakeDb(row: any) {
  const mocks = {
    create: vi.fn(async ({ data }: any) => ({
      ...data,
      id: 'prog-1',
      status: data.status,
      createdAt: new Date(),
      milestones: data.milestones.create.map((m: any, i: number) => ({ id: `t${i + 1}`, ...m })),
    })),
    findUnique: vi.fn(async () => row),
    update: vi.fn(async () => ({})),
    trancheUpdate: vi.fn(async () => ({})),
    eventCreate: vi.fn(async () => ({})),
    eventFindMany: vi.fn(async () => []),
    $transaction: vi.fn(async (ops: unknown[]) => ops),
  };
  const db: any = {
    milestoneEscrowProgram: { create: mocks.create, findUnique: mocks.findUnique, update: mocks.update },
    milestoneEscrowTranche: { update: mocks.trancheUpdate },
    milestoneEscrowEvent: { create: mocks.eventCreate, findMany: mocks.eventFindMany },
    $transaction: mocks.$transaction,
  };
  return { db, mocks };
}

describe('MilestoneEscrowTracker', () => {
  it('creates a program with ordered tranches and validates milestone amounts', async () => {
    const { db } = fakeDb(null);
    const notify = vi.fn();
    const tracker = new MilestoneEscrowTracker(notify, db);

    const created = await tracker.createProgram({
      workspaceId: 'ws-1',
      freelancerId: 'user-1',
      asset: 'XLM',
      milestones: [
        { title: 'Design', amount: '10' },
        { title: 'Build', amount: '20.5' },
      ],
    });
    expect(created.status).toBe('DRAFT');
    expect(created.tranches.map((t) => t.amount)).toEqual(['10.0000000', '20.5000000']);

    await expect(
      tracker.createProgram({ workspaceId: 'w', freelancerId: 'u', asset: 'XLM', milestones: [{ title: 'x', amount: 'bad' }] }),
    ).rejects.toThrow(MilestoneStateError);
  });

  it('funds a program and notifies the freelancer', async () => {
    const row = { ...state({ status: 'DRAFT' }), totalAmount: '600.0000000', milestones: state().tranches.map((t) => ({ ...t })) };
    const { db, mocks } = fakeDb(row);
    const notify = vi.fn();
    const tracker = new MilestoneEscrowTracker(notify, db);

    const result = await tracker.markFunded('prog-1', 'fund-tx');
    expect(result.programStatus).toBe('FUNDED');
    expect(mocks.update).toHaveBeenCalledWith(expect.objectContaining({ data: expect.objectContaining({ status: 'FUNDED' }) }));
    expect(notify).toHaveBeenCalledWith(expect.objectContaining({ event: 'MILESTONE_ESCROW_FUNDED', userId: 'user-1' }));
  });

  it('reconciles an incoming release transaction and persists the mutation', async () => {
    const row = { ...state(), totalAmount: '600.0000000', milestones: state().tranches.map((t) => ({ ...t })) };
    const { db, mocks } = fakeDb(row);
    const notify = vi.fn();
    const tracker = new MilestoneEscrowTracker(notify, db);

    const result = await tracker.reconcileRelease('prog-1', { txHash: 'tx-1', amount: '200.0000000', ledgerSeq: 42 });
    expect(result).toMatchObject({ applied: true, programStatus: 'PARTIALLY_RELEASED' });
    expect(result.tranche?.id).toBe('t2');
    expect(mocks.$transaction).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledWith(expect.objectContaining({ event: 'MILESTONE_TRANCHE_RELEASED' }));
  });

  it('marks a dispute and alerts both sides through the freelancer notification', async () => {
    const row = { ...state(), totalAmount: '600.0000000', milestones: state().tranches.map((t) => ({ ...t })) };
    const { db } = fakeDb(row);
    const notify = vi.fn();
    const tracker = new MilestoneEscrowTracker(notify, db);

    const result = await tracker.markDisputed('prog-1', 'Deliverable not accepted', 't1');
    expect(result).toMatchObject({ applied: true, programStatus: 'DISPUTED' });
    expect(notify).toHaveBeenCalledWith(expect.objectContaining({ event: 'MILESTONE_DISPUTED', severity: 'HIGH' }));
  });
});
