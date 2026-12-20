import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../lib/prisma', () => ({ prisma: {} }));
vi.mock('../../../lib/stellar', () => ({ stellar: { getAccountSigners: vi.fn() } }));
vi.mock('../alert-delivery', () => ({
  deliverUserAlert: vi.fn(),
  escapeTelegramHtml: (v: string) => v,
}));

import {
  Sep30RecoveryMonitor,
  detectRecoverySignatureUse,
  detectSignerDrift,
  evaluateRecoveryQuorum,
  evaluateSep30Watch,
  type Sep30WatchConfig,
} from '../sep30-monitor.service';

const SERVER_A = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const SERVER_B = 'GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';
const SERVER_C = 'GCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC';

function watch(overrides: Partial<Sep30WatchConfig> = {}): Sep30WatchConfig {
  return {
    id: 'w1',
    userId: 'user-1',
    walletPublicKey: 'GWALLET',
    requiredWeight: 2,
    accountThreshold: 2,
    servers: [
      { serverId: 's1', publicKey: SERVER_A, weight: 1, active: true },
      { serverId: 's2', publicKey: SERVER_B, weight: 1, active: true },
    ],
    ...overrides,
  };
}

describe('SEP-30 recovery quorum verification', () => {
  it('is satisfied when on-chain signers carry the recovery threshold', () => {
    const result = evaluateRecoveryQuorum(watch(), [
      { key: SERVER_A, weight: 1 },
      { key: SERVER_B, weight: 1 },
    ]);
    expect(result.satisfied).toBe(true);
    expect(result.totalWeight).toBe(2);
    expect(result.missingSigners).toEqual([]);
  });

  it('fails when a recovery signer is missing or underweighted', () => {
    const result = evaluateRecoveryQuorum(watch(), [{ key: SERVER_A, weight: 1 }]);
    expect(result.satisfied).toBe(false);
    expect(result.missingSigners).toEqual([SERVER_B]);
    expect(result.reasons.join(' ')).toMatch(/below required threshold/);
  });

  it('enforces the account threshold when it is higher than requiredWeight', () => {
    const result = evaluateRecoveryQuorum(watch({ accountThreshold: 3, requiredWeight: 1 }), [
      { key: SERVER_A, weight: 1 },
      { key: SERVER_B, weight: 1 },
    ]);
    expect(result.satisfied).toBe(false);
    expect(result.requiredWeight).toBe(3);
  });

  it('does not count deprecated server keys toward the quorum', () => {
    const result = evaluateRecoveryQuorum(
      watch({ servers: [
        { serverId: 's1', publicKey: SERVER_A, weight: 1, active: true },
        { serverId: 's2', publicKey: SERVER_B, weight: 1, active: false },
      ] }),
      [
        { key: SERVER_A, weight: 1 },
        { key: SERVER_B, weight: 1 },
      ],
    );
    expect(result.satisfied).toBe(false);
  });
});

describe('SEP-30 signer drift detection', () => {
  it('detects a rotated recovery server key', () => {
    const findings = detectSignerDrift(watch(), { s1: SERVER_A, s2: SERVER_C });
    expect(findings).toEqual([
      expect.objectContaining({
        type: 'SIGNER_ROTATED',
        details: expect.objectContaining({ serverId: 's2', previousPublicKey: SERVER_B, newPublicKey: SERVER_C }),
      }),
    ]);
  });

  it('detects a deprecated recovery server key', () => {
    const findings = detectSignerDrift(watch(), { s1: SERVER_A, s2: null });
    expect(findings).toEqual([expect.objectContaining({ type: 'SIGNER_DEPRECATED' })]);
  });

  it('reports no drift when keys are unchanged', () => {
    expect(detectSignerDrift(watch(), { s1: SERVER_A, s2: SERVER_B })).toEqual([]);
  });
});

describe('SEP-30 recovery signature attribution', () => {
  it('raises a critical finding when a recovery signer signs a transaction', () => {
    const finding = detectRecoverySignatureUse(watch(), ['GOTHER', SERVER_B]);
    expect(finding).toMatchObject({ type: 'RECOVERY_SIGNER_USED', severity: 'CRITICAL' });
    expect(finding?.details.signers).toEqual([SERVER_B]);
  });

  it('attributes a signature from a deprecated recovery key too', () => {
    const w = watch({ servers: [{ serverId: 's1', publicKey: SERVER_A, weight: 1, active: false }] });
    expect(detectRecoverySignatureUse(w, [SERVER_A])?.type).toBe('RECOVERY_SIGNER_USED');
  });

  it('ignores transactions signed only by other keys', () => {
    expect(detectRecoverySignatureUse(watch(), ['GOTHER'])).toBeNull();
  });
});

describe('evaluateSep30Watch + Sep30RecoveryMonitor', () => {
  it('combines quorum and drift findings and notifies the wallet owner', async () => {
    const notify = vi.fn(async () => {});
    const monitor = new Sep30RecoveryMonitor(
      {
        fetchAccountSigners: async () => [{ key: SERVER_A, weight: 1 }],
        fetchServerSigner: async (id) => (id === 's2' ? SERVER_C : SERVER_A),
        notify,
      },
      { sep30RecoveryWatch: { findMany: vi.fn(async () => []) } },
    );
    const findings = await monitor.checkWatch(watch());
    expect(findings.map((f) => f.type).sort()).toEqual(['QUORUM_UNSATISFIED', 'SIGNER_ROTATED']);
    expect(notify).toHaveBeenCalledTimes(2);
    expect(notify).toHaveBeenCalledWith(
      'user-1',
      expect.objectContaining({ event: expect.stringMatching(/^SEP30_/), walletPublicKey: 'GWALLET' }),
      expect.any(String),
    );
  });

  it('emits a critical alert on recovery-signer transaction activity', async () => {
    const notify = vi.fn(async () => {});
    const monitor = new Sep30RecoveryMonitor(
      { fetchAccountSigners: async () => null, notify },
      {},
    );
    const finding = await monitor.checkTransaction(watch(), [SERVER_A]);
    expect(finding?.severity).toBe('CRITICAL');
    expect(notify).toHaveBeenCalledWith(
      'user-1',
      expect.objectContaining({ event: 'SEP30_RECOVERY_SIGNER_USED', severity: 'CRITICAL' }),
      expect.any(String),
    );
  });

  it('isolates failures per wallet in a pass', async () => {
    const notify = vi.fn(async () => {});
    const monitor = new Sep30RecoveryMonitor(
      {
        fetchAccountSigners: async (key) => {
          if (key === 'GBAD') throw new Error('horizon down');
          return [{ key: SERVER_A, weight: 1 }, { key: SERVER_B, weight: 1 }];
        },
        notify,
      },
      {
        sep30RecoveryWatch: {
          findMany: vi.fn(async () => [
            { ...watch(), id: 'bad', walletPublicKey: 'GBAD' },
            { ...watch(), id: 'good', walletPublicKey: 'GWALLET' },
          ]),
        },
      },
    );
    const findings = await monitor.runPass();
    expect(findings).toEqual([]);
    expect(evaluateSep30Watch(watch(), { onChainSigners: [{ key: SERVER_A, weight: 1 }, { key: SERVER_B, weight: 1 }] })).toEqual([]);
  });
});
