/**
 * SEP-0030 multi-server account recovery signer monitor (#1169).
 *
 * Watches wallets protected by SEP-0030 recovery servers. For each wallet it:
 *   1. verifies the on-chain signer weights still satisfy the recovery quorum;
 *   2. detects recovery-server signer key rotation or deprecation and tells
 *      the wallet owner to update on-chain signers;
 *   3. raises a high-priority security alert whenever a transaction carries a
 *      signature from a registered recovery signer.
 */
import { stellar } from '../../lib/stellar';
import { deliverUserAlert, escapeTelegramHtml } from './alert-delivery';
import { prisma } from '../../lib/prisma';

export interface Sep30ServerSigner {
  serverId: string;
  publicKey: string;
  weight: number;
  /** False once the recovery server reports the key deprecated. */
  active?: boolean;
}

export interface Sep30WatchConfig {
  id: string;
  userId: string;
  walletPublicKey: string;
  /** Minimum combined weight of recovery servers required for recovery. */
  requiredWeight: number;
  /** Optional account threshold the recovery quorum must satisfy. */
  accountThreshold?: number | null;
  servers: Sep30ServerSigner[];
}

export interface AccountSigner {
  key: string;
  weight: number;
}

export interface QuorumEvaluation {
  satisfied: boolean;
  matchedSigners: string[];
  missingSigners: string[];
  totalWeight: number;
  requiredWeight: number;
  reasons: string[];
}

/**
 * Checks that the on-chain account signers still carry enough weight from the
 * configured SEP-0030 recovery servers to satisfy recovery quorum thresholds.
 * Inactive (deprecated) server keys do not count toward the quorum.
 */
export function evaluateRecoveryQuorum(watch: Sep30WatchConfig, onChainSigners: AccountSigner[]): QuorumEvaluation {
  const byKey = new Map(onChainSigners.map((s) => [s.key, Number(s.weight)]));
  const matched: string[] = [];
  const missing: string[] = [];
  let totalWeight = 0;

  for (const server of watch.servers) {
    if (server.active === false) continue;
    const weight = byKey.get(server.publicKey) ?? 0;
    if (weight > 0) {
      matched.push(server.publicKey);
      totalWeight += weight;
    } else {
      missing.push(server.publicKey);
    }
  }

  const reasons: string[] = [];
  const required = Math.max(watch.requiredWeight, watch.accountThreshold ?? 0);
  if (totalWeight < required) {
    reasons.push(`Recovery signer weight ${totalWeight} is below required threshold ${required}`);
  }
  if (missing.length > 0) {
    reasons.push(`${missing.length} recovery signer key(s) missing from on-chain signers`);
  }
  if (watch.servers.every((s) => s.active === false)) {
    reasons.push('All configured recovery server keys are inactive');
  }

  return {
    satisfied: totalWeight >= required && watch.servers.some((s) => s.active !== false) && missing.length === 0,
    matchedSigners: matched,
    missingSigners: missing,
    totalWeight,
    requiredWeight: required,
    reasons,
  };
}

export type Sep30FindingType =
  | 'QUORUM_UNSATISFIED'
  | 'SIGNER_ROTATED'
  | 'SIGNER_DEPRECATED'
  | 'RECOVERY_SIGNER_USED';

export interface Sep30Finding {
  type: Sep30FindingType;
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  walletPublicKey: string;
  message: string;
  details: Record<string, unknown>;
}

/** Compares configured server keys against the latest key set from each server. */
export function detectSignerDrift(
  watch: Sep30WatchConfig,
  latestServerKeys: Record<string, string | null>,
): Sep30Finding[] {
  const findings: Sep30Finding[] = [];
  for (const server of watch.servers) {
    if (!(server.serverId in latestServerKeys)) continue;
    const latest = latestServerKeys[server.serverId];
    if (latest === null) {
      if (server.active !== false) {
        findings.push({
          type: 'SIGNER_DEPRECATED',
          severity: 'HIGH',
          walletPublicKey: watch.walletPublicKey,
          message: `Recovery server ${server.serverId} deprecated signer ${server.publicKey}`,
          details: { serverId: server.serverId, publicKey: server.publicKey },
        });
      }
      continue;
    }
    if (latest !== server.publicKey) {
      findings.push({
        type: 'SIGNER_ROTATED',
        severity: 'HIGH',
        walletPublicKey: watch.walletPublicKey,
        message: `Recovery server ${server.serverId} rotated its signer from ${server.publicKey} to ${latest}`,
        details: { serverId: server.serverId, previousPublicKey: server.publicKey, newPublicKey: latest },
      });
    }
  }
  return findings;
}

/**
 * Returns a CRITICAL finding when any transaction signature belongs to a
 * registered (active or inactive) SEP-0030 recovery signer.
 */
export function detectRecoverySignatureUse(
  watch: Sep30WatchConfig,
  transactionSigners: string[],
): Sep30Finding | null {
  const registered = new Set(watch.servers.map((s) => s.publicKey));
  const used = transactionSigners.filter((key) => registered.has(key));
  if (used.length === 0) return null;
  return {
    type: 'RECOVERY_SIGNER_USED',
    severity: 'CRITICAL',
    walletPublicKey: watch.walletPublicKey,
    message: `Transaction signed by SEP-0030 recovery signer ${used.join(', ')}`,
    details: { signers: used },
  };
}

/** Convenience: full evaluation for one wallet. */
export function evaluateSep30Watch(
  watch: Sep30WatchConfig,
  input: { onChainSigners: AccountSigner[]; latestServerKeys?: Record<string, string | null> },
): Sep30Finding[] {
  const findings: Sep30Finding[] = [];
  const quorum = evaluateRecoveryQuorum(watch, input.onChainSigners);
  if (!quorum.satisfied) {
    findings.push({
      type: 'QUORUM_UNSATISFIED',
      severity: 'HIGH',
      walletPublicKey: watch.walletPublicKey,
      message: `Recovery quorum not satisfied: ${quorum.reasons.join('; ')}`,
      details: { ...quorum },
    });
  }
  if (input.latestServerKeys) {
    findings.push(...detectSignerDrift(watch, input.latestServerKeys));
  }
  return findings;
}

export interface Sep30MonitorDeps {
  fetchAccountSigners(publicKey: string): Promise<AccountSigner[] | null>;
  fetchServerSigner?(serverId: string): Promise<string | null>;
  notify(userId: string, payload: Record<string, unknown>, telegramHtml: string): Promise<unknown>;
}

export function createDefaultSep30Deps(): Sep30MonitorDeps {
  return {
    async fetchAccountSigners(publicKey: string) {
      const result = await stellar.getAccountSigners(publicKey);
      if (!result) return null;
      return result.signers.map((s: { key: string; weight: number }) => ({ key: s.key, weight: s.weight }));
    },
    notify: (userId, payload, telegramHtml) => deliverUserAlert(userId, payload, telegramHtml),
  };
}

export class Sep30RecoveryMonitor {
  constructor(
    private readonly deps: Sep30MonitorDeps = createDefaultSep30Deps(),
    private readonly db: any = prisma,
  ) {}

  /** Runs one check pass over all active registered watches. */
  async runPass(watches?: Sep30WatchConfig[]): Promise<Sep30Finding[]> {
    const rows =
      watches ??
      ((await this.db.sep30RecoveryWatch.findMany({ where: { isActive: true } })) as Array<Record<string, any>>);
    const allFindings: Sep30Finding[] = [];
    for (const row of rows) {
      const watch = this.normalizeWatch(row);
      try {
        const findings = await this.checkWatch(watch);
        allFindings.push(...findings);
      } catch {
        // A single wallet failure must not abort the rest of the pass.
      }
    }
    return allFindings;
  }

  async checkWatch(watch: Sep30WatchConfig): Promise<Sep30Finding[]> {
    const onChain = await this.deps.fetchAccountSigners(watch.walletPublicKey);
    if (!onChain) return [];
    const latestServerKeys: Record<string, string | null> = {};
    if (this.deps.fetchServerSigner) {
      for (const server of watch.servers) {
        try {
          latestServerKeys[server.serverId] = await this.deps.fetchServerSigner(server.serverId);
        } catch {
          // Server unreachable: do not treat as rotation.
        }
      }
    }
    const findings = evaluateSep30Watch(watch, { onChainSigners: onChain, latestServerKeys });
    for (const finding of findings) {
      await this.emit(watch, finding);
    }
    return findings;
  }

  async checkTransaction(watch: Sep30WatchConfig, transactionSigners: string[]): Promise<Sep30Finding | null> {
    const finding = detectRecoverySignatureUse(watch, transactionSigners);
    if (finding) await this.emit(watch, finding);
    return finding;
  }

  private async emit(watch: Sep30WatchConfig, finding: Sep30Finding): Promise<void> {
    const payload = {
      event: `SEP30_${finding.type}`,
      severity: finding.severity,
      walletPublicKey: watch.walletPublicKey,
      ...finding.details,
      message: finding.message,
    };
    const html = `<b>SEP-30 ${escapeTelegramHtml(finding.type)}</b>\n${escapeTelegramHtml(finding.message)}`;
    await this.deps.notify(watch.userId, payload, html);
  }

  private normalizeWatch(row: Record<string, any>): Sep30WatchConfig {
    return {
      id: row.id,
      userId: row.userId,
      walletPublicKey: row.walletPublicKey,
      requiredWeight: Number(row.requiredWeight),
      accountThreshold: row.accountThreshold ?? null,
      servers: (row.servers ?? []) as Sep30ServerSigner[],
    };
  }
}

export const sep30RecoveryMonitor = new Sep30RecoveryMonitor();
