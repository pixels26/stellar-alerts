/**
 * SEP-0008 regulated asset approval tracker and compliance hold monitor (#1167).
 *
 * Discovers SEP-0008 regulated assets (`regulated = true`, `approval_server`)
 * from a verified SEP-0001 `stellar.toml`, recognizes the canonical 3-operation
 * atomic authorization pattern (`set_trust_line_flags` authorize -> `payment`
 * -> `set_trust_line_flags` deauthorize) on-chain, attributes the net economic
 * transfer, and probes approval-server availability.
 */
import {
  isSafeHomeDomain,
  parseStellarToml,
  type TomlTable,
  type TomlValue,
} from './sep1-crawler.service';

export interface Sep8RegulatedAsset {
  code: string;
  issuer: string;
  homeDomain: string;
  approvalServer: string;
  approvalCriteria: string | null;
  regulated: boolean;
}

export interface DiscoverSep8Deps {
  /** Issuer account's on-chain home_domain, or null. */
  getHomeDomain(issuer: string): Promise<string | null>;
  /** Raw stellar.toml text of a domain. Throws when unavailable. */
  fetchToml(domain: string): Promise<string>;
  now?: () => number;
}

export class Sep8DiscoveryError extends Error {
  constructor(
    message: string,
    readonly reason: 'NO_HOME_DOMAIN' | 'UNSAFE_HOME_DOMAIN' | 'TOML_UNAVAILABLE' | 'TOML_INVALID' | 'NOT_REGULATED',
  ) {
    super(message);
    this.name = 'Sep8DiscoveryError';
  }
}

function asString(value: TomlValue | undefined): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

function asTables(value: TomlValue | undefined): TomlTable[] {
  return Array.isArray(value)
    ? (value.filter((v) => typeof v === 'object' && v !== null && !Array.isArray(v)) as TomlTable[])
    : [];
}

/**
 * Validates an approval-server URL. Only https URLs on a safe public hostname
 * are accepted; this prevents SSRF probes against internal addresses.
 */
export function isSafeApprovalServerUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return false;
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' && !url.username && !url.password && isSafeHomeDomain(url.hostname);
  } catch {
    return false;
  }
}

/** Extracts regulated assets with approval servers from a parsed stellar.toml. */
export function extractSep8AssetsFromToml(toml: TomlTable, homeDomain: string): Sep8RegulatedAsset[] {
  const topLevelApproval = asString(toml.APPROVAL_SERVER) ?? asString(toml.approval_server);
  const result: Sep8RegulatedAsset[] = [];
  for (const currency of asTables(toml.CURRENCIES)) {
    const code = asString(currency.code);
    const issuer = asString(currency.issuer);
    if (!code || !issuer) continue;
    const regulated = currency.regulated === true;
    if (!regulated) continue;
    const approvalServer = asString(currency.approval_server) ?? topLevelApproval;
    if (!approvalServer || !isSafeApprovalServerUrl(approvalServer)) continue;
    result.push({
      code,
      issuer,
      homeDomain,
      approvalServer,
      approvalCriteria: asString(currency.approval_criteria),
      regulated: true,
    });
  }
  return result;
}

/** Discovers and verifies a SEP-0008 regulated asset for a (code, issuer) pair. */
export async function discoverSep8Asset(
  code: string,
  issuer: string,
  deps: DiscoverSep8Deps,
): Promise<Sep8RegulatedAsset> {
  let homeDomain: string | null;
  try {
    homeDomain = await deps.getHomeDomain(issuer);
  } catch {
    homeDomain = null;
  }
  if (!homeDomain) throw new Sep8DiscoveryError('Issuer has no home_domain', 'NO_HOME_DOMAIN');
  if (!isSafeHomeDomain(homeDomain)) {
    throw new Sep8DiscoveryError('Issuer home_domain is unsafe', 'UNSAFE_HOME_DOMAIN');
  }

  let source: string;
  try {
    source = await deps.fetchToml(homeDomain);
  } catch {
    throw new Sep8DiscoveryError('stellar.toml is unavailable', 'TOML_UNAVAILABLE');
  }

  let toml: TomlTable;
  try {
    toml = parseStellarToml(source);
  } catch {
    throw new Sep8DiscoveryError('stellar.toml is invalid', 'TOML_INVALID');
  }

  const assets = extractSep8AssetsFromToml(toml, homeDomain);
  const match = assets.find((a) => a.code === code && a.issuer === issuer);
  if (!match) {
    throw new Sep8DiscoveryError('Asset is not a regulated SEP-0008 asset on this domain', 'NOT_REGULATED');
  }
  return match;
}

// ── On-chain atomic pattern recognition ──────────────────────────────────────

export interface Sep8Operation {
  type: string;
  source?: string;
  trustor?: string;
  asset?: { code: string; issuer?: string };
  asset_code?: string;
  asset_issuer?: string;
  /** Bitmask or flag-name array depending on Horizon version. */
  set_flags?: number | string[];
  clear_flags?: number | string[];
  from?: string;
  to?: string;
  amount?: string;
  destination?: string;
  starting_balance?: string;
}

const TRUSTLINE_AUTHORIZED_BIT = 1;

function assetOf(op: Sep8Operation): { code: string; issuer?: string } {
  if (op.asset) return op.asset;
  return { code: op.asset_code ?? '', issuer: op.asset_issuer };
}

function flagsIncludeAuthorized(flags: number | string[] | undefined): boolean {
  if (flags === undefined) return false;
  if (Array.isArray(flags)) return flags.some((f) => f.toLowerCase() === 'authorized');
  return (Math.trunc(flags) & TRUSTLINE_AUTHORIZED_BIT) !== 0;
}

export interface Sep8AtomicPatternMatch {
  pattern: 'SEP8_AUTHORIZE_TRANSFER_DEAUTHORIZE';
  asset: { code: string; issuer?: string };
  trustor: string;
  source: string | null;
  transfer: { from: string; to: string; amount: string; destination: string } | null;
  operationCount: 3;
}

/**
 * Recognizes the canonical SEP-0008 3-operation atomic authorize-transfer-
 * deauthorize sequence:
 *   1. set_trust_line_flags sets AUTHORIZED for the trustor/asset
 *   2. payment moves the same asset from the trustor to a destination
 *   3. set_trust_line_flags clears AUTHORIZED for the same trustor/asset
 * Returns null for anything that does not match exactly.
 */
export function detectSep8AtomicPattern(operations: Sep8Operation[]): Sep8AtomicPatternMatch | null {
  if (!Array.isArray(operations) || operations.length !== 3) return null;
  const [authorize, transfer, deauthorize] = operations;

  if (authorize.type !== 'set_trust_line_flags' || deauthorize.type !== 'set_trust_line_flags') return null;
  if (!authorize.trustor || authorize.trustor !== deauthorize.trustor) return null;
  if (!flagsIncludeAuthorized(authorize.set_flags)) return null;
  if (!flagsIncludeAuthorized(deauthorize.clear_flags)) return null;

  const asset = assetOf(authorize);
  const otherAsset = assetOf(deauthorize);
  if (!asset.code || asset.code !== otherAsset.code || (asset.issuer ?? null) !== (otherAsset.issuer ?? null)) {
    return null;
  }
  if (transfer.type !== 'payment') return null;

  const transferAsset = assetOf(transfer);
  if (transferAsset.code && transferAsset.code !== asset.code) return null;
  if (transferAsset.issuer && asset.issuer && transferAsset.issuer !== asset.issuer) return null;

  const from = transfer.source ?? transfer.from ?? '';
  const to = transfer.destination ?? transfer.to ?? '';
  if (from && from !== authorize.trustor) return null;

  return {
    pattern: 'SEP8_AUTHORIZE_TRANSFER_DEAUTHORIZE',
    asset,
    trustor: authorize.trustor,
    source: authorize.source ?? null,
    transfer: {
      from,
      to,
      amount: transfer.amount ?? '0',
      destination: to,
    },
    operationCount: 3,
  };
}

// ── Approval server availability probe ───────────────────────────────────────

export interface ApprovalProbeResult {
  url: string;
  reachable: boolean;
  status: number | null;
  latencyMs: number;
  compliant: boolean;
  error?: string;
}

export interface ApprovalProbeOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  /** Network transport check; isolated for tests. */
  fetch?: typeof fetch;
}

/**
 * Probes a SEP-0008 approval server with an empty POST to its approval
 * endpoint. Any HTTP response below 500 counts as reachable; 2xx is compliant.
 * Network errors and 5xx responses are flagged as approval-endpoint downtime.
 */
export async function probeApprovalServer(
  approvalServer: string,
  options: ApprovalProbeOptions = {},
): Promise<ApprovalProbeResult> {
  if (!isSafeApprovalServerUrl(approvalServer)) {
    return {
      url: approvalServer,
      reachable: false,
      status: null,
      latencyMs: 0,
      compliant: false,
      error: 'UNSAFE_APPROVAL_SERVER_URL',
    };
  }
  const fetchImpl = options.fetch ?? options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(approvalServer, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: '{}',
      signal: controller.signal,
      redirect: 'error',
    });
    const latencyMs = Date.now() - started;
    const reachable = response.status < 500;
    return {
      url: approvalServer,
      reachable,
      status: response.status,
      latencyMs,
      compliant: response.ok,
      ...(reachable ? {} : { error: `Approval server returned HTTP ${response.status}` }),
    };
  } catch (error) {
    return {
      url: approvalServer,
      reachable: false,
      status: null,
      latencyMs: Date.now() - started,
      compliant: false,
      error: error instanceof Error ? error.message : String(error),
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface Sep8Alert {
  event: 'SEP8_APPROVAL_DOWNTIME' | 'SEP8_COMPLIANCE_HOLD' | 'SEP8_APPROVAL_REJECTED';
  severity: 'HIGH' | 'MEDIUM';
  message: string;
  details: Record<string, unknown>;
}

/** Maps an approval outcome or probe failure to an operator alert. */
export function evaluateApprovalOutcome(
  asset: Pick<Sep8RegulatedAsset, 'code' | 'issuer' | 'approvalServer'>,
  outcome: { action?: string; status?: string; revisedFee?: string } | ApprovalProbeResult,
): Sep8Alert | null {
  if ('reachable' in outcome) {
    if (!outcome.reachable) {
      return {
        event: 'SEP8_APPROVAL_DOWNTIME',
        severity: 'HIGH',
        message: `SEP-8 approval server for ${asset.code} is unreachable`,
        details: { ...outcome, asset },
      };
    }
    return null;
  }
  const action = (outcome.action ?? outcome.status ?? '').toLowerCase();
  if (action === 'rejected') {
    return {
      event: 'SEP8_APPROVAL_REJECTED',
      severity: 'HIGH',
      message: `SEP-8 approval rejected for ${asset.code}`,
      details: { ...outcome, asset },
    };
  }
  if (action === 'action_required' || action === 'pending') {
    return {
      event: 'SEP8_COMPLIANCE_HOLD',
      severity: 'MEDIUM',
      message: `SEP-8 approval requires further action for ${asset.code}`,
      details: { ...outcome, asset },
    };
  }
  return null;
}

/** Result of inspecting one ledger transaction envelope's operations. */
export interface Sep8TransactionInspection {
  matched: boolean;
  regulatedAsset: { code: string; issuer?: string };
  match: Sep8AtomicPatternMatch | null;
}

export function inspectSep8Transaction(
  operations: Sep8Operation[],
  assets: Array<{ code: string; issuer: string }>,
): Sep8TransactionInspection | null {
  const match = detectSep8AtomicPattern(operations);
  if (!match) return null;
  const regulated = assets.find(
    (a) => a.code === match.asset.code && (match.asset.issuer ? a.issuer === match.asset.issuer : true),
  );
  if (!regulated) return null;
  return {
    matched: true,
    regulatedAsset: { code: regulated.code, issuer: regulated.issuer },
    match,
  };
}
