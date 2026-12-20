import { describe, expect, it, vi } from 'vitest';
import {
  Sep8DiscoveryError,
  detectSep8AtomicPattern,
  discoverSep8Asset,
  evaluateApprovalOutcome,
  extractSep8AssetsFromToml,
  inspectSep8Transaction,
  isSafeApprovalServerUrl,
  probeApprovalServer,
  type Sep8Operation,
} from '../sep8-monitor.service';
import { parseStellarToml } from '../sep1-crawler.service';

const ISSUER = 'GISSUER';
const TOML = `
[[CURRENCIES]]
code="USDC"
issuer="${ISSUER}"
regulated=true
approval_server="https://approval.example.com/tx-approve"
approval_criteria="accredited investor"

[[CURRENCIES]]
code="XLM"
issuer="${ISSUER}"

[[CURRENCIES]]
code="BAD"
issuer="${ISSUER}"
regulated=true
approval_server="http://localhost:8080/approve"
`;

const OPERATIONS: Sep8Operation[] = [
  {
    type: 'set_trust_line_flags',
    source: 'GISSUER',
    trustor: 'GTRUSTOR',
    asset: { code: 'USDC', issuer: ISSUER },
    set_flags: 1,
  },
  {
    type: 'payment',
    source: 'GTRUSTOR',
    asset: { code: 'USDC', issuer: ISSUER },
    amount: '250.0000000',
    destination: 'GRECEIVER',
  },
  {
    type: 'set_trust_line_flags',
    source: 'GISSUER',
    trustor: 'GTRUSTOR',
    asset: { code: 'USDC', issuer: ISSUER },
    clear_flags: 1,
  },
];

describe('SEP-0008 TOML approval server extractor', () => {
  it('extracts regulated assets with safe approval servers', () => {
    const assets = extractSep8AssetsFromToml(parseStellarToml(TOML), 'example.com');
    expect(assets).toEqual([
      {
        code: 'USDC',
        issuer: ISSUER,
        homeDomain: 'example.com',
        approvalServer: 'https://approval.example.com/tx-approve',
        approvalCriteria: 'accredited investor',
        regulated: true,
      },
    ]);
  });

  it('falls back to top-level APPROVAL_SERVER', () => {
    const toml = parseStellarToml(`
      APPROVAL_SERVER="https://approval.example.com/api"
      [[CURRENCIES]]
      code="SEC"
      issuer="${ISSUER}"
      regulated=true
    `);
    expect(extractSep8AssetsFromToml(toml, 'example.com')[0].approvalServer).toBe(
      'https://approval.example.com/api',
    );
  });

  it('rejects unsafe approval server URLs', () => {
    expect(isSafeApprovalServerUrl('https://approval.example.com/tx')).toBe(true);
    expect(isSafeApprovalServerUrl('http://approval.example.com/tx')).toBe(false);
    expect(isSafeApprovalServerUrl('https://169.254.169.254/latest')).toBe(false);
    expect(isSafeApprovalServerUrl('https://user:pass@approval.example.com')).toBe(false);
  });
});

describe('discoverSep8Asset', () => {
  const deps = {
    getHomeDomain: async () => 'example.com',
    fetchToml: async () => TOML,
  };

  it('verifies the issuer home_domain and returns the regulated asset', async () => {
    const asset = await discoverSep8Asset('USDC', ISSUER, deps);
    expect(asset).toMatchObject({ code: 'USDC', approvalServer: 'https://approval.example.com/tx-approve' });
  });

  it('rejects unregulated assets and spoofed issuers', async () => {
    await expect(discoverSep8Asset('XLM', ISSUER, deps)).rejects.toMatchObject({ reason: 'NOT_REGULATED' });
    await expect(
      discoverSep8Asset('USDC', ISSUER, { ...deps, getHomeDomain: async () => null }),
    ).rejects.toBeInstanceOf(Sep8DiscoveryError);
  });

  it('surfaces TOML failures', async () => {
    await expect(
      discoverSep8Asset('USDC', ISSUER, { ...deps, fetchToml: async () => { throw new Error('down'); } }),
    ).rejects.toMatchObject({ reason: 'TOML_UNAVAILABLE' });
  });
});

describe('SEP-0008 3-operation atomic pattern recognizer', () => {
  it('recognizes authorize -> payment -> deauthorize and attributes the transfer', () => {
    const match = detectSep8AtomicPattern(OPERATIONS);
    expect(match).toMatchObject({
      pattern: 'SEP8_AUTHORIZE_TRANSFER_DEAUTHORIZE',
      asset: { code: 'USDC', issuer: ISSUER },
      trustor: 'GTRUSTOR',
      operationCount: 3,
      transfer: { from: 'GTRUSTOR', to: 'GRECEIVER', amount: '250.0000000' },
    });
  });

  it('accepts Horizon flag-name arrays', () => {
    const ops = OPERATIONS.map((op) => ({ ...op })) as Sep8Operation[];
    ops[0].set_flags = ['authorized'];
    ops[2].clear_flags = ['authorized'];
    expect(detectSep8AtomicPattern(ops)).not.toBeNull();
  });

  it('rejects non-canonical sequences', () => {
    expect(detectSep8AtomicPattern(OPERATIONS.slice(0, 2))).toBeNull();
    expect(detectSep8AtomicPattern([OPERATIONS[1], OPERATIONS[0], OPERATIONS[2]])).toBeNull();
    const wrongClear = OPERATIONS.map((op) => ({ ...op })) as Sep8Operation[];
    wrongClear[2].clear_flags = 0;
    expect(detectSep8AtomicPattern(wrongClear)).toBeNull();
    const wrongAsset = OPERATIONS.map((op) => ({ ...op })) as Sep8Operation[];
    wrongAsset[1].asset = { code: 'OTHER', issuer: ISSUER };
    expect(detectSep8AtomicPattern(wrongAsset)).toBeNull();
  });

  it('attributes only transactions for a known regulated asset', () => {
    expect(inspectSep8Transaction(OPERATIONS, [{ code: 'USDC', issuer: ISSUER }])).toMatchObject({
      matched: true,
      regulatedAsset: { code: 'USDC', issuer: ISSUER },
    });
    expect(inspectSep8Transaction(OPERATIONS, [{ code: 'OTHER', issuer: ISSUER }])).toBeNull();
  });
});

describe('approval server availability probe and compliance alerts', () => {
  it('treats any non-5xx response as reachable and 2xx as compliant', async () => {
    const ok = await probeApprovalServer('https://approval.example.com/tx-approve', {
      fetchImpl: vi.fn(async () => new Response('{"status":"ok"}', { status: 200 })) as unknown as typeof fetch,
    });
    expect(ok).toMatchObject({ reachable: true, compliant: true, status: 200 });

    const badRequest = await probeApprovalServer('https://approval.example.com/tx-approve', {
      fetchImpl: vi.fn(async () => new Response('{}', { status: 400 })) as unknown as typeof fetch,
    });
    expect(badRequest).toMatchObject({ reachable: true, compliant: false });
  });

  it('flags 5xx and network errors as downtime', async () => {
    const down = await probeApprovalServer('https://approval.example.com/tx-approve', {
      fetchImpl: vi.fn(async () => new Response('oops', { status: 503 })) as unknown as typeof fetch,
    });
    expect(down.reachable).toBe(false);
    expect(evaluateApprovalOutcome({ code: 'USDC', issuer: ISSUER, approvalServer: down.url }, down)).toMatchObject({
      event: 'SEP8_APPROVAL_DOWNTIME',
      severity: 'HIGH',
    });

    const error = await probeApprovalServer('https://approval.example.com/tx-approve', {
      fetchImpl: vi.fn(async () => {
        throw new Error('ECONNREFUSED');
      }) as unknown as typeof fetch,
    });
    expect(error).toMatchObject({ reachable: false, compliant: false });
  });

  it('refuses to probe unsafe approval server URLs', async () => {
    const fetchImpl = vi.fn();
    const result = await probeApprovalServer('http://127.0.0.1:8080/approve', {
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(result.error).toBe('UNSAFE_APPROVAL_SERVER_URL');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('maps approval outcomes to compliance hold and rejection alerts', () => {
    const asset = { code: 'USDC', issuer: ISSUER, approvalServer: 'https://approval.example.com/tx' };
    expect(evaluateApprovalOutcome(asset, { status: 'action_required' })).toMatchObject({
      event: 'SEP8_COMPLIANCE_HOLD',
    });
    expect(evaluateApprovalOutcome(asset, { status: 'rejected' })).toMatchObject({
      event: 'SEP8_APPROVAL_REJECTED',
    });
    expect(evaluateApprovalOutcome(asset, { status: 'success' })).toBeNull();
  });
});
