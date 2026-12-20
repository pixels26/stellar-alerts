import { describe, expect, it, vi } from 'vitest';
import {
  ContractMetaExtractor,
  ContractMetaParseError,
  assessSdkBuild,
  buildProvenance,
  decodeScMetaEntries,
  extractContractMeta,
  extractWasmCustomSections,
  sanitizeHomeDomain,
  sanitizeSourceRepoUrl,
  type ProvenanceStore,
} from '../contract-meta-extractor';

function xdrString(value: string): Buffer {
  const bytes = Buffer.from(value, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length);
  const pad = Buffer.alloc((4 - (bytes.length % 4)) % 4);
  return Buffer.concat([len, bytes, pad]);
}

function metaEntry(key: string, value: string): Buffer {
  const disc = Buffer.alloc(4);
  disc.writeUInt32BE(0);
  return Buffer.concat([disc, xdrString(key), xdrString(value)]);
}

function leb(n: number): Buffer {
  const out: number[] = [];
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n > 0) byte |= 0x80;
    out.push(byte);
  } while (n > 0);
  return Buffer.from(out);
}

function buildWasm(entries: Array<[string, string]>): Buffer {
  const name = Buffer.from('contractmetav0');
  const payload = Buffer.concat(entries.map(([k, v]) => metaEntry(k, v)));
  const body = Buffer.concat([leb(name.length), name, payload]);
  return Buffer.concat([
    Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
    Buffer.from([0]),
    leb(body.length),
    body,
  ]);
}

const FULL_WASM = buildWasm([
  ['rsver', '1.80.0'],
  ['rssdkver', '21.0.0#abc'],
  ['source_repo', 'https://github.com/example/escrow.git'],
  ['commit', 'deadbeef1234'],
  ['home_domain', 'example.org'],
]);

describe('WASM contractmetav0 scanner + SCMetaEntry decoder', () => {
  it('finds the contractmetav0 custom section and decodes key/value pairs', () => {
    const sections = extractWasmCustomSections(FULL_WASM);
    expect(sections).toHaveLength(1);
    expect(sections[0].name).toBe('contractmetav0');

    const entries = extractContractMeta(FULL_WASM);
    expect(entries).toEqual([
      { key: 'rsver', value: '1.80.0' },
      { key: 'rssdkver', value: '21.0.0#abc' },
      { key: 'source_repo', value: 'https://github.com/example/escrow.git' },
      { key: 'commit', value: 'deadbeef1234' },
      { key: 'home_domain', value: 'example.org' },
    ]);
  });

  it('returns null when no custom section is present and [] for an invalid WASM header', () => {
    expect(extractContractMeta(Buffer.from('0061736d01000000', 'hex'))).toBeNull();
    expect(extractWasmCustomSections(Buffer.from('not wasm'))).toEqual([]);
  });

  it('rejects truncated or non-ScMetaV0 payloads', () => {
    expect(() => decodeScMetaEntries(Buffer.from([0, 0, 0, 0, 0, 0, 0, 10]))).toThrow(ContractMetaParseError);
    const unsupported = Buffer.alloc(4);
    unsupported.writeUInt32BE(7);
    expect(() => decodeScMetaEntries(unsupported)).toThrow(ContractMetaParseError);
  });
});

describe('provenance extraction and SDK flagging', () => {
  it('builds provenance with a commit link from standard SEP-0046 keys', () => {
    const entries = extractContractMeta(FULL_WASM)!;
    const provenance = buildProvenance(entries, 'hash-1', 'CABC');
    expect(provenance.standard).toEqual({
      rsver: '1.80.0',
      rssdkver: '21.0.0#abc',
      sourceRepo: 'https://github.com/example/escrow.git',
      commit: 'deadbeef1234',
      homeDomain: 'example.org',
    });
    expect(provenance.commitUrl).toBe('https://github.com/example/escrow/commit/deadbeef1234');
    expect(provenance.sdk).toMatchObject({ deprecated: true, vulnerable: true });
    expect(provenance.flagged).toBe(true);
  });

  it('does not flag a current, non-vulnerable SDK build', () => {
    const provenance = buildProvenance(
      [
        { key: 'rssdkver', value: '23.1.0#abc' },
        { key: 'source_repo', value: 'https://github.com/example/escrow' },
        { key: 'commit', value: 'abc1234' },
      ],
      'hash-2',
    );
    expect(provenance.sdk).toMatchObject({ deprecated: false, vulnerable: false });
    expect(provenance.flagged).toBe(false);
  });

  it('rejects unsafe repository URLs and home domains', () => {
    expect(sanitizeSourceRepoUrl('http://github.com/x')).toBeNull();
    expect(sanitizeSourceRepoUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeSourceRepoUrl('https://user:pass@github.com/x')).toBeNull();
    expect(sanitizeSourceRepoUrl('https://127.0.0.1/repo')).toBeNull();
    expect(sanitizeSourceRepoUrl('https://github.com/example/repo')).toBe('https://github.com/example/repo');
    expect(sanitizeHomeDomain('example.org')).toBe('example.org');
    expect(sanitizeHomeDomain('localhost')).toBeNull();
  });

  it('flags malformed or missing SDK versions', () => {
    expect(assessSdkBuild(undefined).reasons).toContain('rssdkver missing or unparseable');
    expect(assessSdkBuild('19.9.0').deprecated).toBe(true);
    expect(assessSdkBuild('22.0.1').vulnerable).toBe(true);
  });
});

describe('ContractMetaExtractor caching', () => {
  it('caches results by immutable WASM hash', async () => {
    const store: ProvenanceStore = {
      getByWasmHash: vi.fn(async () => null),
      save: vi.fn(async () => {}),
    };
    const fetchWasm = vi.fn(async () => FULL_WASM);
    const extractor = new ContractMetaExtractor(fetchWasm, store);

    const first = await extractor.extract('CABC');
    expect(first?.contractId).toBe('CABC');
    expect(store.save).toHaveBeenCalledTimes(1);

    // Second call with same WASM hash returns the stored object.
    const cached = { ...first! };
    (store.getByWasmHash as any).mockResolvedValueOnce(cached);
    const second = await extractor.extract('CABC');
    expect(second?.wasmHash).toBe(first?.wasmHash);
    expect(store.save).toHaveBeenCalledTimes(1);
  });

  it('returns null when the contract WASM cannot be fetched', async () => {
    const extractor = new ContractMetaExtractor(async () => null);
    expect(await extractor.extract('CABC')).toBeNull();
  });
});
