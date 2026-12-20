/**
 * SEP-0046 contractmetav0 provenance extractor (#1162).
 *
 * Soroban compilers embed a `contractmetav0` custom WASM section holding a
 * sequence of `SCMetaEntry` XDR values (`ScMetaV0 { key, val }`). This module
 * scans WASM custom sections, decodes those entries without depending on a
 * generated XDR binding, extracts the standard SEP-0046 keys and flags
 * deprecated or vulnerable Soroban SDK builds.
 */
import { createHash } from 'crypto';
import { isSafeHomeDomain } from '../stellar/sep1-crawler.service';

export const CONTRACT_META_SECTION = 'contractmetav0';

export const STANDARD_META_KEYS = ['rsver', 'rssdkver', 'source_repo', 'commit', 'home_domain'] as const;

export interface WasmCustomSection {
  name: string;
  data: Buffer;
}

export interface ScMetaEntry {
  key: string;
  value: string;
}

export class ContractMetaParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ContractMetaParseError';
  }
}

function readLeb128(buf: Buffer, offset: number): { value: number; offset: number } {
  let value = 0;
  let shift = 0;
  while (offset < buf.length && shift < 35) {
    const byte = buf[offset++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value: value >>> 0, offset };
}

/** Scans a WASM binary and returns its custom sections (section id 0). */
export function extractWasmCustomSections(wasm: Uint8Array | Buffer): WasmCustomSection[] {
  const buf = Buffer.isBuffer(wasm) ? wasm : Buffer.from(wasm);
  if (buf.length < 8 || buf.subarray(0, 4).toString('hex') !== '0061736d') return [];

  const sections: WasmCustomSection[] = [];
  let offset = 8;
  while (offset < buf.length) {
    const sectionId = buf[offset++];
    const size = readLeb128(buf, offset);
    offset = size.offset;
    const end = offset + size.value;
    if (end > buf.length) break;

    if (sectionId === 0) {
      let pos = offset;
      const nameLen = readLeb128(buf, pos);
      pos = nameLen.offset;
      const name = buf.subarray(pos, pos + nameLen.value).toString('utf8');
      pos += nameLen.value;
      if (pos <= end) sections.push({ name, data: buf.subarray(pos, end) });
    }
    offset = end;
  }
  return sections;
}

function readXdrString(data: Buffer, offset: number, field: string): { value: string; offset: number } {
  if (offset + 4 > data.length) throw new ContractMetaParseError(`Truncated XDR ${field} length`);
  const length = data.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + length;
  const paddedEnd = start + Math.ceil(length / 4) * 4;
  if (length > 16 * 1024 || paddedEnd > data.length) {
    throw new ContractMetaParseError(`Invalid XDR ${field} length ${length}`);
  }
  return { value: data.subarray(start, end).toString('utf8'), offset: paddedEnd };
}

/**
 * Decodes the concatenated SCMetaEntry XDR values in a `contractmetav0`
 * section. Only the `SC_META_V0` union arm (discriminant 0) exists today; any
 * other discriminant stops parsing to avoid misreading later bytes.
 */
export function decodeScMetaEntries(data: Buffer): ScMetaEntry[] {
  const entries: ScMetaEntry[] = [];
  let offset = 0;
  while (offset < data.length) {
    if (offset + 4 > data.length) {
      if (data.subarray(offset).every((b) => b === 0)) break;
      throw new ContractMetaParseError('Truncated SCMetaEntry discriminant');
    }
    const discriminant = data.readUInt32BE(offset);
    if (discriminant !== 0) {
      if (entries.length === 0 && discriminant === 0) break;
      throw new ContractMetaParseError(`Unsupported SCMetaEntry discriminant ${discriminant}`);
    }
    offset += 4;
    const key = readXdrString(data, offset, 'key');
    offset = key.offset;
    const value = readXdrString(data, offset, 'value');
    offset = value.offset;
    entries.push({ key: key.value, value: value.value });
  }
  return entries;
}

/** Extracts and decodes SCMetaEntry pairs from a WASM binary, or null if absent. */
export function extractContractMeta(wasm: Uint8Array | Buffer): ScMetaEntry[] | null {
  const section = extractWasmCustomSections(wasm).find((s) => s.name === CONTRACT_META_SECTION);
  if (!section) return null;
  return decodeScMetaEntries(section.data);
}

export function sha256Hex(data: Uint8Array | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Validates a source repository URL. Only absolute https URLs without
 * credentials are accepted; other schemes (javascript:, file:, git+ssh) are
 * rejected so the value is safe to expose in API responses and alert links.
 */
export function sanitizeSourceRepoUrl(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const url = new URL(raw.trim());
    if (url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    if (!isSafeHomeDomain(url.hostname)) return null;
    return url.toString();
  } catch {
    return null;
  }
}

export function sanitizeHomeDomain(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  return isSafeHomeDomain(trimmed) ? trimmed : null;
}

export interface SdkRiskAssessment {
  deprecated: boolean;
  vulnerable: boolean;
  reasons: string[];
}

/** Minimum Soroban SDK major version treated as supported. */
export const MIN_SUPPORTED_SDK_MAJOR = 22;
/** Known vulnerable Soroban SDK releases (exact version prefixes). */
export const VULNERABLE_SDK_VERSIONS = ['21.0.0', '21.1.0', '22.0.0', '22.0.1', '22.1.0'];

/** Parses the leading semantic version from strings like `23.0.1#abc123`. */
export function parseSdkVersion(raw: string | undefined): string | null {
  if (!raw) return null;
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(raw.trim());
  return match ? `${match[1]}.${match[2]}.${match[3]}` : null;
}

export function assessSdkBuild(rssdkver: string | undefined): SdkRiskAssessment {
  const reasons: string[] = [];
  const version = parseSdkVersion(rssdkver);
  if (!version) {
    return { deprecated: false, vulnerable: false, reasons: ['rssdkver missing or unparseable'] };
  }
  const major = Number(version.split('.')[0]);
  const deprecated = major < MIN_SUPPORTED_SDK_MAJOR;
  const vulnerable = VULNERABLE_SDK_VERSIONS.includes(version);
  if (deprecated) reasons.push(`Soroban SDK ${version} is older than supported major ${MIN_SUPPORTED_SDK_MAJOR}`);
  if (vulnerable) reasons.push(`Soroban SDK ${version} has known vulnerabilities`);
  return { deprecated, vulnerable, reasons };
}

export interface ContractProvenance {
  contractId?: string;
  wasmHash: string;
  entries: Record<string, string>;
  standard: {
    rsver: string | null;
    rssdkver: string | null;
    sourceRepo: string | null;
    commit: string | null;
    homeDomain: string | null;
  };
  sdk: SdkRiskAssessment;
  flagged: boolean;
  commitUrl: string | null;
}

function isCommitHash(value: string): boolean {
  return /^[0-9a-f]{7,64}$/i.test(value.trim());
}

export function buildProvenance(entries: ScMetaEntry[], wasmHash: string, contractId?: string): ContractProvenance {
  const map: Record<string, string> = {};
  for (const entry of entries) map[entry.key] = entry.value;

  const sourceRepo = sanitizeSourceRepoUrl(map.source_repo);
  const commitRaw = map.commit?.trim() ?? null;
  const commit = commitRaw && isCommitHash(commitRaw) ? commitRaw : null;
  const homeDomain = sanitizeHomeDomain(map.home_domain);
  const sdk = assessSdkBuild(map.rssdkver);

  let commitUrl: string | null = null;
  if (sourceRepo && commit) {
    commitUrl = `${sourceRepo.replace(/\.git$/, '').replace(/\/$/, '')}/commit/${commit}`;
  }

  const hasInvalidUrl =
    (map.source_repo !== undefined && sourceRepo === null) ||
    (map.home_domain !== undefined && homeDomain === null);
  const flagged = sdk.deprecated || sdk.vulnerable || hasInvalidUrl || sdk.reasons.some((r) => r.includes('missing'));

  return {
    contractId,
    wasmHash,
    entries: map,
    standard: {
      rsver: map.rsver ?? null,
      rssdkver: map.rssdkver ?? null,
      sourceRepo,
      commit,
      homeDomain,
    },
    sdk,
    flagged,
    commitUrl,
  };
}

export type WasmFetcher = (contractId: string) => Promise<Uint8Array | Buffer | null>;

export interface ProvenanceStore {
  getByWasmHash(wasmHash: string): Promise<ContractProvenance | null>;
  save(provenance: ContractProvenance): Promise<void>;
}

/** Default WASM fetcher backed by Soroban RPC's contract code lookup. */
export async function fetchContractWasm(contractId: string): Promise<Uint8Array | Buffer | null> {
  try {
    const { getSorobanRpcClient } = await import('./soroban-rpc.adapter');
    const server = (await getSorobanRpcClient()) as unknown as {
      getContractWasmByContractId?: (id: string) => Promise<Buffer | Uint8Array>;
    };
    if (typeof server.getContractWasmByContractId !== 'function') return null;
    const wasm = await server.getContractWasmByContractId(contractId);
    return wasm ?? null;
  } catch {
    return null;
  }
}

/**
 * Extracts SEP-0046 provenance for a deployed contract, caching by the
 * immutable WASM hash so a redeployed contract never returns stale metadata.
 */
export class ContractMetaExtractor {
  constructor(
    private readonly fetchWasm: WasmFetcher = fetchContractWasm,
    private readonly store: ProvenanceStore | null = null,
  ) {}

  async extract(contractId: string): Promise<ContractProvenance | null> {
    const wasm = await this.fetchWasm(contractId);
    if (!wasm) return null;
    const wasmHash = sha256Hex(wasm);

    if (this.store) {
      const cached = await this.store.getByWasmHash(wasmHash);
      if (cached) return { ...cached, contractId };
    }

    const entries = extractContractMeta(wasm);
    if (entries === null) {
      const empty = buildProvenance([], wasmHash, contractId);
      if (this.store) await this.store.save(empty);
      return empty;
    }
    const provenance = buildProvenance(entries, wasmHash, contractId);
    if (this.store) await this.store.save(provenance);
    return provenance;
  }
}

/** Prisma-backed provenance cache keyed by immutable WASM hash. */
export function createPrismaProvenanceStore(db: any): ProvenanceStore {
  return {
    async getByWasmHash(wasmHash: string): Promise<ContractProvenance | null> {
      const row = await db.contractMetaProvenance.findUnique({ where: { wasmHash } });
      if (!row) return null;
      return row.provenance as ContractProvenance;
    },
    async save(provenance: ContractProvenance): Promise<void> {
      await db.contractMetaProvenance.upsert({
        where: { wasmHash: provenance.wasmHash },
        create: {
          contractId: provenance.contractId ?? '',
          wasmHash: provenance.wasmHash,
          entries: provenance.entries,
          provenance: provenance as any,
          flagged: provenance.flagged,
        },
        update: {
          contractId: provenance.contractId ?? '',
          provenance: provenance as any,
          flagged: provenance.flagged,
        },
      });
    },
  };
}
