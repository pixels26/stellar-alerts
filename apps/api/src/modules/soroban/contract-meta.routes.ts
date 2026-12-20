import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { authenticateHook } from '../../middleware/auth.middleware';
import {
  ContractMetaExtractor,
  createPrismaProvenanceStore,
  type WasmFetcher,
} from './contract-meta-extractor';
import { prisma } from '../../lib/prisma';

const CONTRACT_ID_PATTERN = /^C[A-Z2-7]{55}$/;

export interface ContractMetaRoutesOptions {
  /** Injectable WASM fetcher for tests. */
  fetchWasm?: WasmFetcher;
  extractor?: ContractMetaExtractor;
  skipAuth?: boolean;
}

export async function contractMetaRoutes(app: FastifyInstance, options: ContractMetaRoutesOptions = {}) {
  const extractor =
    options.extractor ??
    new ContractMetaExtractor(
      options.fetchWasm,
      options.fetchWasm ? null : createPrismaProvenanceStore(prisma as any),
    );
  if (!options.skipAuth) app.addHook('preHandler', authenticateHook);

  /**
   * GET /api/v1/soroban/contracts/:contractId/provenance — SEP-0046 build
   * provenance (SDK versions, source repo, commit) keyed by immutable WASM hash.
   */
  app.get(
    '/api/v1/soroban/contracts/:contractId/provenance',
    { config: { rateLimit: { max: 60, timeWindow: '1 minute' } } },
    async (request: FastifyRequest, reply: FastifyReply) => {
      const { contractId } = request.params as { contractId: string };
      if (!CONTRACT_ID_PATTERN.test(contractId)) {
        return reply.status(400).send({ error: 'Invalid Stellar contract ID format' });
      }
      let provenance;
      try {
        provenance = await extractor.extract(contractId);
      } catch (error) {
        request.log.warn(
          { err: error instanceof Error ? error.message : String(error), contractId },
          'Contract provenance extraction failed',
        );
        return reply.status(502).send({ error: 'PROVENANCE_UNAVAILABLE' });
      }
      if (!provenance) {
        return reply.status(404).send({ error: 'CONTRACT_WASM_NOT_FOUND' });
      }
      return reply.send(provenance);
    },
  );
}
