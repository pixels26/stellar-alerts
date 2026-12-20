import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { authenticateHook } from '../../middleware/auth.middleware';
import {
  Sep8DiscoveryError,
  detectSep8AtomicPattern,
  discoverSep8Asset,
  evaluateApprovalOutcome,
  isSafeApprovalServerUrl,
  probeApprovalServer,
  type ApprovalProbeResult,
  type DiscoverSep8Deps,
  type Sep8Operation,
} from './sep8-monitor.service';

const discoverBodySchema = z.object({
  code: z.string().min(1).max(12),
  issuer: z.string().min(1).max(56),
});

const analyzeBodySchema = z.object({
  operations: z.array(z.record(z.string(), z.unknown())).min(1).max(100),
});

const probeBodySchema = z.object({
  approvalServer: z.string().min(1).max(2048),
});

export interface Sep8RoutesOptions {
  deps?: DiscoverSep8Deps;
  probe?: (url: string) => Promise<ApprovalProbeResult>;
  skipAuth?: boolean;
}

export async function sep8MonitorRoutes(app: FastifyInstance, options: Sep8RoutesOptions = {}) {
  if (!options.skipAuth) app.addHook('preHandler', authenticateHook);
  const probe = options.probe ?? ((url: string) => probeApprovalServer(url));

  app.post('/api/v1/stellar/sep8/discover', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = discoverBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    if (!options.deps) {
      return reply.status(503).send({ error: 'SEP8_LOOKUP_NOT_CONFIGURED' });
    }
    try {
      const asset = await discoverSep8Asset(parsed.data.code, parsed.data.issuer, options.deps);
      return reply.send(asset);
    } catch (error) {
      if (error instanceof Sep8DiscoveryError) {
        return reply.status(422).send({ error: error.reason, message: error.message });
      }
      throw error;
    }
  });

  app.post('/api/v1/stellar/sep8/transactions/analyze', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = analyzeBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    const match = detectSep8AtomicPattern(parsed.data.operations as unknown as Sep8Operation[]);
    return reply.send({ matched: match !== null, match });
  });

  app.post('/api/v1/stellar/sep8/approval-server/probe', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = probeBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    if (!isSafeApprovalServerUrl(parsed.data.approvalServer)) {
      return reply.status(400).send({ error: 'UNSAFE_APPROVAL_SERVER_URL' });
    }
    const result = await probe(parsed.data.approvalServer);
    const alert = evaluateApprovalOutcome(
      { code: 'UNKNOWN', issuer: '', approvalServer: parsed.data.approvalServer },
      result,
    );
    return reply.send({ ...result, alert });
  });
}
