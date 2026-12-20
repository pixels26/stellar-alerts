import { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { authenticateHook } from '../../middleware/auth.middleware';
import {
  MilestoneEscrowTracker,
  MilestoneStateError,
  milestoneEscrowTracker,
} from './milestone-tracker.service';

const amountString = z.string().regex(/^\d+(\.\d{1,7})?$/);

export const createProgramSchema = z.object({
  workspaceId: z.string().min(1),
  freelancerId: z.string().min(1),
  clientId: z.string().min(1).optional(),
  title: z.string().max(200).optional(),
  escrowContractId: z.string().min(1).optional(),
  claimableBalanceId: z.string().min(1).optional(),
  asset: z.string().min(1).max(20),
  milestones: z
    .array(z.object({ title: z.string().min(1).max(200), amount: amountString }))
    .min(1)
    .max(100),
});

export const releaseEventSchema = z.object({
  txHash: z.string().min(1).max(128),
  amount: amountString,
  trancheId: z.string().min(1).optional(),
  tranchePosition: z.number().int().min(0).optional(),
  ledgerSeq: z.number().int().min(0).optional(),
});

export const fundSchema = z.object({ txHash: z.string().min(1).max(128) });
export const disputeSchema = z.object({
  reason: z.string().min(1).max(500),
  trancheId: z.string().min(1).optional(),
});

export interface MilestoneRoutesOptions {
  tracker?: MilestoneEscrowTracker;
  skipAuth?: boolean;
}

export async function milestoneTrackerRoutes(app: FastifyInstance, options: MilestoneRoutesOptions = {}) {
  const tracker = options.tracker ?? milestoneEscrowTracker;
  if (!options.skipAuth) app.addHook('preHandler', authenticateHook);

  const handle = (error: unknown, reply: FastifyReply) => {
    if (error instanceof MilestoneStateError) {
      return reply.status(error.message.includes('not found') ? 404 : 409).send({
        error: 'MILESTONE_STATE_ERROR',
        message: error.message,
      });
    }
    throw error;
  };

  app.post('/api/v1/freelancer/milestone-programs', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = createProgramSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    }
    try {
      const program = await tracker.createProgram(parsed.data);
      return reply.status(201).send(program);
    } catch (error) {
      return handle(error, reply);
    }
  });

  app.get('/api/v1/freelancer/milestone-programs/:id', async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = request.params as { id: string };
    const program = await tracker.getProgram(id);
    if (!program) return reply.status(404).send({ error: 'NOT_FOUND' });
    return reply.send(program);
  });

  app.post('/api/v1/freelancer/milestone-programs/:id/fund', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = fundSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    const { id } = request.params as { id: string };
    try {
      return reply.send(await tracker.markFunded(id, parsed.data.txHash));
    } catch (error) {
      return handle(error, reply);
    }
  });

  app.post('/api/v1/freelancer/milestone-programs/:id/reconcile', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = releaseEventSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    const { id } = request.params as { id: string };
    try {
      const result = await tracker.reconcileRelease(id, parsed.data);
      return reply.status(result.applied ? 200 : 202).send(result);
    } catch (error) {
      return handle(error, reply);
    }
  });

  app.post('/api/v1/freelancer/milestone-programs/:id/dispute', async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = disputeSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.status(400).send({ error: 'Invalid request', details: parsed.error.format() });
    const { id } = request.params as { id: string };
    try {
      return reply.send(await tracker.markDisputed(id, parsed.data.reason, parsed.data.trancheId));
    } catch (error) {
      return handle(error, reply);
    }
  });
}
