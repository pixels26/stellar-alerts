import { createLogger } from '../lib/logger';
import { WorkerLifecycleManager } from '../lib/worker-lifecycle';
import { Sep30RecoveryMonitor, sep30RecoveryMonitor } from '../modules/stellar/sep30-monitor.service';
import { registerSupervisorHeartbeat } from './supervisor';

const log = createLogger({ module: 'Sep30MonitorWorker' });

export const SEP30_MONITOR_INTERVAL_MS = 60_000;

export const sep30MonitorLifecycle = new WorkerLifecycleManager({
  workerName: 'Sep30Monitor',
  drainTimeoutMs: 10_000,
  maxInFlight: 1,
  autoRegisterSignals: true,
});

export async function runSep30MonitorPass(monitor: Sep30RecoveryMonitor = sep30RecoveryMonitor) {
  try {
    return await monitor.runPass();
  } catch (error) {
    log.error(`SEP-30 monitor pass failed: ${error instanceof Error ? error.message : String(error)}`);
    return [];
  }
}

export function startSep30Monitor(monitor: Sep30RecoveryMonitor = sep30RecoveryMonitor) {
  log.info('Starting SEP-30 recovery signer monitor');
  const tick = () =>
    void sep30MonitorLifecycle.runTask(async () => {
      await runSep30MonitorPass(monitor);
    });
  void tick();
  return sep30MonitorLifecycle.trackInterval(setInterval(tick, SEP30_MONITOR_INTERVAL_MS));
}

if (require.main === module) {
  registerSupervisorHeartbeat();
  startSep30Monitor();
}
