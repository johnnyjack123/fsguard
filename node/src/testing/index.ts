// fsguard/testing: the confinement helper of spec section 13 for a program's own test suite.
import { AssertionError } from 'node:assert';
import type { Guard } from '../guard.js';
import { checkConfinement, type ConfinementOptions, type ConfinementReport } from './engine.js';

export {
  ConfinementReport,
  VERSION,
  checkConfinement,
  type ConfinementOptions,
  type ConfinementResult,
  type ConfinementSummary,
} from './engine.js';

/** Thrown by {@link assertConfined} when a probe failed; `report` holds every result. */
export class ConfinementError extends AssertionError {
  readonly report: ConfinementReport;

  constructor(report: ConfinementReport) {
    const failures = report.results.filter((result) => result.status === 'fail');
    const lines = failures.map(
      (result) =>
        `  ${result.id} (${result.instance}), step ${String(result.step)}: ${result.reason ?? ''} (expected ${JSON.stringify(result.expected)}, got ${String(result.got)})`,
    );
    const summary = report.summary;
    super({
      message:
        `fsguard: ${summary.failed} of ${summary.probes} confinement probes failed (${summary.escapes} escapes):\n` + lines.join('\n'),
    });
    this.name = 'ConfinementError';
    this.report = report;
  }
}

/**
 * Runs {@link checkConfinement} and throws a {@link ConfinementError} listing every failure. Skipped
 * probes never fail it; they are printed.
 */
export async function assertConfined(guard: Guard, options: ConfinementOptions = {}): Promise<ConfinementReport> {
  const report = await checkConfinement(guard, options);
  const skipped = report.results.filter((result) => result.status === 'skip');
  if (skipped.length > 0) {
    console.log(`fsguard: ${skipped.length} confinement probes skipped:\n${skipped.map((result) => `  ${result.id} (${result.instance}): ${result.reason ?? ''}`).join('\n')}`);
  }
  if (report.summary.failed > 0) {
    throw new ConfinementError(report);
  }
  return report;
}
