import { describe, expect, it } from 'vitest';
import { normaliseSchedules } from './settings-more';

describe('Zeitplan-Übersicht', () => {
  it('übernimmt die Kennzeichnung eines unlesbaren Ausdrucks', () => {
    const entries = normaliseSchedules([{ kind: 'schedule', cron_expr: ',', invalid: true }, { kind: 'backup', cron_expr: '0 3 * * *' }]);
    expect(entries.map((e) => e.invalid)).toEqual([true, false]);
  });
});
