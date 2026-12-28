import type { TemplateResult } from 'lit';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { readPendingRestore } from '../../api/settings';

const live = vi.hoisted(() => ({ pending: undefined as unknown }));
const discardStagedRestore = vi.fn(async () => undefined);

vi.mock('../../api/settings', async (original) => ({
  ...(await original<typeof import('../../api/settings')>()),
  settingsApi: { discardStagedRestore: () => discardStagedRestore() },
}));
vi.mock('../../components/lcm-toaster', () => ({ toast: () => undefined }));
vi.mock('../../lib/live-data', () => ({
  LiveData: class {
    error = '';
    #options: { url: () => string | null };
    constructor(_host: unknown, options: { url: () => string | null }) {
      this.#options = options;
    }
    get data(): unknown {
      return this.#options.url()?.endsWith('/staged-restore') ? live.pending : undefined;
    }
    reload(): void {}
  },
}));

const { SettingsBackups } = await import('./backups');

/** Die Seite ohne Formular: nur die Meldung zur Vormerkung. */
class Probe extends SettingsBackups {
  override render(): TemplateResult<1> {
    return this.renderForm({ restore_auto_restart: false } as never) as TemplateResult<1>;
  }
}
customElements.define('lcm-settings-backups-probe', Probe);

async function notice(): Promise<HTMLElement | null> {
  const page = new Probe();
  document.body.append(page);
  await page.updateComplete;
  return page.shadowRoot!.querySelector<HTMLElement>('lcm-notice[tone="warn"][action-label]');
}

afterEach(() => (document.body.innerHTML = ''));

describe('vorgemerkte Wiederherstellung', () => {
  it('bleibt nach dem Neuladen sichtbar und lässt sich verwerfen', async () => {
    live.pending = readPendingRestore({ staged: true, expires_at: '2026-12-29T10:00:00Z' });
    const shown = await notice();
    expect(shown).not.toBeNull();
    shown!.dispatchEvent(new CustomEvent('lcm-action'));
    expect(discardStagedRestore).toHaveBeenCalledOnce();
  });

  it('meldet ohne Vormerkung nichts', async () => {
    live.pending = readPendingRestore({ staged: false });
    expect(await notice()).toBeNull();
  });
});
