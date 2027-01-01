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

describe('gespeicherte Passphrase', () => {
  async function removeButton(settings: Record<string, unknown>): Promise<Element | null> {
    class Keys extends SettingsBackups {
      override render(): TemplateResult<1> {
        return this.renderForm(settings as never) as TemplateResult<1>;
      }
    }
    const tag = `lcm-settings-backups-keys-${String(settings.backup_passphrase_stored)}`;
    customElements.define(tag, Keys);
    const page = document.createElement(tag) as Keys;
    document.body.append(page);
    await page.updateComplete;
    return page.shadowRoot!.querySelector('lcm-button.forget');
  }

  it('lässt sich nur entfernen, wenn sie gespeichert ist', async () => {
    expect(await removeButton({ backup_passphrase_stored: true })).not.toBeNull();
    expect(await removeButton({ backup_passphrase_set: true, backup_passphrase_stored: false })).toBeNull();
  });
});

describe('offener Sicherungsordner', () => {
  async function warning(open: boolean): Promise<Element | null> {
    class Dir extends SettingsBackups {
      override render(): TemplateResult<1> {
        return this.renderForm({ backup_dir_writable_by_others: open } as never) as TemplateResult<1>;
      }
    }
    const tag = `lcm-settings-backups-dir-${String(open)}`;
    customElements.define(tag, Dir);
    const page = document.createElement(tag) as Dir;
    document.body.append(page);
    await page.updateComplete;
    return page.shadowRoot!.querySelector('lcm-notice.dir-open');
  }

  it('warnt nur, wenn andere darin schreiben dürfen', async () => {
    expect(await warning(true)).not.toBeNull();
    expect(await warning(false)).toBeNull();
  });
});
