import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../lib/api';

const createApiKey = vi.fn();

vi.mock('../../../api/settings', async (original) => {
  const module = await original<typeof import('../../../api/settings')>();
  return { ...module, settingsApi: { ...module.settingsApi, createApiKey: (...args: unknown[]) => createApiKey(...args) } };
});
vi.mock('../../../lib/auth', () => ({ auth: { can: () => false } }));
vi.mock('../../../lib/live-data', () => ({
  LiveData: class {
    data = [];
    error = '';
  },
}));

await import('./key-list');

type Element_ = HTMLElement & { updateComplete: Promise<boolean> };

async function open() {
  const list = document.createElement('lcm-settings-key-list') as Element_;
  document.body.append(list);
  await list.updateComplete;
  return list;
}

const find = (list: Element_, selector: string) => list.shadowRoot!.querySelector<HTMLElement>(selector);

function type(list: Element_, selector: string, value: string) {
  find(list, selector)!.dispatchEvent(new CustomEvent('lcm-input', { detail: { value }, bubbles: true }));
}

/** Name eintragen, anlegen: der Dialog fragt nach dem Passwort. */
async function ask() {
  const list = await open();
  type(list, '.create lcm-input', 'skript');
  await list.updateComplete;
  find(list, 'lcm-server-action')!.click();
  await vi.waitFor(() => expect(find(list, 'lcm-dialog lcm-input.password')).not.toBeNull());
  return list;
}

async function confirm(list: Element_, password: string) {
  type(list, 'lcm-input.password', password);
  await list.updateComplete;
  find(list, 'lcm-dialog')!.dispatchEvent(new CustomEvent('lcm-confirm'));
}

// Mit Klammern: Eine zurückgegebene Funktion nähme Vitest als Aufräumschritt.
beforeEach(() => {
  createApiKey.mockReset().mockResolvedValue({ secret: 'lcm_x', key: { id: 1, name: 'skript' } });
});
afterEach(() => document.body.replaceChildren());

describe('API-Schlüssel anlegen', () => {
  it('fragt erst nach dem Passwort und schickt es mit', async () => {
    const list = await ask();
    expect(createApiKey).not.toHaveBeenCalled();
    await confirm(list, 'geheim');
    await vi.waitFor(() => expect(createApiKey).toHaveBeenCalledWith('skript', 'readwrite', null, 'geheim'));
    await vi.waitFor(() => expect(find(list, 'lcm-dialog')).toBeNull());
  });

  it('legt ohne Passwort nichts an', async () => {
    const list = await ask();
    find(list, 'lcm-dialog')!.dispatchEvent(new CustomEvent('lcm-confirm'));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(createApiKey).not.toHaveBeenCalled();
  });

  it('lässt den Dialog bei falschem Passwort offen und leert das Feld', async () => {
    createApiKey.mockRejectedValue(new ApiError(401, 'auth.password_incorrect', {}, 'wrong'));
    const list = await ask();
    await confirm(list, 'falsch');
    await vi.waitFor(() => expect(find(list, 'lcm-dialog')!.getAttribute('error')).not.toBe(''));
    expect((find(list, 'lcm-input.password') as HTMLElement & { value: string }).value).toBe('');
  });
});
