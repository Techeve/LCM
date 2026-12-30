import { afterEach, describe, expect, it, vi } from 'vitest';

const get = vi.hoisted(() => vi.fn());
const post = vi.hoisted(() => vi.fn());

vi.mock('../../lib/api', async (original) => {
  const module = await original<typeof import('../../lib/api')>();
  return { ...module, api: { ...module.api, getWithEtag: get, post } };
});
vi.mock('../../api/servers', async (original) => ({
  ...(await original<typeof import('../../api/servers')>()),
  refreshServer: vi.fn(),
}));

import './srv-system-users';
import type { SrvSystemUsers } from './srv-system-users';
import type { LcmDialog } from '../../components/lcm-dialog';
import { i18n } from '../../lib/i18n';
import { store } from '../../lib/store';

let element: SrvSystemUsers;

afterEach(() => {
  element?.remove();
  store.clear();
  get.mockReset();
  post.mockReset();
});

async function mount(state: object): Promise<SrvSystemUsers> {
  get.mockResolvedValue({ data: state, etag: null, notModified: false });
  await i18n.setLanguage('de');
  element = document.createElement('lcm-srv-system-users') as SrvSystemUsers;
  element.serverId = 7;
  element.serverName = 'web01';
  document.body.append(element);
  await vi.waitFor(() => expect(get).toHaveBeenCalled());
  await new Promise((resolve) => setTimeout(resolve));
  await element.updateComplete;
  return element;
}

const find = <T extends Element>(selector: string) => element.shadowRoot!.querySelector<T>(selector);

describe('lcm-srv-system-users', () => {
  it('zeigt nichts, wenn nichts wartet', async () => {
    await mount({ pending: false, may_approve: true });
    expect(find('lcm-notice')).toBeNull();
  });

  it('gibt Verwaltern den Hinweis ohne Schaltfläche', async () => {
    await mount({ pending: true, may_approve: false });
    expect(find('lcm-notice')?.getAttribute('heading')).toContain('warten auf Freigabe');
    expect(find('lcm-button')).toBeNull();
    expect(find('lcm-dialog')).toBeNull();
  });

  it('nennt Admins vor der Freigabe die Benutzer und gibt erst nach der Bestätigung frei', async () => {
    post.mockResolvedValue({ status: 'ok' });
    await mount({ pending: true, may_approve: true, linux_users: ['deploy', 'sysops'] });
    find<HTMLElement>('lcm-notice lcm-button')!.click();
    await element.updateComplete;
    const dialog = find<LcmDialog>('lcm-dialog')!;

    expect(dialog.open).toBe(true);
    expect(dialog.impacts.some((impact) => impact.value === 'deploy, sysops')).toBe(true);
    expect(post).not.toHaveBeenCalled();

    dialog.dispatchEvent(new CustomEvent('lcm-confirm'));
    await vi.waitFor(() => expect(post).toHaveBeenCalledWith('/api/v1/servers/7/system-users/approve'));
  });
});
