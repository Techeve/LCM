import { afterEach, describe, expect, it, vi } from 'vitest';

const regenerate = vi.hoisted(() => vi.fn());
const listener = vi.hoisted(() => vi.fn());

vi.mock('../../api/server-detail', async (original) => ({
  ...(await original<typeof import('../../api/server-detail')>()),
  detailApi: { regenerateAgentToken: regenerate },
}));
vi.mock('../../api/provisioning', () => ({ agentListener: listener }));
vi.mock('../../api/servers', async (original) => ({ ...(await original<typeof import('../../api/servers')>()), refreshServer: vi.fn() }));

import './srv-more';
import type { SrvMore } from './srv-more';
import type { ServerItem } from '../../api/servers';
import { i18n } from '../../lib/i18n';

let element: SrvMore;

afterEach(() => {
  element?.remove();
  regenerate.mockReset();
  listener.mockReset();
});

async function mount(): Promise<SrvMore> {
  await i18n.setLanguage('de');
  element = document.createElement('lcm-srv-more') as SrvMore;
  element.server = { id: 7, name: 'notebook01', transport: 'agent' } as ServerItem;
  document.body.append(element);
  await element.updateComplete;
  return element;
}

describe('lcm-srv-more: Agent-Token erneuern', () => {
  it('zeigt den Enroll-Befehl mit der Adresse des Agent-Listeners statt eines Platzhalters', async () => {
    regenerate.mockResolvedValue('tok123');
    listener.mockResolvedValue({ port: 0, url: 'https://agent.example.com' });
    await mount();

    element.shadowRoot!.querySelector('lcm-menu')!.dispatchEvent(new CustomEvent('lcm-select', { detail: { id: 'agent-token' } }));
    await element.updateComplete;
    element.shadowRoot!.querySelector('lcm-dialog')!.dispatchEvent(new CustomEvent('lcm-confirm'));

    await vi.waitFor(() => expect(element.shadowRoot!.querySelector('lcm-modal pre:last-of-type')?.textContent).toContain('tok123'));
    const command = element.shadowRoot!.querySelector('lcm-modal pre:last-of-type')!.textContent;
    expect(command).toBe('sudo lcm-agent enroll https://agent.example.com tok123');
    expect(command).not.toContain('<');
  });
});
