import { afterEach, describe, expect, it, vi } from 'vitest';

const create = vi.hoisted(() => vi.fn());

vi.mock('../../../api/provisioning', () => ({
  agentListener: vi.fn().mockResolvedValue({ port: 0, url: '' }),
  createAgentServer: create,
}));

import './join-agent';
import type { LcmJoinAgent } from './join-agent';
import type { LcmButton } from '../../../components/lcm-button';
import { ApiError } from '../../../lib/api';
import { i18n } from '../../../lib/i18n';

let element: LcmJoinAgent;

afterEach(() => {
  element?.remove();
  create.mockReset();
});

const pending = () => new ApiError(409, 'server.agent_pending', {}, 'pending');
const result = { server: { id: 3, name: 'notebook01', host: '' }, token: 'tok', download_pin: '' };

async function mount(): Promise<LcmJoinAgent> {
  await i18n.setLanguage('de');
  element = document.createElement('lcm-join-agent') as LcmJoinAgent;
  document.body.append(element);
  await element.updateComplete;
  element._name = 'notebook01';
  await element.updateComplete;
  return element;
}

const root = () => element.shadowRoot!;

async function clickCreate(): Promise<void> {
  root().querySelector<LcmButton>('.actions lcm-button')!.click();
  await vi.waitFor(() => expect(create).toHaveBeenCalled());
  await element.updateComplete;
}

describe('lcm-join-agent: Name schon vergeben', () => {
  it('zeigt bei einem nie verbundenen Agent-Server einen Hinweis statt der roten Meldung', async () => {
    create.mockRejectedValue(pending());
    await mount();
    await clickCreate();

    await vi.waitFor(() => expect(root().querySelector('[data-field="agent-pending"]')).not.toBeNull());
    expect(root().querySelector('lcm-notice[tone="crit"]')).toBeNull();
    expect(create).toHaveBeenCalledWith('notebook01', false);
  });

  it('legt mit dem Knopf erneut an (renew) und zeigt dann die Anleitung', async () => {
    create.mockRejectedValueOnce(pending()).mockResolvedValueOnce(result);
    await mount();
    await clickCreate();
    await vi.waitFor(() => expect(root().querySelector('[data-field="agent-pending"]')).not.toBeNull());

    root().querySelector('[data-field="agent-pending"]')!.dispatchEvent(new CustomEvent('lcm-action'));
    await vi.waitFor(() => expect(create).toHaveBeenLastCalledWith('notebook01', true));
    await vi.waitFor(() => expect(element._result?.token).toBe('tok'));
    await element.updateComplete;
    expect(root().querySelector('[data-field="agent-pending"]')).toBeNull();
  });

  it('nimmt den Hinweis weg, sobald sich der Name ändert', async () => {
    create.mockRejectedValue(pending());
    await mount();
    await clickCreate();
    await vi.waitFor(() => expect(root().querySelector('[data-field="agent-pending"]')).not.toBeNull());

    root().querySelector('lcm-input')!.dispatchEvent(new CustomEvent('lcm-input', { detail: { value: 'notebook02' } }));
    await element.updateComplete;
    expect(root().querySelector('[data-field="agent-pending"]')).toBeNull();
  });

  it('zeigt andere Fehler weiter als Fehler', async () => {
    create.mockRejectedValue(new ApiError(409, 'server.name_taken', {}, 'taken'));
    await mount();
    await clickCreate();

    await vi.waitFor(() => expect(root().querySelector('lcm-notice[tone="crit"]')).not.toBeNull());
    expect(root().querySelector('[data-field="agent-pending"]')).toBeNull();
  });
});
