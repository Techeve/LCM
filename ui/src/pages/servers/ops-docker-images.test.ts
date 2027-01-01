import { afterEach, describe, expect, it, vi } from 'vitest';

const prune = vi.hoisted(() => vi.fn());

vi.mock('../../api/servers-ops', async (original) => {
  const ops = await original<typeof import('../../api/servers-ops')>();
  return { ...ops, opsApi: { ...ops.opsApi, dockerPrune: prune } };
});

import './ops-docker-images';
import type { OpsDockerImages } from './ops-docker-images';
import type { SetAction } from './set-action';
import type { LcmChoice } from '../../components/lcm-choice';
import type { ServerItem } from '../../api/servers';
import { i18n } from '../../lib/i18n';

let element: OpsDockerImages;

afterEach(() => {
  element?.remove();
  prune.mockReset();
});

async function mount(): Promise<SetAction> {
  await i18n.setLanguage('de');
  element = document.createElement('lcm-ops-docker-images') as OpsDockerImages;
  Object.assign(element, { server: { id: 7, name: 'web01' } as ServerItem, canWrite: true, hasDocker: true });
  document.body.append(element);
  await element.updateComplete;
  return element.shadowRoot!.querySelector<SetAction>('lcm-set-action[action="docker-prune"]')!;
}

async function choose(action: SetAction, variant: string): Promise<void> {
  action.querySelector<LcmChoice>('lcm-choice')!.dispatchEvent(new CustomEvent('lcm-change', { detail: { value: variant } }));
  await element.updateComplete;
}

describe('aufräumen ungenutzter images', () => {
  it('wählt nur die namenlosen Reste vor, Vorschau und Lauf folgen der Auswahl', async () => {
    const action = await mount();
    expect(action.params).toEqual({ variant: 'dangling' });
    expect(action.querySelector<LcmChoice>('lcm-choice')!.value).toBe('dangling');

    await action.run!();
    expect(prune).toHaveBeenLastCalledWith(7, 'dangling');

    await choose(action, 'all');
    expect(action.params).toEqual({ variant: 'all' });
    await action.run!();
    expect(prune).toHaveBeenLastCalledWith(7, 'all');
  });

  it('beginnt beim nächsten Öffnen wieder bei den namenlosen Resten', async () => {
    const action = await mount();
    await choose(action, 'all');
    action.dispatchEvent(new CustomEvent('lcm-open'));
    await element.updateComplete;
    expect(action.params).toEqual({ variant: 'dangling' });
  });
});
