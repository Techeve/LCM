import { afterEach, describe, expect, it } from 'vitest';
import { LcmPassword } from './lcm-password';

afterEach(() => document.body.replaceChildren());

async function mount(props: Partial<LcmPassword>): Promise<ShadowRoot> {
  const field = Object.assign(new LcmPassword(), props);
  document.body.append(field);
  await field.updateComplete;
  return field.shadowRoot!;
}

describe('lcm-password', () => {
  it('shows an error instead of the hint and marks the input', async () => {
    const root = await mount({ label: 'Passphrase', hint: 'Mindestens 12 Zeichen', error: 'Zu kurz' });
    const input = root.querySelector('input')!;
    expect(root.querySelector('.error')!.textContent).toBe('Zu kurz');
    expect(root.querySelector('.hint')).toBeNull();
    expect(root.host.hasAttribute('invalid')).toBe(true);
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(input.getAttribute('aria-describedby')).toBe(root.querySelector('.error')!.id);
  });

  it('shows only the hint without an error', async () => {
    const root = await mount({ label: 'Passphrase', hint: 'Mindestens 12 Zeichen' });
    expect(root.querySelector('.error')).toBeNull();
    expect(root.querySelector('.hint')!.textContent).toBe('Mindestens 12 Zeichen');
    expect(root.querySelector('input')!.hasAttribute('aria-invalid')).toBe(false);
  });
});
