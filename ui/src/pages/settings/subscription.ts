import { LitElement, css, html, nothing } from 'lit';
import '../../components/lcm-badge';
import '../../components/lcm-button';
import '../../components/lcm-card';
import '../../components/lcm-dialog';
import '../../components/lcm-empty-state';
import '../../components/lcm-input';
import '../../components/lcm-notice';
import '../../components/lcm-save-bar';
import '../../components/lcm-server-action';
import '../../components/lcm-skeleton';
import '../../components/lcm-status';
import { toast } from '../../components/lcm-toaster';
import type { Impact } from '../../components/lcm-dialog';
import { baseStyles } from '../../components/shared';
import { APT_CHANNELS, APT_CHANNELS_URL, SUBSCRIPTION_URL, enterpriseAllowed, readAptChannels, readSubscription, settingsApi, type AptChannel, type AptChannels, type ChannelInfo, type Subscription } from '../../api/settings';
import { I18nController } from '../../lib/controllers';
import { formatDateTime } from '../../lib/format';
import { errorText, t } from '../../lib/i18n';
import { jobLink } from '../../lib/job-link';
import { LIMITS } from '../../lib/validate';
import { LiveData } from '../../lib/live-data';
import { saveBarLabels } from '../../lib/save-bar';
import './system/copy-field';
import { helpLabels } from './system/help';
import { watchJob } from '../../lib/job-watch';
import { settingsStyles } from './system/settings-styles';
import { channelNotice, displayVersion, featureLabel, returnBlocked, subscriptionState } from './system/subscription-model';

type Confirm = { kind: 'remove' } | { kind: 'channel'; channel: AptChannel };

const CHANNEL_TEXT: Record<AptChannel, { label: string; hint: string; job: string; confirm: string }> = {
  community: { label: 'settings.subscription.apt.community.label', hint: 'settings.subscription.apt.community.hint', job: 'settings.subscription.apt.community.job', confirm: 'settings.subscription.apt.confirm.community' },
  beta: { label: 'settings.subscription.apt.beta.label', hint: 'settings.subscription.apt.beta.hint', job: 'settings.subscription.apt.beta.job', confirm: 'settings.subscription.apt.confirm.beta' },
  enterprise: { label: 'settings.subscription.apt.enterprise.label', hint: 'settings.subscription.apt.enterprise.hint', job: 'settings.subscription.apt.enterprise.job', confirm: 'settings.subscription.apt.confirm.enterprise' },
};

/**
 * Einstellungen → Subscription: Vertragsstand, Aktivierung und Paketkanal des LCM-Hosts. Mit `embedded` (Einrichtungsassistent)
 * entfällt die Instanz-Kennung, und die Kanalwahl wählt nur aus: Umgestellt wird erst, wenn der Schritt `applyPicked()` ruft
 * (sein „Weiter“). Nach der Aktivierung eines Keys empfiehlt die Seite dort den Enterprise-Kanal und wählt ihn vor.
 */
export class SettingsSubscription extends LitElement {
  static override properties = {
    embedded: { type: Boolean },
    _key: { state: true },
    _picked: { state: true },
    _recommend: { state: true },
    _busy: { state: true },
    _confirm: { state: true },
    _error: { state: true },
  };
  static override styles = [
    baseStyles,
    settingsStyles,
    css`
      .state {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--space-3);
        margin-block-end: var(--space-4);
      }
      .choices {
        display: flex;
        flex-direction: column;
        gap: var(--space-2);
        margin: 0;
        padding: 0;
        border: 0;
      }
      .choice {
        display: grid;
        grid-template-columns: auto 1fr;
        gap: var(--space-3);
        align-items: start;
        padding: var(--space-3) var(--space-4);
        border-radius: var(--radius-m);
        background: var(--surface-2);
        cursor: pointer;
        transition: box-shadow var(--dur-1) var(--ease);
      }
      .choice:hover {
        box-shadow: inset 0 0 0 1px var(--line-strong);
      }
      .choice.selected {
        background: var(--accent-soft);
        box-shadow: inset 0 0 0 2px var(--accent);
      }
      .choice.locked {
        cursor: not-allowed;
      }
      /* Die Begründung bleibt voll lesbar, nur der Kanal selbst tritt zurück. */
      .choice.locked :is(input, .name, .hint:not(.why)) {
        opacity: 0.55;
      }
      .choice:focus-within {
        outline: 2px solid var(--focus-ring);
        outline-offset: 2px;
      }
      .choice input {
        margin: 0.25rem 0 0;
        accent-color: var(--accent);
      }
      .choice .name {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--space-2);
        font-weight: var(--fw-semibold);
      }
      .choice .hint {
        display: block;
        margin-block-start: var(--space-1);
        color: var(--text-2);
        font-size: var(--fs-s);
      }
      .choice .why {
        color: var(--warn-text);
      }
    `,
  ];

  declare embedded: boolean;
  declare _key: string;
  declare _picked: AptChannel | undefined;
  /** Eingebettet: Ein Key wurde gerade aktiviert, die Seite empfiehlt den Enterprise-Kanal. */
  declare _recommend: boolean;
  declare _busy: boolean;
  declare _confirm: Confirm | undefined;
  declare _error: string;

  readonly #data = new LiveData<Subscription>(this, { url: () => SUBSCRIPTION_URL, transform: readSubscription });
  /** Stand der Kanäle: eigener Abruf, weil er die Paketquellen fragt und Sekunden dauern kann. */
  readonly #channelData = new LiveData<AptChannels>(this, { url: () => (this.#data.data?.aptAvailable ? APT_CHANNELS_URL : null), transform: readAptChannels });
  #stopWatching: Array<() => void> = [];

  constructor() {
    super();
    this.embedded = false;
    this._key = '';
    this._picked = undefined;
    this._recommend = false;
    this._busy = false;
    this._confirm = undefined;
    this._error = '';
    new I18nController(this);
  }

  override disconnectedCallback(): void {
    super.disconnectedCallback();
    this.#stopWatching.forEach((stop) => stop());
    this.#stopWatching = [];
  }

  /** Die Auswahl folgt dem gemeldeten Kanal, bis der Benutzer selbst wählt. */
  get #picked(): AptChannel {
    return this._picked ?? this.#data.data?.aptChannel ?? 'community';
  }

  /** Führt eine Aktion aus; ein Fehler steht dort, wo sie ausgelöst wurde (Dialog bzw. Leiste der Aktivierung). */
  async #run(action: () => Promise<void>): Promise<boolean> {
    this._busy = true;
    this._error = '';
    try {
      await action();
      return true;
    } catch (error) {
      this._error = errorText(error);
      return false;
    } finally {
      this._busy = false;
    }
  }

  async #activate(): Promise<void> {
    await this.#run(async () => {
      await settingsApi.activateSubscription(this._key.trim());
      this._key = '';
      toast({ tone: 'ok', title: t('settings.subscription.activated') });
      if (this.embedded) {
        this._picked = 'enterprise';
        this._recommend = true;
      }
    });
  }

  /** Prüfen ist eine Aktion ohne Eingabe: das Ergebnis, auch ein Fehler, kommt als Toast. */
  async #verify(): Promise<void> {
    this._busy = true;
    try {
      const status = await settingsApi.verifySubscription();
      if (status.lastError) toast({ tone: 'warn', title: t('settings.subscription.verifyFailed'), message: status.lastError });
      else toast({ tone: 'ok', title: t('settings.subscription.verified') });
    } catch (error) {
      toast({ tone: 'crit', title: t('settings.subscription.verifyFailed'), message: errorText(error) });
    } finally {
      this._busy = false;
    }
  }

  async #remove(): Promise<void> {
    const done = await this.#run(async () => {
      await settingsApi.removeSubscription();
      toast({ tone: 'ok', title: t('settings.subscription.removed') });
    });
    if (done) this._confirm = undefined;
  }

  #closeDialog(): void {
    this._confirm = undefined;
    this._error = '';
  }

  /** Stellt den Kanal um: startet den Job und meldet sein Ende als Toast. Ein Fehler der Anfrage fliegt zum Aufrufer. */
  async #startSwitch(channel: AptChannel): Promise<void> {
    const label = t(CHANNEL_TEXT[channel].job);
    const { jobId } = await settingsApi.switchAptChannel(channel);
    toast({ tone: 'info', title: t('settings.subscription.apt.started', { what: label }) });
    const stop = watchJob(jobId, (status) => {
      if (status === 'success') toast({ tone: 'ok', title: t('settings.subscription.apt.done', { what: label }), background: true, ...jobLink(jobId) });
      else toast({ tone: 'crit', title: t('settings.subscription.apt.failed', { what: label }), message: t('settings.subscription.apt.failedHint'), ...jobLink(jobId) });
      this._picked = undefined;
      // Der gespeicherte Kanal wechselt erst mit dem fertigen Job, und mit ihm die Sperren.
      this.#channelData.reload();
    });
    // Im Assistenten geht der Schritt gleich weiter: Das Ende des Jobs soll trotzdem noch melden.
    if (!this.embedded) this.#stopWatching.push(stop);
  }

  async #switch(channel: AptChannel): Promise<void> {
    const done = await this.#run(() => this.#startSwitch(channel));
    if (done) this._confirm = undefined;
  }

  /**
   * Für den Assistenten: wendet den gewählten Kanal an, wenn er vom aktiven abweicht (ohne Bestätigungsfenster, das „Weiter“
   * des Schritts ist die Bestätigung); sonst geschieht nichts. Ein Fehler fliegt zum Schritt.
   */
  async applyPicked(): Promise<void> {
    const subscription = this.#data.data;
    const channel = this.#picked;
    if (!subscription?.aptAvailable || channel === subscription.aptChannel) return;
    await this.#startSwitch(channel);
  }

  #askChannel(channel: AptChannel): void {
    const active = this.#data.data?.aptChannel;
    // Dieselbe Einrichtung noch einmal anzuwenden ändert nichts, was zu bestätigen wäre.
    if (channel === active) void this.#switch(channel);
    else this._confirm = { kind: 'channel', channel };
  }

  #stateRow(subscription: Subscription) {
    const state = subscriptionState(subscription);
    return html`<div class="state">
      <lcm-status level=${state.level} label=${t(state.key, { days: subscription.daysLeft ?? 0 })}></lcm-status>
    </div>`;
  }

  #facts(subscription: Subscription) {
    const expires = subscription.expiresAt
      ? subscription.daysLeft !== null
        ? `${subscription.expiresAt} (${t('settings.subscription.daysLeft', { days: subscription.daysLeft })})`
        : subscription.expiresAt
      : t('settings.subscription.unlimited');
    return html`<dl class="facts">
      <dt>${t('settings.subscription.customer')}</dt>
      <dd>${subscription.customer || '–'}</dd>
      <dt>${t('settings.subscription.key')}</dt>
      <dd class="mono">${subscription.keyPrefix || '–'}</dd>
      <dt>${t('settings.subscription.expires')}</dt>
      <dd>${expires}</dd>
      ${subscription.includedServers > 0
        ? html`<dt>${t('settings.subscription.servers')}</dt>
            <dd class=${subscription.quotaExceeded ? 'warn' : ''}>${t('settings.subscription.serversValue', { included: subscription.includedServers, managed: subscription.managedServers })}</dd>`
        : nothing}
      <dt>${t('settings.subscription.lastCheck')}</dt>
      <dd>${formatDateTime(subscription.lastCheckAt)}</dd>
      ${subscription.lastError ? html`<dt>${t('settings.subscription.lastError')}</dt><dd class="crit">${subscription.lastError}</dd>` : nothing}
    </dl>`;
  }

  #activation() {
    return html`<lcm-card level="2" heading=${t('settings.subscription.activate.title')} subtitle=${t('settings.subscription.activate.subtitle')}>
      <div class="fields">
        <div class="row">
          <lcm-input
            class="grow"
            label=${t('settings.subscription.activate.key')}
            width="l"
            maxlength=${LIMITS.token}
            placeholder=${'LCM-E-XXXXX-XXXXX-XXXXX-XXXXX'}
            mono
            .value=${this._key}
            @lcm-input=${(e: CustomEvent<{ value: string }>) => (this._key = e.detail.value)}
          ></lcm-input>
        </div>
        <lcm-save-bar
          always
          ?dirty=${this._key.trim() !== ''}
          ?busy=${this._busy}
          error=${this._confirm ? '' : this._error}
          .labels=${{ ...saveBarLabels(t('settings.subscription.activate.action'), ''), unsaved: '' }}
          @lcm-save=${() => void this.#activate()}
        ></lcm-save-bar>
      </div>
    </lcm-card>`;
  }

  #status(subscription: Subscription) {
    return html`<lcm-card level="2" heading=${t('settings.subscription.status.title')}>
      ${this.#stateRow(subscription)}
      ${subscription.quotaExceeded
        ? html`<lcm-notice tone="warn" class="spaced-bottom">${t('settings.subscription.quota', { managed: subscription.managedServers, included: subscription.includedServers })}</lcm-notice>`
        : nothing}
      ${this.#facts(subscription)}
      <div class="row spaced-top">
        <lcm-server-action
          label=${t('settings.subscription.verify.label')}
          icon="refresh"
          help=${t('settings.subscription.verify.help')}
          meaning=${t('settings.subscription.verify.meaning')}
          .labels=${helpLabels()}
          ?busy=${this._busy}
          @click=${() => void this.#verify()}
        ></lcm-server-action>
        <lcm-button variant="danger" icon="trash" ?disabled=${this._busy} @click=${() => (this._confirm = { kind: 'remove' })}>${t('settings.subscription.remove.label')}</lcm-button>
      </div>
    </lcm-card>`;
  }

  #channelInfo(channel: AptChannel): ChannelInfo | undefined {
    return this.#channelData.data?.channels.find((c) => c.channel === channel);
  }

  /** Neueste Version des Kanals als kleine Marke; ohne Stand nichts. */
  #versionBadge(channel: AptChannel) {
    const latest = this.#channelInfo(channel)?.latest;
    return latest ? html`<lcm-badge>${displayVersion(latest)}</lcm-badge>` : nothing;
  }

  /** Warum der Kanal nicht wählbar ist; die fehlende Subscription steht schon unter der Liste. */
  #lockReason(channel: AptChannel) {
    const info = this.#channelInfo(channel);
    if (info?.lock === 'behind') {
      const installed = this.#channelData.data?.installed ?? '';
      return html`<span class="hint why">${t('settings.subscription.apt.lock.behind', { installed: displayVersion(installed), feature: featureLabel(installed) })}</span>`;
    }
    if (info?.lock === 'unknown') return html`<span class="hint why">${t('settings.subscription.apt.lock.unknown')}</span>`;
    return nothing;
  }

  #locked(channel: AptChannel, enterpriseOk: boolean): boolean {
    const lock = this.#channelInfo(channel)?.lock;
    return (channel === 'enterprise' && !enterpriseOk) || lock === 'behind' || lock === 'unknown';
  }

  #channelNotice(subscription: Subscription) {
    const notice = channelNotice(subscription);
    if (!notice) return nothing;
    return html`<lcm-notice tone=${notice.tone} class="spaced-bottom" data-field="channel-notice">${t(notice.key)}</lcm-notice>`;
  }

  #channels(subscription: Subscription) {
    const allowed = enterpriseAllowed(subscription);
    const picked = this.#picked;
    const same = picked === subscription.aptChannel;
    // Ohne bekannte Stände bleibt jeder Wechsel zu, wie im Backend; neu anwenden geht immer.
    const pickedLocked = !same && (!this.#channelData.data || this.#locked(picked, allowed));
    return html`<lcm-card level="2" heading=${t('settings.subscription.apt.title')} subtitle=${t('settings.subscription.apt.subtitle')}>
      ${this.#channelNotice(subscription)}
      ${subscription.aptAvailable
        ? html`<div class="fields">
            ${this._recommend ? html`<lcm-notice tone="ok" data-field="recommend">${t('settings.subscription.apt.recommend')}</lcm-notice>` : nothing}
            <fieldset class="choices" role="radiogroup" aria-label=${t('settings.subscription.apt.title')}>
              ${APT_CHANNELS.map((channel) => {
                const locked = channel !== subscription.aptChannel && this.#locked(channel, allowed);
                return html`<label class=${`choice${picked === channel ? ' selected' : ''}${locked ? ' locked' : ''}`}>
                  <input type="radio" name="channel" .checked=${picked === channel} ?disabled=${this._busy || locked} @change=${() => (this._picked = channel)} />
                  <span>
                    <span class="name">${t(CHANNEL_TEXT[channel].label)}${this.#versionBadge(channel)}${channel === subscription.aptChannel ? html`<lcm-badge tone="ok">${t('settings.subscription.apt.active')}</lcm-badge>` : nothing}</span>
                    <span class="hint">${t(CHANNEL_TEXT[channel].hint)}</span>
                    ${this.#lockReason(channel)}
                  </span>
                </label>`;
              })}
            </fieldset>
            ${allowed ? nothing : html`<p class="muted">${subscription.configured ? t('settings.subscription.apt.needsActive') : t('settings.subscription.apt.needsContract')}</p>`}
            ${this.#channelData.data ? nothing : html`<p class="muted">${this.#channelData.error ? t('settings.subscription.apt.versionsFailed') : t('settings.subscription.apt.versionsLoading')}</p>`}
            ${this.embedded
              ? html`<p class="muted" data-field="apply-hint">${t('settings.subscription.apt.embeddedHint')}</p>`
              : html`<div class="row">
              <lcm-server-action
                label=${same ? t('settings.subscription.apt.reapply') : t('settings.subscription.apt.apply', { channel: t(CHANNEL_TEXT[picked].label) })}
                variant=${same ? 'secondary' : 'primary'}
                icon="package"
                help=${same ? t('settings.subscription.apt.reapplyHelp') : t('settings.subscription.apt.applyHelp')}
                meaning=${t('settings.subscription.apt.meaning')}
                .labels=${helpLabels()}
                ?busy=${this._busy}
                ?disabled=${pickedLocked}
                @click=${() => this.#askChannel(picked)}
              ></lcm-server-action>
            </div>`}
          </div>`
        : html`<lcm-notice>${t('settings.subscription.apt.unavailable')}</lcm-notice>`}
    </lcm-card>`;
  }

  #instance(subscription: Subscription) {
    return html`<lcm-card level="2" heading=${t('settings.subscription.instance.title')} subtitle=${t('settings.subscription.instance.subtitle')}>
      <lcm-copy-field value=${subscription.instanceId}></lcm-copy-field>
    </lcm-card>`;
  }

  #dialog(subscription: Subscription) {
    const confirm = this._confirm;
    if (confirm?.kind === 'remove') {
      const impacts: Impact[] = [
        { label: t('settings.subscription.remove.impactAccess'), value: t('settings.subscription.remove.impactAccessValue'), tone: subscription.aptChannel === 'enterprise' ? 'warn' : undefined },
        { label: t('settings.subscription.remove.impactBinding'), value: t('settings.subscription.remove.impactBindingValue') },
        { label: t('settings.subscription.remove.impactServers'), value: t('settings.subscription.remove.impactServersValue'), tone: 'ok' },
      ];
      return html`<lcm-dialog
        open
        tone="danger"
        heading=${t('settings.subscription.remove.title')}
        message=${t('settings.subscription.remove.message')}
        .impacts=${impacts}
        confirm-label=${t('settings.subscription.remove.confirm')}
        cancel-label=${t('settings.form.cancel')}
        ?busy=${this._busy}
        error=${this._error}
        @lcm-confirm=${() => void this.#remove()}
        @lcm-cancel=${() => this.#closeDialog()}
      ></lcm-dialog>`;
    }
    if (confirm?.kind === 'channel') {
      const channel = confirm.channel;
      const active = subscription.aptChannel;
      const oneWay = returnBlocked(this.#channelData.data, active, channel);
      const targetLatest = this.#channelInfo(channel)?.latest ?? '';
      const impacts: Impact[] = [
        { label: t('settings.subscription.apt.impactTarget'), value: t('settings.subscription.apt.impactTargetValue') },
        { label: t('settings.subscription.apt.impactDowntime'), value: t('settings.subscription.apt.impactDowntimeValue'), tone: 'ok' },
        oneWay
          ? { label: t('settings.subscription.apt.impactReversible'), value: t('settings.subscription.apt.impactOneWay', { channel: t(CHANNEL_TEXT[active].label), feature: featureLabel(targetLatest) }), tone: 'warn' }
          : { label: t('settings.subscription.apt.impactReversible'), value: t('settings.subscription.apt.impactReversibleValue'), tone: 'ok' },
      ];
      return html`<lcm-dialog
        open
        heading=${t('settings.subscription.apt.confirmTitle', { channel: t(CHANNEL_TEXT[channel].label) })}
        message=${t(CHANNEL_TEXT[channel].confirm)}
        .impacts=${impacts}
        confirm-label=${t('settings.subscription.apt.confirmAction')}
        cancel-label=${t('settings.form.cancel')}
        ?busy=${this._busy}
        error=${this._error}
        @lcm-confirm=${() => void this.#switch(channel)}
        @lcm-cancel=${() => this.#closeDialog()}
      ></lcm-dialog>`;
    }
    return nothing;
  }

  override render() {
    const subscription = this.#data.data;
    if (!subscription) {
      if (this.#data.error) {
        return html`<lcm-empty-state level="2" icon="warning" heading=${t('settings.form.loadFailed')} text=${this.#data.error}>
          <lcm-button slot="action" @click=${() => this.#data.reload()}>${t('settings.form.retry')}</lcm-button>
        </lcm-empty-state>`;
      }
      return html`<lcm-skeleton shape="block" label=${t('settings.form.loading')}></lcm-skeleton>`;
    }
    return html`<div class="stack column">
      ${subscription.configured ? this.#status(subscription) : this.#activation()} ${this.#channels(subscription)} ${this.embedded ? nothing : this.#instance(subscription)}
    </div>
    ${this.#dialog(subscription)}`;
  }
}
customElements.define('lcm-settings-subscription', SettingsSubscription);
