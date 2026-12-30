import { LitElement, css, html, nothing } from 'lit';
import '../../components/lcm-button';
import '../../components/lcm-dialog';
import '../../components/lcm-notice';
import type { Impact } from '../../components/lcm-dialog';
import { toast } from '../../components/lcm-toaster';
import { refreshServer } from '../../api/servers';
import { normaliseSystemUsers, opsApi, systemUsersUrl, type SystemUsers } from '../../api/servers-ops';
import { I18nController } from '../../lib/controllers';
import { errorText, t } from '../../lib/i18n';
import { LiveData } from '../../lib/live-data';

/**
 * `<lcm-srv-system-users server-id server-name>`: Hinweis, dass die Linux-Benutzer der System-Gruppe auf diesem
 * Server auf die Freigabe warten. Admins geben sie nach einer Rückfrage frei, die die Konten nennt.
 */
export class SrvSystemUsers extends LitElement {
  static override properties = {
    serverId: { type: Number, attribute: 'server-id' },
    serverName: { type: String, attribute: 'server-name' },
    _asking: { state: true },
    _busy: { state: true },
    _error: { state: true },
  };
  // Ohne eigenen Kasten: Wartet nichts, bleibt auch kein Abstand im Reiter.
  static override styles = css`
    :host {
      display: contents;
    }
  `;

  declare serverId: number;
  declare serverName: string;
  declare _asking: boolean;
  declare _busy: boolean;
  declare _error: string;

  readonly #state = new LiveData<SystemUsers>(this, {
    url: () => (this.serverId ? systemUsersUrl(this.serverId) : null),
    topics: () => [`server:${this.serverId}`],
    transform: normaliseSystemUsers,
  });

  constructor() {
    super();
    this._asking = false;
    this._busy = false;
    this._error = '';
    new I18nController(this);
  }

  #ask(): void {
    this._error = '';
    this._asking = true;
  }

  async #approve(): Promise<void> {
    this._busy = true;
    this._error = '';
    try {
      await opsApi.approveSystemUsers(this.serverId);
      toast({ tone: 'ok', title: t('serverOps.users.system.done') });
      this._asking = false;
      refreshServer(this.serverId);
      this.#state.reload();
    } catch (error) {
      this._error = errorText(error);
    } finally {
      this._busy = false;
    }
  }

  #impacts(usernames: string[]): Impact[] {
    return [
      { label: t('servers.confirm.server'), value: this.serverName },
      { label: t('serverOps.users.system.accounts'), value: usernames.join(', ') || t('serverOps.users.system.noAccounts') },
    ];
  }

  #renderDialog(state: SystemUsers) {
    return html`<lcm-dialog
      ?open=${this._asking}
      heading=${t('serverOps.users.system.heading')}
      message=${t('serverOps.users.system.message')}
      confirm-label=${t('serverOps.users.system.approve')}
      cancel-label=${t('servers.confirm.cancel')}
      .impacts=${this.#impacts(state.linuxUsers)}
      error=${this._error}
      ?busy=${this._busy}
      @lcm-cancel=${() => (this._asking = false)}
      @lcm-confirm=${() => void this.#approve()}
    ></lcm-dialog>`;
  }

  override render() {
    const state = this.#state.data;
    if (!state?.pending) return nothing;
    return html`<lcm-notice tone="warn" heading=${t('serverOps.users.system.title')}>
        ${t('serverOps.users.system.hint')}
        ${state.mayApprove ? html`<lcm-button slot="action" size="small" variant="outline" @click=${() => this.#ask()}>${t('serverOps.users.system.approve')}</lcm-button>` : nothing}
      </lcm-notice>
      ${state.mayApprove ? this.#renderDialog(state) : nothing}`;
  }
}
customElements.define('lcm-srv-system-users', SrvSystemUsers);
