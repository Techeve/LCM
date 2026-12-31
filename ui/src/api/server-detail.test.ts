import { describe, expect, it } from 'vitest';
import { agentConsoleBlock, agentUnsupported, hasConsole, normaliseAgentLink, normaliseAgentSupport, normaliseServer, type AgentFeature, type AgentSupport } from './servers';
import {
  clockState,
  summariseExposures,
  distinctHostname,
  dnsLevel,
  filterByName,
  groupChanges,
  isPostQuantum,
  kernelStates,
  lcmHostMode,
  normaliseAppActions,
  normaliseConsoles,
  normaliseLcmHost,
  normaliseStatusDetail,
  packageManagers,
  platformOf,
  splitList,
  supportState,
} from './server-detail';

describe('Serverdetail: Einordnung der Rohwerte', () => {
  it('ordnet die Plattform aus systemd-detect-virt ein', () => {
    expect(platformOf('')).toEqual({ kind: 'unknown', name: '' });
    expect(platformOf('none')).toEqual({ kind: 'bare', name: '' });
    expect(platformOf('kvm')).toEqual({ kind: 'vm', name: 'KVM' });
    expect(platformOf('lxc')).toEqual({ kind: 'container', name: 'LXC' });
    expect(platformOf('bhyve')).toEqual({ kind: 'vm', name: 'Bhyve' });
  });

  it('nennt die Paketverwaltungen samt Snap', () => {
    expect(packageManagers({ package_manager: 'apt', has_snap: true })).toEqual(['APT (dpkg)', 'Snap']);
    expect(packageManagers({ package_manager: 'apk', has_snap: false })).toEqual(['apk (Alpine)']);
    expect(packageManagers({ package_manager: '', has_snap: false })).toEqual([]);
  });

  it('teilt Listen an Komma und Leerraum', () => {
    expect(splitList('10.0.0.1, 1.1.1.1  fe80::1')).toEqual(['10.0.0.1', '1.1.1.1', 'fe80::1']);
    expect(splitList('')).toEqual([]);
  });

  it('bewertet die Uhr erst ab 30 Sekunden Abweichung', () => {
    expect(clockState({ time_checked_at: null, clock_offset_seconds: 500 })).toBe('unknown');
    expect(clockState({ time_checked_at: '2026-01-01T00:00:00Z', clock_offset_seconds: 29 })).toBe('ok');
    expect(clockState({ time_checked_at: '2026-01-01T00:00:00Z', clock_offset_seconds: 30 })).toBe('ahead');
    expect(clockState({ time_checked_at: '2026-01-01T00:00:00Z', clock_offset_seconds: -94 })).toBe('behind');
  });

  it('übersetzt DNS-Test, Support und Schlüsselaustausch in Stufen', () => {
    expect([dnsLevel('full'), dnsLevel('partial'), dnsLevel('none'), dnsLevel('')]).toEqual(['ok', 'warn', 'crit', 'unknown']);
    const support = normaliseServer({ os_support: { known: true, supported: true, eol_soon: true } }).os_support;
    expect(supportState(support)).toBe('eol-soon');
    expect(supportState({ ...support, supported: false })).toBe('eol');
    expect(supportState({ ...support, known: false })).toBe('unknown');
    expect(isPostQuantum('mlkem768x25519-sha256')).toBe(true);
    expect(isPostQuantum('curve25519-sha256')).toBe(false);
  });

  it('meldet den Hostnamen nur, wenn er neu ist', () => {
    expect(distinctHostname({ hostname: 'web01', name: 'web01', host: '10.0.0.1' })).toBe('');
    expect(distinctHostname({ hostname: 'web01.intern', name: 'web01', host: '10.0.0.1' })).toBe('web01.intern');
  });
});

describe('Serverdetail: Antworten des Backends', () => {
  it('liest Kernel und Docker-Ports aus dem Status', () => {
    const status = normaliseStatusDetail({
      kernel: {
        running: '6.8.12-1-pve',
        managed: true,
        reboot_pending: true,
        installed: [{ name: 'k4', release: '6.8.12-4-pve' }, { name: 'k1', release: '6.8.12-1-pve', running: true }, { name: 'k0', release: '6.5' }, { name: 'kx', release: '6.4' }],
        removable: [{ name: 'kx' }],
      },
      docker_port_exposures: [{ container: 'web', host_ip: '0.0.0.0', host_port: '80', proto: 'tcp' }],
    });
    expect(status.kernel?.reboot_pending).toBe(true);
    expect(kernelStates(status.kernel!)).toEqual(['awaiting', 'running', 'fallback', 'removable']);
    expect(status.exposures).toHaveLength(1);
    expect(normaliseStatusDetail(null)).toEqual({ kernel: null, exposures: [] });
  });

  it('liest den LCM-Host-Status und wählt die Darstellung', () => {
    const status = normaliseLcmHost({ is_lcm_host: true, package_manager: 'apt', trivy_installed: true, scanner: { available: true, version: '0.67.2', freshness: 'fresh' } });
    expect(status.scanner?.version).toBe('0.67.2');
    expect(lcmHostMode(status)).toBe('setup');
    expect(lcmHostMode({ ...status, package_manager: 'dnf' })).toBe('not-apt');
    expect(lcmHostMode({ ...status, in_container: true })).toBe('container');
    expect(normaliseLcmHost({}).scanner).toBeNull();
  });

  it('übernimmt is_lcm_host aus der Serverliste', () => {
    expect(normaliseServer({ is_lcm_host: true }).is_lcm_host).toBe(true);
    expect(normaliseServer({}).is_lcm_host).toBe(false);
  });

  it('filtert offene Konsolen auf diesen Server', () => {
    const raw = [{ server_id: 3, actor: 'admin', since: 'x' }, { server_id: 4, actor: 'bob', since: 'y' }];
    expect(normaliseConsoles(raw, 3)).toEqual([{ server_id: 3, actor: 'admin', since: 'x' }]);
  });
});

describe('Serverdetail: Gruppen zuordnen', () => {
  it('berechnet, was hinzukommt und was wegfällt', () => {
    expect(groupChanges([1, 2], [2, 3])).toEqual({ add: [3], remove: [1] });
    expect(groupChanges([1], [1])).toEqual({ add: [], remove: [] });
  });

  it('filtert nach Namen ohne Groß-/Kleinschreibung', () => {
    const groups = [{ name: 'Produktion' }, { name: 'Staging' }];
    expect(filterByName(groups, 'prod')).toEqual([{ name: 'Produktion' }]);
    expect(filterByName(groups, '  ')).toEqual(groups);
  });
});

describe('Serverdetail: App-Aktionen', () => {
  it('ordnet Aktionen der App zu wie die App-Liste (ID, sonst Slug)', () => {
    const actions = normaliseAppActions({ detected: [{ id: 7, slug: 'nextcloud', can_backup: true, can_update: true }, { slug: 'gitea', can_update: true }] });
    expect(actions.get('7')).toEqual({ slug: 'nextcloud', can_backup: true, can_update: true });
    expect(actions.get('gitea')?.can_backup).toBe(false);
  });
});

describe('hasConsole', () => {
  const support = (console: Partial<AgentFeature>, state: AgentSupport['state'] = 'ok'): AgentSupport => ({
    state,
    agent_version: '2.3.0',
    server_version: '2.4.0',
    min_version: '2.0.0',
    protocol: 1,
    update_recommended: false,
    needs_version: '',
    behind: false,
    rolled_back: '',
    features: { console: { supported: false, reason: '', needs_version: '', ...console } },
  });
  const server = { os_id: 'debian', transport: 'ssh', console_disabled: false, agent_support: null as AgentSupport | null, agent_version: '2.1.0' };

  it('gibt es über SSH und über einen Agenten, den das Backend als fähig meldet', () => {
    expect(hasConsole(server)).toBe(true);
    expect(hasConsole({ ...server, transport: 'agent', agent_support: support({ supported: true }) })).toBe(true);
  });

  it('gibt es nicht über ältere oder abgeschaltete Agenten, auf Geräten und wenn sie abgeschaltet ist', () => {
    expect(hasConsole({ ...server, transport: 'agent' })).toBe(false);
    expect(hasConsole({ ...server, transport: 'agent', agent_support: support({ reason: 'outdated', needs_version: '2.2.0' }) })).toBe(false);
    expect(hasConsole({ ...server, transport: 'agent', agent_support: support({ reason: 'disabled' }) })).toBe(false);
    expect(hasConsole({ ...server, os_id: 'routeros' })).toBe(false);
    expect(hasConsole({ ...server, console_disabled: true })).toBe(false);
  });

  it('nennt beim Agenten den Grund samt nötiger Version', () => {
    const outdated = { ...server, transport: 'agent', agent_support: support({ reason: 'outdated', needs_version: '2.2.0' }) };
    expect(agentConsoleBlock(outdated)).toEqual({ key: 'serverDetail.agent.needs', params: { version: '2.2.0' } });
    const tooOld = { ...server, transport: 'agent', agent_support: support({ reason: 'below_minimum', needs_version: '2.2.0' }, 'unsupported') };
    expect(agentConsoleBlock(tooOld)).toEqual({ key: 'serverDetail.agent.needs', params: { version: '2.2.0' } });
    const disabled = { ...server, transport: 'agent', agent_support: support({ reason: 'disabled' }) };
    expect(agentConsoleBlock(disabled)).toEqual({ key: 'errors.terminal.agent_disabled', params: {} });
    expect(agentConsoleBlock({ ...server, transport: 'agent', agent_support: support({ supported: true }) })).toBeNull();
    expect(agentConsoleBlock(server)).toBeNull();
    expect(agentConsoleBlock({ ...outdated, agent_version: '' })).toBeNull();
  });
});

describe('normaliseAgentSupport', () => {
  it('liest die Antwort des Backends', () => {
    const support = normaliseAgentSupport({
      state: 'outdated',
      agent_version: '2.0.0',
      server_version: '2.4.0',
      min_version: '2.0.0',
      protocol: 1,
      update_recommended: true,
      needs_version: '2.4.0',
      features: { console: { supported: false, reason: 'outdated', needs_version: '2.2.0' }, liveness: { supported: true } },
    });
    expect(support?.state).toBe('outdated');
    expect(support?.update_recommended).toBe(true);
    expect(support?.features.console).toEqual({ supported: false, reason: 'outdated', needs_version: '2.2.0' });
    expect(support?.features.liveness).toEqual({ supported: true, reason: '', needs_version: '' });
  });

  it('kennt nur bekannte Zustände und ist bei SSH-Servern leer', () => {
    expect(normaliseAgentSupport({ state: 'neu-erfunden' })?.state).toBe('');
    expect(normaliseAgentSupport(undefined)).toBeNull();
  });

  it('erkennt einen Agenten unter der Mindestversion', () => {
    expect(agentUnsupported({ agent_support: normaliseAgentSupport({ state: 'unsupported' }) })).toBe(true);
    expect(agentUnsupported({ agent_support: normaliseAgentSupport({ state: 'outdated' }) })).toBe(false);
    expect(agentUnsupported({ agent_support: null })).toBe(false);
  });
});

describe('normaliseAgentLink', () => {
  it('liest die Verbindungsbilanz des Agents', () => {
    expect(normaliseAgentLink({ connects: 4, disconnects: 3, unintended_last_hour: 2, last_cause: 'ping', last_cause_at: '2026-11-24T10:00:00Z' })).toEqual({
      connects: 4,
      disconnects: 3,
      unintended_last_hour: 2,
      last_cause: 'ping',
    });
  });

  it('ist bei SSH-Servern leer und füllt Lücken mit Null', () => {
    expect(normaliseAgentLink(undefined)).toBeNull();
    expect(normaliseAgentLink({})).toEqual({ connects: 0, disconnects: 0, unintended_last_hour: 0, last_cause: '' });
  });

  it('hängt am Server als agent_link', () => {
    expect(normaliseServer({ id: 1, agent_link: { unintended_last_hour: 6, last_cause: 'network' } }).agent_link?.unintended_last_hour).toBe(6);
    expect(normaliseServer({ id: 1 }).agent_link).toBeNull();
  });
});

describe('summariseExposures', () => {
  const e = (container: string, host_port: string, host_ip = '0.0.0.0', proto = 'tcp') => ({ container, host_ip, host_port, proto });

  it('counts a port once for IPv4 and IPv6 and groups by container', () => {
    const summary = summariseExposures([e('web', '80'), e('web', '80', '::'), e('web', '443'), e('db', '5432')]);
    expect(summary.count).toBe(3);
    expect(summary.unbound).toBe(3);
    expect(summary.groups).toEqual([
      { container: 'web', ports: [{ port: '80/tcp', addresses: [] }, { port: '443/tcp', addresses: [] }] },
      { container: 'db', ports: [{ port: '5432/tcp', addresses: [] }] },
    ]);
  });

  it('counts every port of a range', () => {
    const summary = summariseExposures([e('pbx', '10000-10099', '0.0.0.0', 'udp'), e('pbx', '10000-10099', '::', 'udp'), e('pbx', '80')]);
    expect(summary.count).toBe(101);
    expect(summary.unbound).toBe(101);
  });

  it('keeps the binding per port, so an open port is not hidden behind a bound one', () => {
    const summary = summariseExposures([e('web', '80'), e('web', '5432', '127.0.0.1')]);
    expect(summary.count).toBe(2);
    expect(summary.unbound).toBe(1);
    expect(summary.groups).toEqual([
      { container: 'web', ports: [{ port: '80/tcp', addresses: [] }, { port: '5432/tcp', addresses: ['127.0.0.1'] }] },
    ]);
  });
});
