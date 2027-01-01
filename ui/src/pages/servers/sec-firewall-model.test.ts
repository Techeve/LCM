import { describe, expect, it } from 'vitest';
import type { ListeningPort } from '../../api/servers-security';
import { emptyFirewallRow } from '../groups/rule-model';
import { hasEditorErrors, initialRows, listeningLabel, listeningSuggestions, openingText, openPortsSummary, ownPorts, ruleFromListening, rulesPayload, sshLocksOut, sshPayload, sshSourceErrors, withLcmAddress } from './sec-firewall-model';
import { emptyInstallForm, installPayload } from './sec-tool-install';
import { chosenTargets } from './sec-harden';

const port = (p: Partial<ListeningPort>): ListeningPort => ({ port: 80, proto: 'tcp', bind: '0.0.0.0', ip_version: 'v4', process: '', lcm_roles: [], ...p });
const words: Record<string, string> = {
  'serverSecurity.firewall.listening.role.ui': 'GUI',
  'serverSecurity.firewall.listening.role.agent': 'Agent',
  'serverSecurity.firewall.listening.role.mcp': 'MCP',
  'serverSecurity.firewall.listening.role.acme': "Let's Encrypt (HTTP-01)",
};
const tr = (key: string) => words[key] ?? key;

describe('initialRows', () => {
  it('prefers the stored rules and falls back to the old port list', () => {
    expect(initialRows({ firewallRules: '[{"port":443,"proto":"udp"}]', firewallFound: '', firewallPorts: '80' }).map((r) => `${r.port}/${r.proto}`)).toEqual(['443/udp']);
    expect(initialRows({ firewallRules: '', firewallFound: '', firewallPorts: '80, 443' }).map((r) => r.port)).toEqual(['80', '443']);
    expect(initialRows({ firewallRules: '[]', firewallFound: '', firewallPorts: '' })).toEqual([]);
  });

  it('takes the rules read from the server, without the ones LCM sets for itself', () => {
    const found = '[{"port":51820,"proto":"udp","source_ips":["10.0.0.0/8"],"comment":"VPN"},{"port":9310,"proto":"tcp","comment":"LCM selbst: GUI"}]';
    expect(initialRows({ firewallRules: '[]', firewallFound: found, firewallPorts: '9310,51820' })).toMatchObject([{ port: '51820', proto: 'udp', source_ips: '10.0.0.0/8', comment: 'VPN' }]);
    expect(initialRows({ firewallRules: '', firewallFound: '[]', firewallPorts: '9310' })).toEqual([]);
  });
});

describe('listeningSuggestions', () => {
  it('leaves out SSH, Docker, covered ports and the second wildcard socket', () => {
    const listening = [
      port({ port: 22, process: 'sshd' }),
      port({ port: 8080, process: 'docker-proxy' }),
      port({ port: 10005, proto: 'udp', process: 'docker-proxy' }),
      port({ port: 80, process: 'nginx' }),
      port({ port: 443, process: 'nginx' }),
      port({ port: 443, bind: '::', ip_version: 'v6', process: 'nginx' }),
      port({ port: 53, proto: 'udp', bind: '127.0.0.53', process: 'systemd-resolve' }),
    ];
    const rows = [{ ...emptyFirewallRow(), port: '80' }];
    expect(listeningSuggestions(listening, rows, 22, [{ from: 8080, to: 8080 }, { from: 10000, to: 10100 }]).map((l) => `${l.port}/${l.proto}`)).toEqual(['443/tcp', '53/udp']);
  });

  it('does not suggest the ports LCM keeps open itself', () => {
    const listening = [port({ port: 9310, lcm_roles: ['ui'] }), port({ port: 80, lcm_roles: ['acme'] }), port({ port: 9100, process: 'node_exporter' })];
    expect(listeningSuggestions(listening, [], 22, []).map((l) => l.port)).toEqual([9100]);
  });

  it('turns a suggestion into a rule with the service as note', () => {
    expect(ruleFromListening(port({ port: 9100, bind: '10.0.0.1', ip_version: 'v4', process: 'node_exporter' }))).toMatchObject({ port: '9100', proto: 'tcp', ip_version: 'v4', comment: 'node_exporter' });
    expect(ruleFromListening(port({ bind: '::', ip_version: 'v6' })).ip_version).toBe('any');
  });
});

describe('listeningLabel', () => {
  it('names the LCM interfaces on a port and falls back to the process', () => {
    expect(listeningLabel(port({ port: 9310, process: 'lcm', lcm_roles: ['ui'] }), tr)).toBe('LCM GUI');
    expect(listeningLabel(port({ port: 443, process: 'lcm', lcm_roles: ['ui', 'agent', 'mcp'] }), tr)).toBe('LCM GUI · Agent · MCP');
    expect(listeningLabel(port({ port: 80, lcm_roles: ['acme'] }), tr)).toBe("LCM Let's Encrypt (HTTP-01)");
    expect(listeningLabel(port({ port: 9100, process: 'node_exporter' }), tr)).toBe('node_exporter');
  });

  it('uses the label as the rule note', () => {
    expect(ruleFromListening(port({ port: 9320, process: 'lcm', lcm_roles: ['agent'] }), tr).comment).toBe('LCM Agent');
    expect(ruleFromListening(port({ port: 9100, process: 'node_exporter' }), tr).comment).toBe('node_exporter');
  });
});

describe('ownPorts', () => {
  it('lists each LCM port once and leaves out the ones with an own rule', () => {
    const listening = [port({ port: 9310, lcm_roles: ['ui'] }), port({ port: 9310, bind: '::', lcm_roles: ['ui'] }), port({ port: 9320, lcm_roles: ['agent'] }), port({ port: 9100 })];
    expect(ownPorts(listening, []).map((l) => l.port)).toEqual([9310, 9320]);
    expect(ownPorts(listening, [{ ...emptyFirewallRow(), port: '9310' }]).map((l) => l.port)).toEqual([9320]);
  });
});

describe('SSH sources', () => {
  it('warns only when own addresses restrict SSH without the LCM address', () => {
    expect(sshLocksOut({ allowlist_ids: [], source_ips: '' }, '10.0.0.2')).toBe(false);
    expect(sshLocksOut({ allowlist_ids: [], source_ips: '192.168.1.0/24' }, '10.0.0.2')).toBe(true);
    expect(sshLocksOut({ allowlist_ids: [], source_ips: '192.168.1.0/24, 10.0.0.2' }, '10.0.0.2')).toBe(false);
    expect(sshLocksOut({ allowlist_ids: [4], source_ips: '192.168.1.0/24' }, '10.0.0.2')).toBe(false);
    expect(sshLocksOut({ allowlist_ids: [], source_ips: '192.168.1.0/24' }, '')).toBe(false);
  });

  it('adds the LCM address once', () => {
    const once = withLcmAddress({ allowlist_ids: [], source_ips: '1.2.3.4' }, '10.0.0.2');
    expect(once.source_ips).toBe('1.2.3.4, 10.0.0.2');
    expect(withLcmAddress(once, '10.0.0.2')).toBe(once);
    expect(sshPayload(once)).toEqual({ allowlist_ids: [], source_ips: ['1.2.3.4', '10.0.0.2'] });
  });
});

describe('payload and validation', () => {
  it('leaves empty sources and notes out', () => {
    const rows = [
      { ...emptyFirewallRow(), port: '443', comment: ' Shop ' },
      { ...emptyFirewallRow(), port: '53', proto: 'udp' as const, ip_version: 'v4' as const, allowlist_ids: [2], source_ips: '10.0.0.0/8' },
    ];
    expect(rulesPayload(rows)).toEqual([
      { port: 443, proto: 'tcp', ip_version: 'any', comment: 'Shop' },
      { port: 53, proto: 'udp', ip_version: 'v4', allowlist_ids: [2], source_ips: ['10.0.0.0/8'] },
    ]);
    expect(openPortsSummary(rows, 22)).toBe('22/tcp, 443/tcp, 53/udp');
  });

  it('sends a TCP/UDP row as two rules and shows it as one entry', () => {
    const rows = [{ ...emptyFirewallRow(), port: '53', proto: 'both' as const }];
    expect(rulesPayload(rows)).toEqual([
      { port: 53, proto: 'tcp', ip_version: 'any' },
      { port: 53, proto: 'udp', ip_version: 'any' },
    ]);
    expect(openPortsSummary(rows, 22)).toBe('22/tcp, 53/tcp+udp');
  });

  it('counts a TCP/UDP row as covering the listening socket of both protocols', () => {
    const rows = [{ ...emptyFirewallRow(), port: '53', proto: 'both' as const }];
    const listening = [port({ port: 53, proto: 'udp' }), port({ port: 53, proto: 'tcp' })];
    expect(listeningSuggestions(listening, rows, 22, [])).toEqual([]);
  });

  it('names what is wrong with the SSH sources', () => {
    expect(sshSourceErrors({ source_ips: '10.0.0.1, host.lan' }).badSources).toEqual(['host.lan']);
    expect(sshSourceErrors({ source_ips: '10.0.0.1, 2001:db8::/32' }).sources).toBe(false);
  });

  it('finds bad ports and bad SSH sources', () => {
    const ok = { allowlist_ids: [], source_ips: '10.0.0.1' };
    expect(hasEditorErrors([{ ...emptyFirewallRow(), port: '80' }], ok)).toBe(false);
    expect(hasEditorErrors([{ ...emptyFirewallRow(), port: '70000' }], ok)).toBe(true);
    expect(hasEditorErrors([], { allowlist_ids: [], source_ips: 'not-an-ip' })).toBe(true);
  });
});

describe('security tool install', () => {
  it('sends only what the chosen tool understands', () => {
    const form = { ...emptyInstallForm('10.0.0.2'), tool: 'fail2ban' as const, allowlistIds: [1] };
    expect(installPayload(form)).toEqual({ tool: 'fail2ban', allowlist_ips: ['10.0.0.2'], allowlist_ids: [1] });
    expect(installPayload({ ...form, tool: 'crowdsec', lapiMode: 'remote', lapiId: 7 })).toEqual({
      tool: 'crowdsec',
      allowlist_ips: ['10.0.0.2'],
      allowlist_ids: [1],
      bouncer: true,
      collections: ['crowdsecurity/sshd'],
      lapi_mode: 'remote',
      lapi_id: 7,
    });
    expect(installPayload({ ...form, tool: 'crowdsec' })).not.toHaveProperty('lapi_id');
    expect(installPayload({ ...form, tool: 'ssh-2fa' })).toBeNull();
  });
});

describe('chosenTargets', () => {
  it('hardens the ticked suggestions with the group of their contents', () => {
    const suggestions = [
      { path: '/srv', mode: '755', group: 'root', serviceGroup: 'www-data', kind: 'data' as const },
      { path: '/opt', mode: '755', group: 'root', serviceGroup: '', kind: 'data' as const },
    ];
    expect(chosenTargets(suggestions, ['/srv'])).toEqual([{ path: '/srv', group: 'www-data', unit: '' }]);
  });
});

describe('openingText', () => {
  const say = (kind: string, entry: string) => openingText({ kind, entry, ssh: false }, (key, params) => `${key.split('.').pop()} ${JSON.stringify(params)}`);

  it('describes forwards, source ports and protocols', () => {
    expect(say('forward-port', 'port=80:proto=tcp:toport=8080:toaddr=')).toBe('forwardPort {"port":"80/tcp","toport":"8080","address":""}');
    expect(say('forward-port', 'port=80:proto=tcp:toport=:toaddr=10.0.0.5')).toMatch(/^forwardAddress /);
    expect(say('forward-port', 'port=80:proto=tcp:toport=8080:toaddr=fd00::5')).toBe('forwardBoth {"port":"80/tcp","toport":"8080","address":"fd00::5"}');
    expect(say('source-port', '53/udp')).toBe('sourcePort {"entry":"53/udp"}');
    expect(say('protocol', 'gre')).toBe('protocol {"entry":"gre"}');
    expect(say('target', 'ACCEPT')).toBe('target {"entry":"ACCEPT"}');
    expect(say('forward-port', 'something else')).toBe('something else');
  });
});
