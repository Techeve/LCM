import { describe, expect, it } from 'vitest';
import {
  AGENT_SYSTEMS,
  agentCommands,
  agentSystemOf,
  dsmBody,
  dsmProblems,
  duplicateOf,
  emptyDsmForm,
  emptyRouterOSForm,
  emptySshForm,
  enrollCommand,
  hostKeyFile,
  hostProblem,
  joinBody,
  modeOf,
  parsePort,
  reconnectBody,
  reconnectIdOf,
  routerOSBody,
  routerOSProblems,
  sshAuthMethods,
  sshProblems,
} from './join-model';

describe('address state', () => {
  it('falls back to SSH for unknown modes', () => {
    expect(modeOf('dsm')).toBe('dsm');
    expect(modeOf('telnet')).toBe('ssh');
    expect(modeOf(null)).toBe('ssh');
  });

  it('accepts only numeric reconnect ids', () => {
    expect(reconnectIdOf('42')).toBe(42);
    expect(reconnectIdOf('4x')).toBeNull();
    expect(reconnectIdOf(null)).toBeNull();
  });
});

describe('sign-in methods', () => {
  it('offers the system SSH key to administrators only', () => {
    expect(sshAuthMethods(['admin'])).toEqual(['password', 'key']);
    expect(sshAuthMethods(['manager'])).toEqual(['password']);
    expect(sshAuthMethods([])).toEqual(['password']);
  });
});

describe('validation', () => {
  it('checks host and port', () => {
    expect(hostProblem('')).toBe('required');
    expect(hostProblem('ssh://web01')).toBe('host');
    expect(hostProblem('web 01')).toBe('host');
    expect(hostProblem('web01.example.com')).toBeUndefined();
    expect(hostProblem('fe80::1%eth0')).toBeUndefined();
    expect(parsePort('22')).toBe(22);
    expect(parsePort('0')).toBeNull();
    expect(parsePort('70000')).toBeNull();
    expect(parsePort('22a')).toBeNull();
  });

  it('needs name, host and login user for SSH, but no password', () => {
    expect(sshProblems(emptySshForm())).toEqual({ name: 'required', host: 'required' });
    expect(sshProblems({ ...emptySshForm(), name: 'web01', host: '10.0.0.5', loginUser: ' ' })).toEqual({ loginUser: 'required' });
    expect(sshProblems({ ...emptySshForm(), host: '10.0.0.5' }, false)).toEqual({});
  });

  it('allows an empty RouterOS password but needs the DSM password', () => {
    expect(routerOSProblems({ ...emptyRouterOSForm(), name: 'r1', host: '192.168.88.1' })).toEqual({});
    expect(dsmProblems({ ...emptyDsmForm(), name: 'nas', host: 'nas.lan', account: 'lcm' })).toEqual({ password: 'required' });
  });
});

describe('request bodies', () => {
  const form = { ...emptySshForm(), name: ' web01 ', host: ' 10.0.0.5 ', port: '2222', password: 'geheim', restricted: true };

  it('sends the confirmed fingerprint and the password only for password login', () => {
    expect(joinBody(form, 'SHA256:abc')).toEqual({
      name: 'web01',
      host: '10.0.0.5',
      port: 2222,
      login_user: 'root',
      login_password: 'geheim',
      auth_method: 'password',
      confirmed_fingerprint: 'SHA256:abc',
      restricted_access: true,
    });
    expect(reconnectBody({ ...form, authMethod: 'key' }, 'SHA256:abc').login_password).toBe('');
    expect(reconnectBody(form, 'x')).not.toHaveProperty('name');
  });

  it('builds RouterOS and DSM bodies', () => {
    const ro = routerOSBody({ ...emptyRouterOSForm(), name: 'r1', host: '192.168.88.1', authMethod: 'key', password: 'x' }, 'SHA256:r');
    expect(ro).toMatchObject({ login_user: 'admin', login_password: '', auth_method: 'key', confirmed_fingerprint: 'SHA256:r', port: 22 });
    expect(dsmBody({ ...emptyDsmForm(), name: 'nas', host: 'nas', account: ' lcm ', password: 'p' }, 'AB:CD')).toEqual({
      name: 'nas',
      host: 'nas',
      port: 5001,
      account: 'lcm',
      password: 'p',
      confirmed_fingerprint: 'AB:CD',
    });
  });
});

describe('duplicateOf', () => {
  const servers = [
    { id: 1, name: 'web01', host: '10.0.0.5', ssh_port: 22 },
    { id: 2, name: 'nat01', host: 'gw.example.com', ssh_port: 2201 },
  ];

  it('blocks the same host and port, only notes the same host on another port', () => {
    expect(duplicateOf(servers, '10.0.0.5', 22).taken?.name).toBe('web01');
    expect(duplicateOf(servers, 'GW.example.com', 2202)).toEqual({ taken: null, sameHost: servers[1] });
    expect(duplicateOf(servers, '10.0.0.6', 22)).toEqual({ taken: null, sameHost: null });
  });

  it('ignores the server that is being reconnected', () => {
    expect(duplicateOf(servers, '10.0.0.5', 22, 1).taken).toBeNull();
  });
});

describe('helpers', () => {
  it('names the host key file for the probed key type', () => {
    expect(hostKeyFile('ssh-ed25519')).toBe('/etc/ssh/ssh_host_ed25519_key.pub');
    expect(hostKeyFile('ecdsa-sha2-nistp256')).toBe('/etc/ssh/ssh_host_ecdsa_key.pub');
    expect(hostKeyFile('ssh-rsa')).toBe('/etc/ssh/ssh_host_rsa_key.pub');
  });

  it('points the agent at its own port and downloads the binary from the UI', () => {
    const where = { origin: 'https://lcm.example.com', protocol: 'https:', hostname: 'lcm.example.com' };
    const commands = agentCommands(where, { port: 9333, url: '' });
    expect(commands.enroll).toBe('sudo lcm-agent enroll https://lcm.example.com:9333 -');
    expect(commands.manual).toContain('https://lcm.example.com/api/v1/agent/download/amd64');
    // sudo sucht auf der RHEL-Familie nicht in /usr/local/bin.
    expect(commands.manual.endsWith(commands.enroll.replace('sudo lcm-agent', 'sudo /usr/local/bin/lcm-agent'))).toBe(true);
    expect(agentCommands(where, { port: 0, url: '' }).enroll).toBe('sudo lcm-agent enroll https://lcm.example.com -');
  });

  it('prefers the agent address from the settings (reverse proxy with its own name)', () => {
    const where = { origin: 'https://lcm.example.com', protocol: 'https:', hostname: 'lcm.example.com' };
    const commands = agentCommands(where, { port: 9333, url: 'https://agent.example.com' });
    expect(commands.enroll).toBe('sudo lcm-agent enroll https://agent.example.com -');
    expect(commands.manual).toContain('https://lcm.example.com/api/v1/agent/download/amd64');
  });

  // Das Token steht nie im Befehl (Prozessliste, sudo-Protokoll). Ohne TLS weist
  // der Agent eine Anmeldung außerhalb des eigenen Rechners sonst ab.
  it('asks for plain http explicitly, except on the machine itself', () => {
    const http = (hostname: string) => ({ origin: `http://${hostname}:9310`, protocol: 'http:', hostname });
    expect(enrollCommand(http('lcm.lan'), { port: 9320, url: '' })).toBe('sudo lcm-agent enroll http://lcm.lan:9320 - --allow-http');
    expect(enrollCommand(http('lcm.lan'), { port: 0, url: 'https://agent.example.com' })).toBe('sudo lcm-agent enroll https://agent.example.com -');
    for (const local of ['localhost', '127.0.0.1', '[::1]']) {
      expect(enrollCommand(http(local), { port: 9320, url: '' })).toBe(`sudo lcm-agent enroll http://${local}:9320 -`);
    }
  });

  it('builds the enroll command with the address of the agent listener', () => {
    const where = { origin: 'https://lcm.example.com', protocol: 'https:', hostname: 'lcm.example.com' };
    expect(enrollCommand(where, { port: 9333, url: '' })).toBe('sudo lcm-agent enroll https://lcm.example.com:9333 -');
    expect(enrollCommand(where, { port: 9333, url: 'https://agent.example.com' })).toBe('sudo lcm-agent enroll https://agent.example.com -');
    expect(enrollCommand(where, { port: 0, url: '' })).toBe('sudo lcm-agent enroll https://lcm.example.com -');
  });

  it('installs the package with the manager of each system, after the same repository setup', () => {
    const where = { origin: 'https://lcm.example.com', protocol: 'https:', hostname: 'lcm.example.com' };
    const install = (system: (typeof AGENT_SYSTEMS)[number]) => agentCommands(where, { port: 0, url: '' }, '', system);
    expect(install('apt').install).toBe('sudo apt install lcm-agent');
    expect(agentCommands(where, { port: 0, url: '' }).install).toBe('sudo apt install lcm-agent');
    expect(install('dnf').install).toBe('sudo dnf install --setopt=disable_excludes=techeve-lcm lcm-agent');
    expect(install('zypper').install).toBe('sudo zypper install lcm-agent');
    expect(install('apk').install).toBe('sudo apk add lcm-agent');
    expect(install('pacman').install).toBe('sudo pacman -Syu lcm-agent');
    for (const system of AGENT_SYSTEMS) {
      expect(install(system).repo).toBe('curl -fsSL https://repo.techeve.de/setup.sh | sudo sh');
      expect(install(system).enroll).toBe('sudo lcm-agent enroll https://lcm.example.com -');
    }
  });

  it('falls back to apt for an unknown system', () => {
    expect(agentSystemOf('pacman')).toBe('pacman');
    expect(agentSystemOf('yum')).toBe('apt');
    expect(agentSystemOf('')).toBe('apt');
  });

  it('accepts the self-signed certificate only together with the key pin of this LCM', () => {
    const where = { origin: 'https://lcm.example.com', protocol: 'https:', hostname: 'lcm.example.com' };
    const target = '-o /usr/local/bin/lcm-agent https://lcm.example.com/api/v1/agent/download/amd64';
    const pinned = agentCommands(where, { port: 0, url: '' }, 'cGluCg==').manual;
    expect(pinned.startsWith(`sudo curl -fLk --pinnedpubkey sha256//cGluCg== ${target} || sudo curl -fL ${target} && `)).toBe(true);
    // Ohne Pin kein -k: dann prüft curl gegen die Systemzertifikate, statt jedes anzunehmen.
    const plain = agentCommands(where, { port: 0, url: '' }).manual;
    expect(plain.startsWith(`sudo curl -fL ${target} && `)).toBe(true);
    expect(plain).not.toMatch(/ -\w*k/);
  });
});
