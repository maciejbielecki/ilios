import { describe, expect, it } from 'vitest';
import type { Agent, AgentUpdate } from '../../api/types';
import { compareVersions, updateProgress, updateTrouble } from './updateProgress';

const agent = (id: string, agent_version: string, x: Partial<Agent> = {}) =>
  ({ id, name: id, os_family: 'windows', arch: 'x86_64', status: 'active', online: true, agent_version, ...x }) as Agent;
const build = (version: string, x: Partial<AgentUpdate> = {}) => ({ version, os: 'windows', arch: 'x86_64', package: 'msi', enabled: true, ...x }) as AgentUpdate;

describe('agent update progress', () => {
  it.each([
    ['1.2.10', '1.2.9', 1],
    ['1.0.0-rc1', '1.0.0', -1],
    ['v1.0', '1.0.0', 0],
    ['1.0.0+build5', '1.0.0', 0],
    ['1.0.0-rc1', '1.0.0-rc2', -1],
  ])('compares %s with %s like the server', (a, b, want) => expect(compareVersions(a, b)).toBe(want));

  it('counts active agents against the newest offered build of their system type', () => {
    const p = updateProgress(
      [
        agent('new', '0.2.0'),
        agent('old', '0.1.0'),
        agent('away', '0.1.0', { online: false }),
        agent('gone', '0.1.0', { status: 'revoked' }),
        agent('linux', '0.1.0', { os_family: 'linux' }),
      ],
      [build('0.1.5'), build('0.2.0'), build('0.3.0', { enabled: false })],
    );
    expect(p.updated.map((a) => a.id)).toEqual(['new']);
    expect(p.waiting.map((a) => a.id)).toEqual(['old']);
    expect(p.offline.map((a) => a.id)).toEqual(['away']);
  });

  it('reads what the agent reports, and ignores errors about other things', () => {
    expect(updateTrouble('update 0.2.0 available — manual installation required (msi package; set update.allow_package_updates = true to install automatically)')).toBe('manual');
    expect(updateTrouble('update 0.2.0 rejected and deleted: bad signature')).toBe('failed');
    expect(updateTrouble('connection failed')).toBeNull();
    expect(updateTrouble(undefined)).toBeNull();
  });
});
