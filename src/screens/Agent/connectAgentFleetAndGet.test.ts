/**
 * Setup cards let users copy a code into a reviewed local installer.
 * Keep the standalone line builders pinned for other callers.
 *
 * Item 6, fleet (; supersedes 's removal of the fleet lines): fleet is a
 * working instruction on the agent path. A linked agent brings your other agents by running
 * fleet-code and giving the code to the new agent, which connects with it. Since the copy
 * simplification of 2026-10-22 it is a Details row: one sentence, the installed agent script's
 * command (live from the install on), and the MCP tool's name. The npx and CLI forms are not shown.
 * 's promise-only lines stay retired.
 *
 * RED baseline: against the pre-change screen the GET pins fail (it shipped
 * `curl -sSL -X POST -H 'x-provian-token: …'`), and the fleet pins fail against
 * the screen (no fleet row, no fleet copy in any locale).
 */

import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { installLinePs, installLineSh } from '../../core/agents/installLines';

const screenSrc = readFileSync(resolve(__dirname, 'ConnectAgentScreen.tsx'), 'utf8');
const localesDir = resolve(__dirname, '../../i18n/locales');
const localeFiles = readdirSync(localesDir).filter((f) => f.endsWith('.json'));

describe('Connect screen offers codes separately from the installer', () => {
  it('both paths point to the review before offering a code', () => {
    for (const purpose of ['agent', 'device']) {
      expect(screenSrc).toContain(`<SetupCodeCard purpose="${purpose}" token={token}`);
    }
    expect(screenSrc).not.toMatch(/installLineSh|installLinePs|OSCommandBlock|BOOTSTRAP_(AGENT|DEVICE)/);
    const card = screenSrc.slice(screenSrc.indexOf('const SetupCodeCard = ('));
    expect(card).toContain('Linking.openURL(INSTALLER_REVIEW)');
    expect(card.indexOf('onPress={copyCode}')).toBeGreaterThan(card.indexOf('Linking.openURL(INSTALLER_REVIEW)'));
    expect(card).toContain('copySetupCode(purpose, token, RELAY_URL, Clipboard.setStringAsync)');
    expect(card).toContain('show &&');
    expect(card).toContain('connectAgent.copyFailed');
  });

  it('retains compatible standalone helpers for older clients', () => {
    const code = 'PROV-ABCD-2345';
    expect(installLineSh([['PROVIAN_CONNECTION_TOKEN', code]], 'https://api.provian.ai'))
      .toBe(`curl -fsSL https://provian.ai/install.sh | PROVIAN_CONNECTION_TOKEN=${code} sh`);
    expect(installLinePs([['PROVIAN_CONNECTION_TOKEN', code]], 'https://api.provian.ai/'))
      .toBe(`$env:PROVIAN_CONNECTION_TOKEN='${code}'; irm https://provian.ai/install.ps1 | iex`);
    expect(installLineSh([['PROVIAN_SETUP_TOKEN', 'ab'.repeat(32)]], 'https://staging.example'))
      .toBe(`curl -fsSL https://provian.ai/install.sh | PROVIAN_SETUP_TOKEN=${'ab'.repeat(32)} PROVIAN_RELAY_URL=https://staging.example sh`);
  });

  it('RED: never the relay-served script (whose key the relay itself supplies), never shell syntax in a value', () => {
    expect(screenSrc).not.toContain('/v1/bootstrap/agent"');
    expect(screenSrc).not.toContain('/v1/bootstrap/device"');
    expect(() => installLineSh([['PROVIAN_CONNECTION_TOKEN', "x'; rm -rf ~ #"]])).toThrow();
    expect(() => installLinePs([['PROVIAN_CONNECTION_TOKEN', '$(id)']])).toThrow();
  });
});

describe('Connect screen offers fleet as a working instruction ', () => {
  const FLEET_KEYS = ['fleetTitle', 'fleetBody', 'fleetInstalledLabel', 'fleetMcpLabel'];
  const RETIRED_FLEET_KEYS = ['agentFleetLine', 'agentFleetGenesisLine', 'fleetNpxLabel', 'fleetCliLabel', 'fleetNewAgentLine'];

  it('the agent path carries the fleet row under Details, in every state, with the installed command and the MCP tool name', () => {
    const agentPath = screenSrc.slice(screenSrc.indexOf('const AgentPath = ('), screenSrc.indexOf('// ─── Shared building blocks'));
    const details = agentPath.slice(agentPath.indexOf('<DetailsSection'));
    expect(details).toContain("t('connectAgent.fleetTitle')");
    expect(details).toContain('<FleetBody');
    // Outside the ready-state block, so it renders whatever the code's state is.
    expect(agentPath.indexOf('<DetailsSection')).toBeGreaterThan(agentPath.lastIndexOf("state === 'ready' && token && !isExpired"));
    const row = screenSrc.slice(screenSrc.indexOf('const FleetBody = ('), screenSrc.indexOf('const LoadingBlock = ('));
    expect(row).toContain('cmd={AGENT_FLEET_CODE_CMD}');
    expect(row).toContain('{MCP_FLEET_CODE_TOOL}');
    for (const k of ['fleetBody', 'fleetInstalledLabel', 'fleetMcpLabel']) expect(row).toContain(`t('connectAgent.${k}')`);
    // RED: the npx and CLI forms are not shown.
    for (const v of ['NPX_SDK_FLEET_CODE_CMD', 'NPX_CLI_FLEET_CODE_CMD']) expect(screenSrc).not.toContain(v);
  });

  it('every locale carries the fleet copy, translated, and none of the retired lines (12 of 12)', () => {
    expect(localeFiles).toHaveLength(12);
    const en = (JSON.parse(readFileSync(resolve(localesDir, 'en.json'), 'utf8')) as { connectAgent: Record<string, string> }).connectAgent;
    expect(en.fleetBody).toContain('fleet-code');
    for (const file of localeFiles) {
      const json = JSON.parse(readFileSync(resolve(localesDir, file), 'utf8')) as { connectAgent: Record<string, string> };
      for (const k of FLEET_KEYS) expect(json.connectAgent[k], `${file} ${k}`).toBeTruthy();
      if (file !== 'en.json') expect(json.connectAgent.fleetBody, file).not.toBe(en.fleetBody);
      for (const k of RETIRED_FLEET_KEYS) expect(json.connectAgent[k], `${file} ${k}`).toBeUndefined();
    }
  });
});
