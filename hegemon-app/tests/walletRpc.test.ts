import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { WalletActionButton } from '../src/components/WalletActionButton';
import { WalletRpcTarget, type WalletRpcObservation, type ProfileSummary } from '../src/lib/walletRpc';
import type { NodeSummary, WalletStatus } from '../src/types';

const profile = { wsUrl: 'ws://localhost:9944', httpUrl: 'http://localhost:9944' };
const corrected = 'http://127.0.0.1:9955';
const genesisHash = 'ab'.repeat(32);
const status: WalletStatus = {
  walletMode: 'full', genesisHash, primaryAddress: '', lastSyncedHeight: 1, balances: [], pending: []
};
const online = { reachable: true, genesisHash, updatedAt: new Date().toISOString() } as NodeSummary;
const mismatch = { ...online, genesisHash: 'cd'.repeat(32) };
const offline = { ...online, reachable: false, genesisHash: null };

describe('wallet RPC checks and action buttons', () => {
  it.each([mismatch, offline])('uses the checked edit independently of the selected profile ($reachable)', async (node) => {
    const selected: ProfileSummary = { ...node, rpcUrl: 'http://localhost:9944/' };
    const target = new WalletRpcTarget(profile, corrected);
    let observation: WalletRpcObservation | null = null;
    const read = vi.fn(async () => online);
    const apply = (value: WalletRpcObservation) => { observation = value; };
    const render = () => {
      const access = target.access(status, selected, observation);
      return ['Sync', 'Queue sync', 'Send', 'Create disclosure', 'Verify disclosure'].map(label =>
        renderToStaticMarkup(createElement(WalletActionButton, { access, disabled: false }, label)));
    };
    expect(new WalletRpcTarget(profile, profile.wsUrl).access(status, selected).blocked).toBeTruthy();
    for (const html of render()) expect(html).toContain('disabled=""');
    expect(read).not.toHaveBeenCalled();
    const verification = target.check(status, read, () => target, apply);
    for (const html of render()) expect(html).toContain('disabled=""');
    expect((await verification).httpUrl).toBe(corrected + '/');
    expect(read).toHaveBeenCalledWith(expect.objectContaining({ httpUrl: corrected + '/' }));
    for (const html of render()) expect(html).not.toContain('disabled=');
    expect(target.access(status, selected, observation).summary).toBe(online);
    await expect(target.check(status, async () => node, () => target, apply)).rejects.toThrow();
    for (const html of render()) expect(html).toContain('disabled=""');
  });

  it('invalidates an in-flight check and a saved observation even after editing back to the same URL', async () => {
    let current = new WalletRpcTarget(profile, corrected);
    const previous = current;
    const observe = vi.fn();
    const checked = previous.check(status, async () => online, () => current, observe);
    current = new WalletRpcTarget(profile, corrected);
    await expect(checked).rejects.toThrow(/changed/);
    expect(observe).not.toHaveBeenCalled();
    expect(current.access(status, undefined, { target: previous, summary: online }).blocked).toMatch(/Check/);
    const selected = new WalletRpcTarget(profile, profile.wsUrl);
    expect(selected.access(status, { ...online, rpcUrl: corrected + '/' }).summary).toBeNull();
  });

  it('keeps a legacy reset explicit even on a checked edit and re-evaluates a newly pinned wallet', async () => {
    const target = new WalletRpcTarget(profile, corrected);
    const selected = { ...online, rpcUrl: 'http://localhost:9944/' };
    const apply = vi.fn();
    const read = async () => mismatch;
    await expect(target.check(status, read, () => target, apply)).rejects.toThrow(/Genesis mismatch/);
    const observed = apply.mock.calls[0][0];
    expect(target.access(status, selected, observed).mismatch).toBe(true);
    await expect(target.check(status, read, () => target, apply, 'legacy-reset')).resolves.toMatchObject({
      httpUrl: corrected + '/'
    });
    expect(target.access(status, selected, observed).blocked).toBeTruthy();
    const pinned = { ...status, native: { genesisHash, notes: null, attempts: null,
      balance: { available: false as const, watch_only: false, synced_height: null, synced_hash: null, birthday_height: null }
    } };
    await expect(target.check(pinned, read, () => target, apply, 'legacy-reset')).rejects.toThrow(/legacy wallet/);
  });

  it.each(['', 'http://example.org', 'http://name@localhost:9955'])('never probes rejected input %s', async (url) => {
    const target = new WalletRpcTarget(profile, url);
    const read = vi.fn(async () => online);
    expect(target.access(status).blocked).toBeTruthy();
    await expect(target.check(status, read, () => target, vi.fn())).rejects.toThrow();
    expect(read).not.toHaveBeenCalled();
  });
});
