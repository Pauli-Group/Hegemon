import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { NativeWallet } from '../src/components/NativeWallet';
import { canResetLegacyScan, formatHgnAtoms, nativeWalletView, requireWalletTarget, walletGenesisMismatch } from '../src/lib/nativeWallet';
import type { NativeBalance, WalletStatus } from '../src/types';

const genesis = '0x' + '12'.repeat(32);
const best = 'ad'.repeat(32);
const node = {
  reachable: true, genesisHash: genesis, bestNumber: 2459, bestBlock: '0x' + best, isSyncing: false, peers: 3,
  updatedAt: new Date().toISOString()
};
const zero = { atoms: '0', notes: 0 };
const balance: NativeBalance = {
  available: true, watch_only: false, synced_height: 2459, synced_hash: best, birthday_height: null,
  ordinary_available: { atoms: '49999000', notes: 1 },
  ordinary_reserved: { atoms: '100000000', notes: 1 },
  immature_coinbase: { atoms: '500000000', notes: 1 },
  htlc: { atoms: '10000000', notes: 1 }, policy: zero, treasury_value: zero,
  accumulator_notes: 1, next_maturity_height: 2466, blocks_until_next_maturity: 6, non_native: {}
};
function wallet(): WalletStatus {
  return {
    walletMode: 'full', primaryAddress: '', lastSyncedHeight: 10, pending: [],
    balances: [{ assetId: 0, label: 'HGM', total: 33, locked: 4, spendable: 29 }],
    native: { genesisHash: genesis, balance, notes: [], attempts: [] }
  };
}

describe('native HGN display', () => {
  it('uses decimal atoms exactly, including amounts above the JS safe integer limit', () => {
    expect(formatHgnAtoms('1')).toBe('0.00000001 HGN');
    expect(formatHgnAtoms('9007199254740993')).toBe('90071992.54740993 HGN');
    expect(formatHgnAtoms('1e6')).toBe('Unavailable');
    expect(formatHgnAtoms('')).toBe('Unavailable');
  });

  it('uses only available HGN and the native tip even with legacy balances and a different cursor', () => {
    const view = nativeWalletView(wallet(), node);
    expect(view.headline).toBe('0.49999000 HGN');
    expect(view.lag).toBe(0);
    expect(view.current).toBe(true);
    expect(view.balance?.synced_height).toBe(2459);
    expect(nativeWalletView(wallet(), { ...node, bestNumber: 2465 }).lag).toBe(6);
    expect(nativeWalletView(wallet(), null).current).toBe(false);
  });

  it('shows saved notes, attempts and receipts when the selected node has another genesis', () => {
    const saved = wallet();
    const snapshot = saved.native!;
    const localId = '97'.repeat(32);
    const txId = '31'.repeat(48);
    snapshot.attempts = [{
      attempt_id: localId, created_at_ms: null, tx_id: txId, status: 'Submitted',
      reference_parent_height: 2458, last_possible_inclusion: 2500, inputs_consumed: true,
      reservation_active: false, mined_in: { height: 2459, block_hash: best }
    }];
    snapshot.notes = [{
      position: 20, created_height: 2459, created_block_hash: best, kind: 'ordinary', asset_id: '0',
      atoms: '49999000', commitment: 'ca'.repeat(56), spent: false, reserved: false
    }];
    const wrongNode = { ...node, genesisHash: '0x' + best };
    const view = nativeWalletView(saved, wrongNode);
    expect(view).toMatchObject({ current: false, lag: null, headline: '0.49999000 HGN', balance });
    expect(view.detail).toMatch(/saved locally.*genesis mismatch/i);
    const html = renderToStaticMarkup(createElement(NativeWallet, {
      current: view.current, balance: view.balance!, notes: snapshot.notes, attempts: snapshot.attempts, sync: null
    }));
    expect(html).toContain('Saved PrivateSpend balance and history');
    expect(html).toContain('Available at saved block');
    expect(html).toContain('0.49999000 HGN');
    expect(html).toContain('Unspent');
    expect(html).toContain('Included');
    expect(html).toContain(`title="${best}">Block`);
    expect(html).toContain(`title="${localId}">Local attempt`);
    expect(html).toContain(`title="${txId}">Transaction`);
    expect(walletGenesisMismatch(saved, wrongNode)).toBe(true);
    expect(() => requireWalletTarget(saved, wrongNode)).toThrow(/Genesis mismatch/);
  });

  it('checks the actual RPC target independently of the selected node and of native balance support', () => {
    const saved = wallet();
    const legacy = { ...saved, genesisHash: genesis.slice(2), native: undefined };
    for (const status of [saved, legacy]) {
      expect(walletGenesisMismatch(status, node)).toBe(false);
      expect(() => requireWalletTarget(status, node)).not.toThrow();
      expect(() => requireWalletTarget(status, { ...node, genesisHash: best })).toThrow(/Genesis mismatch/);
      expect(() => requireWalletTarget(status, { ...node, genesisHash: null })).toThrow(/Cannot verify/);
      expect(() => requireWalletTarget(status, { ...node, reachable: false })).toThrow(/offline/);
    }
    const conflicted = { ...saved, genesisHash: best };
    expect(walletGenesisMismatch(conflicted, node)).toBe(true);
    expect(nativeWalletView(conflicted, node).current).toBe(false);
    expect(() => requireWalletTarget(conflicted, node)).toThrow(/Genesis mismatch/);
    expect(() => requireWalletTarget({ ...legacy, genesisHash: null }, node)).not.toThrow();
  });

  it('permits only an explicit legacy reset on a verified different chain', () => {
    const oldDaemon = { ...wallet(), genesisHash: genesis, native: undefined };
    const legacy: WalletStatus = {
      ...oldDaemon,
      native: {
        genesisHash: null, notes: null, attempts: null,
        balance: { available: false, watch_only: false, synced_hash: null, synced_height: null, birthday_height: null }
      }
    };
    const wrong = { ...node, genesisHash: best };
    for (const status of [legacy, oldDaemon]) {
      expect(canResetLegacyScan(status)).toBe(true);
      expect(walletGenesisMismatch(status, wrong)).toBe(true);
      expect(() => requireWalletTarget(status, wrong)).toThrow(/Genesis mismatch/);
      expect(() => requireWalletTarget(status, wrong, 'legacy-reset')).not.toThrow();
      expect(() => requireWalletTarget(status, wrong)).toThrow(/Genesis mismatch/);
      expect(() => requireWalletTarget(status, node, 'legacy-reset')).toThrow(/already matches/);
      // The edited RPC now matches even while the selected profile still reports the other chain.
      expect(() => requireWalletTarget(status, node)).not.toThrow();
      expect(() => requireWalletTarget(status, { ...wrong, reachable: false }, 'legacy-reset')).toThrow(/offline/);
      for (const genesisHash of [null, 'bad']) {
        expect(() => requireWalletTarget(status, { ...wrong, genesisHash }, 'legacy-reset')).toThrow(/Cannot verify/);
      }
    }
    for (const status of [
      { ...legacy, genesisHash: null },
      { ...legacy, native: { ...legacy.native!, genesisHash: genesis } },
      { ...legacy, native: { ...legacy.native!, balance } },
      { ...legacy, native: { ...legacy.native!, balance: { ...legacy.native!.balance, synced_hash: best, synced_height: 2459 } } },
      { ...wallet(), genesisHash: genesis }
    ]) {
      expect(canResetLegacyScan(status)).toBe(false);
      expect(() => requireWalletTarget(status, wrong, 'legacy-reset')).toThrow(/Only a legacy wallet/);
    }
  });

  it('keeps offline and stale snapshots readable and allows sync with a reachable matching target', () => {
    const saved = wallet();
    for (const observed of [
      null, { ...node, reachable: false }, { ...node, bestNumber: 2460 },
      { ...node, updatedAt: new Date(Date.now() - 31_000).toISOString() }
    ]) {
      const view = nativeWalletView(saved, observed);
      expect(view).toMatchObject({ current: false, balance, headline: '0.49999000 HGN' });
      expect(view.detail).toContain('Saved');
      expect(walletGenesisMismatch(saved, observed)).toBe(false);
    }
    expect(() => requireWalletTarget(saved, node)).not.toThrow();
    expect(nativeWalletView(saved, node).current).toBe(true);
  });

  it('does not substitute legacy balances for missing, unsupported, watch-only or invalid views', () => {
    const saved = wallet();
    expect(nativeWalletView({ ...saved, native: undefined }, node).balance).toBeNull();
    expect(nativeWalletView({ ...saved, walletMode: 'watch_only' }, node).balance).toBeNull();
    expect(nativeWalletView({ ...saved, native: { ...saved.native!, genesisHash: 'invalid' } }, node).balance).toBeNull();
    expect(nativeWalletView(saved, { ...node, bestBlock: genesis }).balance).toBeNull();
    saved.native!.balance = {
      available: false, watch_only: false, synced_height: null, synced_hash: null, birthday_height: null
    };
    expect(nativeWalletView(saved, node).headline).toBe('Unavailable');
  });

  it('distinguishes an observed zero from a stale snapshot', () => {
    const saved = wallet();
    saved.native!.balance = { ...balance, ordinary_available: zero };
    expect(nativeWalletView(saved, node).headline).toBe('0.00000000 HGN');
    for (const control of [
      null, { ...node, genesisHash: best }, { ...node, bestNumber: 2460 }, { ...node, isSyncing: true }, { ...node, peers: 0 },
      { ...node, updatedAt: new Date(Date.now() - 31_000).toISOString() }
    ]) {
      const view = nativeWalletView(saved, control);
      expect(view.headline).toBe('Awaiting sync');
      expect(view.balance?.ordinary_available).toEqual(zero);
    }
  });

  it('renders independent categories, successful empty sync and local attempts distinct from public IDs', () => {
    const localId = 'bc'.repeat(32);
    const txId = '37'.repeat(48);
    const attempt = {
      attempt_id: localId, created_at_ms: null, tx_id: null, status: 'SubmissionUncertain' as const,
      reference_parent_height: 2458, last_possible_inclusion: 2500, inputs_consumed: false,
      reservation_active: true, mined_in: null
    };
    const view = renderToStaticMarkup(createElement(NativeWallet, {
      current: true, balance: { ...balance, restore_search: { start: 1, end: 16 } },
      attempts: [attempt, {
        ...attempt, status: 'Submitted', attempt_id: 'aa'.repeat(32), tx_id: txId,
        inputs_consumed: true, reservation_active: false, mined_in: { height: 2459, block_hash: best }
      }],
      notes: [{
        position: 5152, created_height: 2459, created_block_hash: best, kind: 'ordinary', asset_id: '0',
        atoms: '49999000', commitment: 'ca'.repeat(56), spent: false, reserved: false
      }],
      sync: {
        newHeight: 2459, commitments: 0, ciphertexts: 0, recovered: 7, spent: 5,
        native: { blocks: 0, detachedBlocks: 0, commitments: 0, ciphertexts: 0, recovered: 0, spent: 0 }
      }
    }));
    expect(view).not.toContain('Saved PrivateSpend');
    expect(view).toContain('Reserved');
    expect(view).toContain('1.00000000 HGN');
    expect(view).toContain('5.00000000 HGN');
    expect(view).toContain('0.10000000 HGN');
    expect(view).toContain('0.49999000 HGN');
    expect(view).toContain('0 notes recovered');
    expect(view).toContain('Restore includes address indices 1 through 16');
    expect(view).toContain('Included');
    expect(view).toContain('Submission uncertain');
    expect(view).toContain('Time unknown');
    expect(view).toContain(`title="${localId}">Local attempt`);
    expect(view).toContain(`title="${txId}">Transaction`);
    expect(view).not.toContain('href=');
  });
});
