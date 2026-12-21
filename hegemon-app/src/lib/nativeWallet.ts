import type { NativeBalance, NodeSummary, WalletStatus } from '../types';

// Decimal strings cross both JSON and Electron IPC without a floating-point conversion.
export function formatHgnAtoms(atoms: string): string {
  if (typeof atoms !== 'string' || !/^(0|[1-9][0-9]{0,38})$/.test(atoms)) return 'Unavailable';
  const digits = atoms.padStart(9, '0');
  return digits.slice(0, -8) + '.' + digits.slice(-8) + ' HGN';
}

const hash = (s?: string | null) => s?.replace(/^0x/i, '').toLowerCase();

type WalletNode = Pick<NodeSummary, 'reachable' | 'genesisHash' | 'bestNumber' | 'bestBlock' | 'isSyncing' | 'peers' | 'updatedAt'>;
type WalletTarget = Pick<WalletNode, 'reachable' | 'genesisHash'>;

export function walletGenesisMismatch(status?: WalletStatus | null, node?: WalletTarget | null): boolean {
  const native = hash(status?.native?.genesisHash);
  const legacy = hash(status?.genesisHash);
  const expected = native || legacy;
  return Boolean((native && legacy && native !== legacy)
    || (expected && node?.genesisHash && hash(node.genesisHash) !== expected));
}

export function canResetLegacyScan(status?: WalletStatus | null): boolean {
  if (!status || !/^[0-9a-f]{64}$/.test(hash(status.genesisHash) ?? '')) return false;
  const native = status.native;
  return native === undefined || (native.genesisHash === null && native.balance.available === false
    && native.balance.synced_hash === null && native.balance.synced_height === null
    && !native.notes?.length && !native.attempts?.length);
}

// The editable wallet URL can point somewhere other than the last polled node.
export function requireWalletTarget(
  status: WalletStatus, target: WalletTarget, action: 'ordinary' | 'legacy-reset' = 'ordinary'
): void {
  if (!target.reachable) throw new Error('Wallet connection is offline. Check the wallet RPC URL.');
  if ((status.native?.genesisHash || status.genesisHash) && !/^[0-9a-f]{64}$/.test(hash(target.genesisHash) ?? '')) {
    throw new Error('Cannot verify the wallet RPC network. Check the node genesis hash.');
  }
  const mismatch = walletGenesisMismatch(status, target);
  if (action === 'legacy-reset') {
    if (!canResetLegacyScan(status)) throw new Error('Only a legacy wallet can reset its scan.');
    if (!mismatch) throw new Error('The wallet RPC already matches. Use ordinary sync.');
  } else if (mismatch) {
    throw new Error('Genesis mismatch. Choose a node on the wallet network.');
  }
}

type NativeView = {
  balance: NativeBalance | null;
  headline: string;
  detail: string;
  lag: number | null;
  current: boolean;
};

/** A daemon snapshot does not say whether our selected node is at the same tip. */
export function nativeWalletView(status?: WalletStatus | null, node?: WalletNode | null): NativeView {
  const unavailable = (detail: string): NativeView => ({
    balance: null, headline: 'Unavailable', detail, lag: null, current: false
  });
  if (status?.walletMode === 'watch_only') return unavailable('Watch-only wallet');
  const snapshot = status?.native;
  if (!snapshot) return unavailable('Open with an updated walletd');
  const balance = snapshot.balance;
  if (!balance?.available || balance.watch_only || status?.walletMode !== 'full') {
    return unavailable('Sync to load PrivateSpend balances');
  }
  const genesis = hash(snapshot.genesisHash);
  const tip = hash(balance.synced_hash);
  const height = balance.synced_height;
  const amount = formatHgnAtoms(balance.ordinary_available?.atoms);
  if (!genesis || !/^[0-9a-f]{64}$/.test(genesis) || !tip || !/^[0-9a-f]{64}$/.test(tip)
    || !Number.isSafeInteger(height) || height < 0 || amount === 'Unavailable') {
    return unavailable('Invalid wallet snapshot');
  }
  const mismatch = walletGenesisMismatch(status, node);
  const connected = !mismatch && node?.reachable && hash(node.genesisHash) === genesis;
  const lag = connected && typeof node.bestNumber === 'number' ? node.bestNumber - height : null;
  if (lag === 0 && node?.bestBlock && hash(node.bestBlock) !== tip) {
    return unavailable('Block hash changed. Sync again');
  }
  // The node card polls every five seconds. A stalled poll cannot keep a
  // saved wallet labelled as current indefinitely.
  const age = Date.now() - Date.parse(node?.updatedAt ?? '');
  const current = lag === 0 && hash(node?.bestBlock) === tip && node?.isSyncing === false
    && (node?.peers ?? 0) > 0 && age >= 0 && age < 30_000;
  const detail = mismatch ? 'Saved locally · genesis mismatch'
    : current ? 'Matches wallet RPC'
    : lag !== null && lag > 0 ? `Saved · ${lag.toLocaleString()} blocks behind`
    : 'Saved · check sync';
  // Never show a stale zero as a completed scan on the home screen.
  const headline = current || balance.ordinary_available.atoms !== '0' ? amount : 'Awaiting sync';
  return { balance, headline, detail, lag, current };
}
