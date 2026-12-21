import type { NodeConnection, NodeSummary, NodeSummaryRequest, WalletStatus } from '../types';
import { normalizeLoopbackWalletOneShotRpcEndpoint } from '../../electron/rpcEndpoint';
import { deriveHttpUrl } from './connections';
import { requireWalletTarget, walletGenesisMismatch } from './nativeWallet';

export type ProfileSummary = NodeSummary & { rpcUrl: string };
export type WalletRpcObservation = { target: WalletRpcTarget; summary: NodeSummary | null };

// Each URL edit, profile switch and wallet session gets a new identity, even
// when changing back to the same URL. Typing never starts a request.
export class WalletRpcTarget {
  readonly edited: boolean;
  readonly httpUrl: string;
  readonly issue?: string;

  constructor(profile: Pick<NodeConnection, 'wsUrl' | 'httpUrl'> | null, input: string) {
    this.edited = input.trim() !== profile?.wsUrl.trim();
    try {
      this.httpUrl = normalizeLoopbackWalletOneShotRpcEndpoint(
        this.edited ? input : deriveHttpUrl(input, profile?.httpUrl)
      );
    } catch (error) {
      this.httpUrl = '';
      this.issue = error instanceof Error ? error.message : 'Invalid wallet RPC URL.';
    }
  }

  access(status: WalletStatus | null, selected?: ProfileSummary, observed?: WalletRpcObservation | null) {
    const poll = !this.edited && !this.issue && selected?.rpcUrl === this.httpUrl ? selected : null;
    const checked = observed?.target === this ? observed.summary : null;
    const summary = poll && (!checked || Date.parse(poll.updatedAt) > Date.parse(checked.updatedAt))
      ? poll : checked;
    const mismatch = walletGenesisMismatch(status, summary);
    let blocked = this.issue ?? null;
    if (!blocked && !summary) blocked = this.edited ? 'Check the edited wallet RPC first.' : 'Waiting for wallet RPC.';
    if (!blocked && summary && status) {
      try {
        requireWalletTarget(status, summary);
      } catch (error) {
        blocked = error instanceof Error ? error.message : 'Wallet RPC unavailable.';
      }
    }
    return { summary, blocked, mismatch };
  }

  assertCurrent(current: WalletRpcTarget | null) {
    if (current !== this) throw new Error('Wallet RPC changed. Check the new endpoint.');
  }

  async check(
    status: WalletStatus,
    read: (request: NodeSummaryRequest) => Promise<NodeSummary>,
    current: () => WalletRpcTarget | null,
    observe: (value: WalletRpcObservation) => void,
    action: 'ordinary' | 'legacy-reset' = 'ordinary'
  ) {
    this.assertCurrent(current());
    if (this.issue) throw new Error(this.issue);
    const httpUrl = this.httpUrl;
    let summary: NodeSummary;
    try {
      summary = await read({ connectionId: 'wallet-rpc', label: 'Wallet RPC target', isLocal: false, httpUrl });
    } catch (error) {
      if (current() === this) observe({ target: this, summary: null });
      throw error;
    }
    this.assertCurrent(current());
    observe({ target: this, summary });
    requireWalletTarget(status, summary, action);
    return { httpUrl, summary };
  }
}
