import type { Contact, NodeStartOptions, WalletDisclosureRecord, WalletSendResult, WalletStatus } from '../types';
import { currentAddress, hideAddressText, requireAddress } from './address';

export function requireMiningPayout(options: Pick<NodeStartOptions, 'mineOnStart' | 'minerAddress'>) {
  if (options.mineOnStart || options.minerAddress !== undefined) {
    requireAddress(options.minerAddress, 'Miner address');
  }
}

export function requireRecipients(recipients: unknown) {
  if (!Array.isArray(recipients) || !recipients.length) throw new Error('A recipient is required.');
  for (const recipient of recipients) requireAddress(recipient?.address, 'Recipient address');
}

// Invalid destinations in imported history never become receiving suggestions.
// Keep the accounting rows even when their address is unavailable.
function historyRow<T extends { address: string; memo?: string | null }>(row: T): T {
  const address = currentAddress(row.address);
  const memo = row.memo ? hideAddressText(row.memo) : row.memo;
  return { ...row, address, memo };
}

export function visibleWalletStatus(status: WalletStatus): WalletStatus {
  return {
    ...status,
    primaryAddress: status.walletMode === 'full' ? currentAddress(status.primaryAddress) : '',
    pending: status.pending.map(historyRow),
    recent: status.recent?.map(historyRow),
    noteDetails: status.noteDetails?.map(row =>
      historyRow(status.walletMode === 'full' ? row : { ...row, address: '' })) ?? status.noteDetails
  };
}

// Preserve an acknowledgement even if the daemon echoes obsolete metadata.
// Throwing after submission can make a completed operation appear retryable.
export function visibleSendResult(result: WalletSendResult): WalletSendResult {
  return {
    txHash: result.txHash,
    recipients: Array.isArray(result.recipients)
      ? result.recipients.filter(item => currentAddress(item?.address)).map(historyRow)
      : []
  };
}

export function requireSpendingWallet(status: Pick<WalletStatus, 'walletMode' | 'primaryAddress'>) {
  if (status.walletMode !== 'full') throw new Error('Sending requires a full wallet.');
  requireAddress(status.primaryAddress, 'Wallet address');
}

export function visibleDisclosureRecords(records: WalletDisclosureRecord[]) {
  return records.filter(record => currentAddress(record.recipientAddress)).map(record => ({
    ...record,
    memo: record.memo ? hideAddressText(record.memo) : record.memo
  }));
}

export function requireCurrentFields(value: unknown): void {
  if (typeof value === 'string') {
    if (/shca1/i.test(value)) requireAddress(value);
    return;
  }
  if (!value || typeof value !== 'object') return;
  for (const [key, item] of Object.entries(value)) {
    if (/shca1/i.test(key)) throw new Error('Unexpected address in a field name.');
    if (/^(?:recipient_?)?address$/i.test(key)) requireAddress(item);
    else requireCurrentFields(item);
  }
}

export function requireDisclosure(value: unknown) {
  const claim = (value as { claim?: { recipient_address?: unknown } } | null)?.claim;
  requireAddress(claim?.recipient_address, 'Disclosure recipient');
  requireCurrentFields(value);
}

// The only two native copying actions are receiving addresses and disclosures.
export function requireClipboardText(text: unknown) {
  if (typeof text !== 'string' || !text) throw new Error('Clipboard text is required.');
  if (!text.startsWith('{')) return requireAddress(text);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('Expected a disclosure package.');
  }
  requireDisclosure(parsed);
  // Also check raw text before copying (e.g. duplicate JSON keys).
  for (const match of text.matchAll(/shca1[a-z0-9]*/gi)) requireAddress(match[0]);
}

export function visibleContact(contact: Contact): boolean {
  return Boolean(contact && typeof contact.id === 'string' && typeof contact.name === 'string' &&
    currentAddress(contact.address) && Object.entries(contact).every(([key, value]) =>
      key === 'address' || (typeof value === 'string'
        ? !/shca1/i.test(value)
        : value == null || typeof value === 'boolean' || typeof value === 'number')));
}

export function requireContacts(contacts: unknown) {
  if (!Array.isArray(contacts) || !Array.from(contacts).every(visibleContact) ||
      new Set(contacts.map(contact => contact.id)).size !== contacts.length) {
    throw new Error('Each contact needs a current full address in the address field.');
  }
}

export function preserveHiddenContacts(existing: Contact[], replacements: Contact[]): Contact[] {
  requireContacts(replacements);
  const hidden = existing.filter(item => !visibleContact(item));
  if (hidden.some(item => replacements.some(other => other.id === item?.id))) {
    throw new Error('A hidden contact already uses this ID.');
  }
  return [...replacements, ...hidden];
}
