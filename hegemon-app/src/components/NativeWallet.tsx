import { useState } from 'react';
import type { NativeAttempt, NativeBalance, NativeNote, WalletSyncResult } from '../types';
import { walletHistoryPageSize } from '../lib/config';
import { formatHash, formatNumber } from '../lib/format';
import { formatHgnAtoms } from '../lib/nativeWallet';

type NativeProps = {
  balance: NativeBalance;
  current: boolean;
  notes: NativeNote[] | null;
  attempts: NativeAttempt[] | null;
  sync: WalletSyncResult | null;
};

const attemptState: Record<NativeAttempt['status'], string> = {
  Prepared: 'Prepared',
  Candidate: 'Candidate',
  SubmissionUncertain: 'Submission uncertain',
  Submitted: 'Submitted',
  Abandoned: 'Abandoned'
};

function AttemptRow({ attempt }: { attempt: NativeAttempt }) {
  const mined = attempt.mined_in;
  const created = attempt.created_at_ms;
  return (
    <div className="wallet-history-row">
      <div className="wallet-history-row-main">
        <strong>{mined ? 'Included' : attemptState[attempt.status]}</strong>
        <span>{created === null ? 'Time unknown' : new Date(created).toLocaleString()}</span>
        <em>{attempt.inputs_consumed ? 'Inputs spent' : attempt.reservation_active ? 'Inputs reserved' : 'No reservation'}</em>
      </div>
      <div className="wallet-history-row-meta">
        {mined && <span title={mined.block_hash}>Block {formatNumber(mined.height)} · {formatHash(mined.block_hash)}</span>}
        {attempt.tx_id && <span className="mono" title={attempt.tx_id}>Transaction {formatHash(attempt.tx_id)}</span>}
        <span className="mono" title={attempt.attempt_id}>Local attempt {formatHash(attempt.attempt_id)}</span>
      </div>
    </div>
  );
}

function NoteRow({ note }: { note: NativeNote }) {
  const value = note.asset_id === '0' ? formatHgnAtoms(note.atoms) : `${note.atoms} units · asset ${note.asset_id}`;
  const state = note.spent ? 'Spent' : note.reserved ? 'Reserved' : 'Unspent';
  return (
    <div className="wallet-history-row">
      <div className="wallet-history-row-main">
        <strong>{note.kind === 'accumulator' ? 'Bookkeeping' : value}</strong>
        <span>{state} · {note.kind}</span>
      </div>
      <div className="wallet-history-row-meta">
        <span title={note.created_block_hash}>Block {formatNumber(note.created_height)} · position {formatNumber(note.position)}</span>
        <span className="mono" title={note.commitment}>Commitment {formatHash(note.commitment)}</span>
      </div>
    </div>
  );
}

export function NativeWallet({ balance, current, notes, attempts, sync }: NativeProps) {
  const [limit, setLimit] = useState(walletHistoryPageSize);
  const amounts = [
    ['Reserved', balance.ordinary_reserved],
    ['Immature rewards', balance.immature_coinbase],
    ['Conditional HTLC', balance.htlc],
    ['Conditional policy', balance.policy],
    ['Treasury', balance.treasury_value]
  ] as const;
  const delta = sync?.native;
  return (
    <div className="wallet-history-panel">
      <div className="wallet-history-header">
        <h3>{current ? 'PrivateSpend' : 'Saved PrivateSpend balance and history'}</h3>
        <span title={balance.synced_hash}>Block {formatNumber(balance.synced_height)} · {formatHash(balance.synced_hash)}</span>
      </div>
      <div className="detail-grid">
        {!current && (
          <div className="detail-row">
            <span>Available at saved block</span>
            <span className="mono">{formatHgnAtoms(balance.ordinary_available.atoms)}</span>
          </div>
        )}
        {amounts.map(([label, amount]) => (
          <div key={label} className="detail-row">
            <span>{label}</span>
            <span className="mono">{formatHgnAtoms(amount.atoms)}</span>
          </div>
        ))}
        {balance.next_maturity_height !== null && (
          <div className="detail-row">
            <span>Next reward eligible at block</span>
            <span className="mono">{formatNumber(balance.next_maturity_height)}</span>
          </div>
        )}
        {balance.accumulator_notes > 0 && (
          <div className="detail-row">
            <span>Bookkeeping notes</span>
            <span className="mono">{formatNumber(balance.accumulator_notes)}</span>
          </div>
        )}
        {Object.entries(balance.non_native).map(([asset, amount]) => (
          <div key={asset} className="detail-row">
            <span>Asset {asset}</span>
            <span className="mono">{amount.atoms} units</span>
          </div>
        ))}
      </div>
      {balance.restore_search && (
        <p className="mt-3 text-xs text-surfaceMuted">
          Restore includes address indices {balance.restore_search.start} through {balance.restore_search.end}.
          Other unregistered addresses may still need a wider search.
        </p>
      )}
      {delta && (
        <p className="mt-3 text-xs text-surfaceMuted">
          Last sync to {formatNumber(sync.newHeight)} · {delta.blocks} blocks scanned · {delta.detachedBlocks} detached ·{' '}
          {delta.recovered} notes recovered · {delta.spent} spent
        </p>
      )}
      <div className="wallet-history-grid">
        <section className="wallet-history-section">
          <header><h4>Notes including change</h4><span>{formatNumber(notes?.length)}</span></header>
          <div className="wallet-history-list">
            {notes?.length ? notes.slice(-limit).reverse().map(note => <NoteRow key={note.position} note={note} />)
              : <p className="wallet-history-empty">{notes ? 'No notes at this block.' : 'Note history unavailable.'}</p>}
          </div>
        </section>
        <section className="wallet-history-section">
          <header><h4>Payment attempts</h4><span>{formatNumber(attempts?.length)}</span></header>
          <div className="wallet-history-list">
            {attempts?.length ? attempts.slice(-limit).reverse().map(attempt =>
              <AttemptRow key={attempt.attempt_id} attempt={attempt} />)
              : <p className="wallet-history-empty">{attempts ? 'No local attempts.' : 'Attempt history unavailable.'}</p>}
          </div>
        </section>
      </div>
      {Math.max(notes?.length ?? 0, attempts?.length ?? 0) > limit && (
        <button className="wallet-history-load-more" type="button" onClick={() => setLimit(n => n + walletHistoryPageSize)}>
          Load older activity
        </button>
      )}
    </div>
  );
}
