export type NodeConnectionMode = 'local' | 'remote';
export type NodeParticipationRole = 'full_node' | 'authoring_pool';

export type NodeConnection = {
  id: string;
  label: string;
  mode: NodeConnectionMode;
  participationRole?: NodeParticipationRole;
  wsUrl: string;
  httpUrl?: string;
  dev?: boolean;
  tmp?: boolean;
  basePath?: string;
  rpcPort?: number;
  p2pPort?: number;
  listenAddr?: string;
  seeds?: string;
  maxPeers?: number;
  minerAddress?: string;
  mineThreads?: number;
  miningIntent?: boolean;
  allowRemoteMining?: boolean;
  rpcExternal?: boolean;
  rpcMethods?: 'safe' | 'unsafe';
  rpcCorsAll?: boolean;
  nodeName?: string;
  ciphertextDaRetentionBlocks?: number;
  proofDaRetentionBlocks?: number;
  daStoreCapacity?: number;
};

export type DialogOpenOptions = {
  title?: string;
  defaultPath?: string;
  baseDirectory?: 'home' | 'walletStore';
  buttonLabel?: string;
  filters?: Array<{ name: string; extensions: string[] }>;
  properties?: Array<
    | 'openFile'
    | 'openDirectory'
    | 'multiSelections'
    | 'showHiddenFiles'
    | 'createDirectory'
    | 'promptToCreate'
  >;
};

export type NodeStorageFootprint = {
  totalBytes: number;
  blocksBytes: number;
  stateBytes: number;
  transactionsBytes: number;
  nullifiersBytes: number;
};

export type NodeTelemetry = {
  uptimeSecs: number;
  txCount: number;
  blocksImported: number;
  blocksMined: number;
  memoryBytes: number;
  networkRxBytes: number;
  networkTxBytes: number;
};

export type NodeConfigSnapshot = {
  nodeName: string;
  chainSpecId: string;
  chainSpecName: string;
  chainType: string;
  basePath: string;
  p2pListenAddr: string;
  rpcListenAddr: string;
  rpcMethods: string;
  rpcExternal: boolean;
  bootstrapNodes: string[];
  pqVerbose: boolean;
  maxPeers: number;
};

export type NodePeerSnapshot = {
  peerId: string;
  addr: string;
  connected: boolean;
  protocols?: number[];
};

export type CanonicalCheckpointStatus = {
  network: string;
  seed: string;
  status: 'verified' | 'pending' | 'mismatch' | 'unavailable';
  height: number | null;
  expectedHash: string | null;
  actualHash: string | null;
  detail: string;
};

export type NodeSummary = {
  connectionId: string;
  label: string;
  reachable: boolean;
  isLocal: boolean;
  nodeVersion: string | null;
  peers: number | null;
  isSyncing: boolean | null;
  bestBlock: string | null;
  bestNumber: number | null;
  genesisHash: string | null;
  mining: boolean | null;
  minerAddress: string | null;
  miningThreads: number | null;
  miningSyncGateOpen: boolean | null;
  bootstrapAuthoring: boolean | null;
  hashRate: number | null;
  blocksFound: number | null;
  difficulty: number | null;
  nextDifficulty: number | null;
  blockHeight: number | null;
  syncTargetHeight: number | null;
  pendingExtrinsics: number | null;
  peerList: NodePeerSnapshot[] | null;
  canonicalCheckpoint: CanonicalCheckpointStatus | null;
  supplyDigest: string | null;
  storage: NodeStorageFootprint | null;
  telemetry: NodeTelemetry | null;
  config: NodeConfigSnapshot | null;
  updatedAt: string;
  error?: string | null;
};

export type NodeManagedStatus = {
  managed: boolean;
  connectionId: string | null;
  pid: number | null;
  rpcPort: number | null;
};

export type PoolWorkerSnapshot = {
  workerName: string;
  acceptedShares: number;
  rejectedShares: number;
  blockCandidates: number;
  payoutFractionPpm: number;
  lastShareAtMs: number | null;
};

export type PoolStatus = {
  available: boolean;
  networkDifficulty: number | null;
  shareDifficulty: number | null;
  acceptedShares: number;
  rejectedShares: number;
  workerCount: number;
  workers: PoolWorkerSnapshot[];
};

export type PoolWork = {
  available: boolean;
  height: number | null;
  preHash: string | null;
  parentHash: string | null;
  networkDifficulty: number | null;
  shareDifficulty: number | null;
  reason: string | null;
};

export type PoolMinerStartRequest = {
  endpoint: string;
  workerName: string;
  authToken?: string;
  threads: number;
};

export type PoolMinerStatus = {
  running: boolean;
  endpoint: string | null;
  workerName: string | null;
  threads: number;
  currentHeight: number | null;
  acceptedShares: number;
  rejectedShares: number;
  blockCandidates: number;
  hashesComputed: number;
  hashRate: number;
  lastShareAtMs: number | null;
  pool: PoolStatus | null;
  error?: string | null;
};

export type WalletBalance = {
  assetId: number;
  label: string;
  spendable: number;
  locked: number;
  total: number;
};

export type WalletPending = {
  id: string;
  txId: string;
  direction: string;
  address: string;
  memo?: string | null;
  amount: number;
  fee: number;
  status: string;
  confirmations: number;
  createdAt: string;
};

export type WalletNotes = {
  assetId: number;
  spendableCount: number;
  maxInputs: number;
  needsConsolidation: boolean;
  plan?: { txsNeeded: number; blocksNeeded: number } | null;
};

export type WalletNoteDetail = {
  assetId: number;
  value: number;
  memo?: string | null;
  address: string;
  diversifierIndex: number;
  position: number;
  ciphertextIndex: number;
  status: string;
  nullifier?: string | null;
  commitment: string;
  source?: 'unknown' | 'mining_reward' | 'transfer' | 'local_change' | string;
};

export type WalletNoteAccounting = {
  assetId: number;
  label: string;
  spendableCount: number;
  lockedCount: number;
  spentCount: number;
  totalCount: number;
  spendable: number;
  locked: number;
  spent: number;
  recoveredTotal: number;
  balanceTotal: number;
};

export type NativeAmount = { atoms: string; notes: number };

// These snake_case fields are the same JSON projections as private-spend.
export type NativeBalance = {
  available: true;
  watch_only: false;
  synced_height: number;
  synced_hash: string;
  birthday_height: number | null;
  restore_search?: { start: number; end: number } | null;
  ordinary_available: NativeAmount;
  ordinary_reserved: NativeAmount;
  immature_coinbase: NativeAmount;
  next_maturity_height: number | null;
  blocks_until_next_maturity: number | null;
  htlc: NativeAmount;
  policy: NativeAmount;
  treasury_value: NativeAmount;
  accumulator_notes: number;
  non_native: Record<string, NativeAmount>;
};

export type NativeNote = {
  position: number;
  kind: 'ordinary' | 'htlc' | 'policy' | 'treasury-value' | 'accumulator';
  atoms: string;
  asset_id: string;
  commitment: string;
  created_height: number;
  created_block_hash: string;
  spent: boolean;
  reserved: boolean;
};

export type NativeAttempt = {
  attempt_id: string;
  tx_id: string | null;
  created_at_ms: number | null;
  status: 'Prepared' | 'Candidate' | 'SubmissionUncertain' | 'Submitted' | 'Abandoned';
  reservation_active: boolean;
  inputs_consumed: boolean;
  reference_parent_height: number;
  last_possible_inclusion: number;
  mined_in: { height: number; block_hash: string } | null;
};

export type NativeStatus = {
  genesisHash: string | null;
  balance: NativeBalance | {
    available: false;
    watch_only: boolean;
    synced_height: number | null;
    synced_hash: string | null;
    birthday_height: number | null;
  };
  notes: NativeNote[] | null;
  attempts: NativeAttempt[] | null;
};

export type WalletStatus = {
  protocolVersion?: number;
  capabilities?: {
    disclosure: boolean;
    autoConsolidate: boolean;
    notesSummary: boolean;
    noteDetails?: boolean;
    errorCodes: boolean;
    privateMultisig?: boolean;
  };
  walletMode?: 'full' | 'watch_only';
  storePath?: string;
  primaryAddress: string;
  lastSyncedHeight: number;
  native?: NativeStatus;
  balances: WalletBalance[];
  pending: WalletPending[];
  recent?: WalletPending[];
  notes?: WalletNotes | null;
  noteDetails?: WalletNoteDetail[] | null;
  noteAccounting?: WalletNoteAccounting[] | null;
  genesisHash?: string | null;
};

export type WalletUnlockSession = {
  status: WalletStatus;
  unlockToken: string;
  expiresAt: number;
};

export type WalletSyncResult = {
  newHeight: number;
  native?: {
    blocks: number;
    detachedBlocks: number;
    commitments: number;
    ciphertexts: number;
    recovered: number;
    spent: number;
  };
  commitments: number;
  ciphertexts: number;
  recovered: number;
  spent: number;
};

export type WalletSendResult = {
  txHash: string;
  recipients: Array<{ address: string; value: number; asset_id: number; memo?: string | null }>;
};

export type WalletDisclosureCreateResult = {
  version: number;
  chain: { genesis_hash: string } | { genesisHash?: string };
  claim: Record<string, unknown>;
  confirmation: Record<string, unknown>;
  proof: Record<string, unknown>;
  disclosed_memo?: string | null;
};

export type WalletDisclosureVerifyResult = {
  verified: boolean;
  recipient_address: string;
  value: number;
  asset_id: number;
  commitment: string;
  anchor: string;
  chain: string;
};

export type WalletDisclosureRecord = {
  txId: string;
  outputIndex: number;
  recipientAddress: string;
  value: number;
  assetId: number;
  memo?: string | null;
  commitment: string;
  createdAt: string;
};

export type Contact = {
  id: string;
  name: string;
  address: string;
  verified: boolean;
  notes?: string;
  lastUsed?: string;
  chainSpecId?: string;
  chainSpecName?: string;
  protocolVersion?: string;
};

export type NodeStartOptions = {
  connectionId?: string;
  dev?: boolean;
  tmp?: boolean;
  basePath?: string;
  rpcPort?: number;
  p2pPort?: number;
  listenAddr?: string;
  minerAddress?: string;
  mineThreads?: number;
  mineOnStart?: boolean;
  seeds?: string;
  maxPeers?: number;
  rpcExternal?: boolean;
  rpcMethods?: 'safe' | 'unsafe';
  rpcCorsAll?: boolean;
  nodeName?: string;
  ciphertextDaRetentionBlocks?: number;
  proofDaRetentionBlocks?: number;
  daStoreCapacity?: number;
};

export type NodeSummaryRequest = {
  connectionId: string;
  label: string;
  isLocal: boolean;
  httpUrl: string;
};

export type NodeMiningRequest = {
  enabled: boolean;
  threads?: number;
  httpUrl?: string;
};

export type WalletSendRequest = {
  storePath: string;
  unlockToken: string;
  wsUrl: string;
  recipients: Array<{ address: string; value: number; asset_id: number; memo?: string | null }>;
  fee: number;
  autoConsolidate: boolean;
};

export type WalletSendPlanRequest = {
  storePath: string;
  unlockToken: string;
  recipients: Array<{ address: string; value: number; asset_id: number; memo?: string | null }>;
  fee: number;
};

export type WalletSendPlanResult = {
  assetId: number;
  totalNeeded: number;
  availableValue: number;
  walletNoteCount: number;
  selectedNoteCount: number;
  selectedValue: number;
  maxInputs: number;
  sufficientFunds: boolean;
  needsConsolidation: boolean;
  plan?: { txsNeeded: number; blocksNeeded: number } | null;
};
