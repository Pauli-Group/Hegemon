import type { NodeConnection } from '../types';
import {
  activeConnectionKey,
  connectionsKey,
  walletConnectionKey,
  approvedSeeds,
  canonicalTestnetP2pPort,
  defaultDevBasePath,
  defaultDevConnectionLabel,
  defaultMineThreads,
  defaultP2pPort,
  defaultRpcPort,
  defaultRpcUrl,
  hegemonNetworkName,
  inferParticipationRole,
  legacyDefaultConnectionLabels,
  legacyDesktopRpcPort,
  legacyHegemonConnectionLabels,
  legacySeedAliases,
  maxDesktopMineThreads
} from './config';
import { makeId, validateShieldedAddressInput } from './format';

export const canonicalizeSeedEntry = (seed: string) => {
  const normalized = seed.trim().toLowerCase();
  if (!normalized) {
    return '';
  }
  return legacySeedAliases[normalized] ?? normalized;
};

export const normalizeSeedsValue = (value: string | null | undefined) => {
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const rawSeed of (value ?? '').split(',')) {
    for (const seed of canonicalizeSeedEntry(rawSeed).split(',')) {
      if (!seed || seen.has(seed)) {
        continue;
      }
      seen.add(seed);
      normalized.push(seed);
    }
  }
  return normalized.join(',');
};

export const normalizeNetworkDisplayName = (value: string | null | undefined) => {
  const trimmed = value?.trim();
  if (!trimmed) {
    return hegemonNetworkName;
  }
  const lower = trimmed.toLowerCase();
  if (
    lower === 'hegemon network' ||
    lower === 'hegemon native' ||
    lower === 'hegemon native dev' ||
    lower === 'native 0.10 devnet' ||
    lower === 'hegemon-dev' ||
    lower.startsWith('hegemon native ')
  ) {
    return hegemonNetworkName;
  }
  return trimmed;
};

export const deriveHttpUrl = (wsUrl: string, httpUrl?: string) => {
  const trimmedWsUrl = wsUrl.trim();
  const wsAsHttp =
    trimmedWsUrl.startsWith('ws://')
      ? `http://${trimmedWsUrl.slice('ws://'.length)}`
      : trimmedWsUrl.startsWith('wss://')
        ? `https://${trimmedWsUrl.slice('wss://'.length)}`
        : trimmedWsUrl;

  const parseEndpoint = (value: string) => {
    try {
      return new URL(value);
    } catch {
      return null;
    }
  };
  const isLoopbackHost = (host: string) =>
    ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(host.toLowerCase());
  const wsEndpoint = parseEndpoint(trimmedWsUrl);

  if (httpUrl && httpUrl.trim()) {
    const trimmedHttpUrl = httpUrl.trim();
    const httpEndpoint = parseEndpoint(trimmedHttpUrl);

    // Local profiles frequently drift when only one endpoint is edited.
    if (
      wsEndpoint &&
      httpEndpoint &&
      isLoopbackHost(wsEndpoint.hostname) &&
      isLoopbackHost(httpEndpoint.hostname) &&
      wsEndpoint.port &&
      httpEndpoint.port &&
      wsEndpoint.port !== httpEndpoint.port
    ) {
      return wsAsHttp;
    }

    return trimmedHttpUrl;
  }

  return wsAsHttp;
};

export const parsePortFromUrl = (value?: string | null): number | undefined => {
  if (!value) {
    return undefined;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.port) {
      return undefined;
    }
    const port = Number.parseInt(parsed.port, 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return undefined;
    }
    return port;
  } catch {
    return undefined;
  }
};

export const normalizeRpcPort = (value?: number): number | undefined => {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    return undefined;
  }
  if (value < 1 || value > 65535) {
    return undefined;
  }
  return value;
};

export const parseListenAddrPort = (value?: string | null): number | undefined => {
  if (!value) {
    return undefined;
  }
  const parts = value.trim().split('/');
  for (let index = 0; index < parts.length - 1; index += 1) {
    if (parts[index] !== 'tcp') {
      continue;
    }
    const port = Number.parseInt(parts[index + 1], 10);
    if (Number.isInteger(port) && port >= 1 && port <= 65535) {
      return port;
    }
  }
  return undefined;
};

export const rewriteListenAddrPort = (value: string, port: number): string => {
  const parts = value.trim().split('/');
  for (let index = 0; index < parts.length - 1; index += 1) {
    if (parts[index] === 'tcp') {
      parts[index + 1] = String(port);
      return parts.join('/');
    }
  }
  return value;
};

export const isLoopbackWsEndpoint = (value: string): boolean =>
  value.startsWith('ws://127.0.0.1:') || value.startsWith('ws://localhost:') || value.startsWith('ws://[::1]:');

export const isLoopbackHttpEndpoint = (value?: string): boolean =>
  Boolean(
    value &&
      (value.startsWith('http://127.0.0.1:') ||
        value.startsWith('http://localhost:') ||
        value.startsWith('http://[::1]:') ||
        value.startsWith('https://127.0.0.1:') ||
        value.startsWith('https://localhost:') ||
        value.startsWith('https://[::1]:'))
  );

/** A stored RPC endpoint may be HTTP or a legacy explicit WebSocket URL. */
export const isLoopbackRpcEndpoint = (value: string): boolean => {
  try {
    const parsed = new URL(value);
    return (
      ['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol) &&
      ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(parsed.hostname.toLowerCase()) &&
      !parsed.username &&
      !parsed.password &&
      !parsed.hash
    );
  } catch {
    return false;
  }
};

export const rewriteLoopbackRpcEndpoint = (value: string, port: number): string => {
  if (!isLoopbackRpcEndpoint(value) || normalizeRpcPort(port) === undefined) {
    return value;
  }
  const parsed = new URL(value);
  parsed.port = String(port);
  return parsed.toString();
};

export const rewriteLoopbackWsEndpoint = (value: string, port: number): string => {
  if (value.startsWith('ws://localhost:')) {
    return `ws://localhost:${port}`;
  }
  if (value.startsWith('ws://[::1]:')) {
    return `ws://[::1]:${port}`;
  }
  return `ws://127.0.0.1:${port}`;
};

export const rewriteLoopbackHttpEndpoint = (value: string | undefined, port: number): string => {
  if (!value) {
    return `http://127.0.0.1:${port}`;
  }
  if (value.startsWith('http://localhost:')) {
    return `http://localhost:${port}`;
  }
  if (value.startsWith('http://[::1]:')) {
    return `http://[::1]:${port}`;
  }
  if (value.startsWith('https://localhost:')) {
    return `https://localhost:${port}`;
  }
  if (value.startsWith('https://[::1]:')) {
    return `https://[::1]:${port}`;
  }
  return `http://127.0.0.1:${port}`;
};

export const inferRpcPort = (connection: NodeConnection): number =>
  normalizeRpcPort(connection.rpcPort) ??
  parsePortFromUrl(connection.wsUrl) ??
  parsePortFromUrl(connection.httpUrl) ??
  defaultRpcPort;

export const normalizeLocalConnectionEndpoints = (connection: NodeConnection): NodeConnection => {
  if (connection.mode !== 'local') {
    return connection;
  }

  const rpcPort = inferRpcPort(connection);
  const updates: Partial<NodeConnection> = {};

  if (normalizeRpcPort(connection.rpcPort) !== rpcPort) {
    updates.rpcPort = rpcPort;
  }

  if (!connection.wsUrl?.trim()) {
    updates.wsUrl = `http://127.0.0.1:${rpcPort}`;
  } else if (isLoopbackRpcEndpoint(connection.wsUrl) && parsePortFromUrl(connection.wsUrl) !== rpcPort) {
    updates.wsUrl = rewriteLoopbackRpcEndpoint(connection.wsUrl, rpcPort);
  }

  const effectiveWsUrl = updates.wsUrl ?? connection.wsUrl;
  const derivedHttpUrl = deriveHttpUrl(effectiveWsUrl, connection.httpUrl);
  if (!connection.httpUrl?.trim()) {
    updates.httpUrl = derivedHttpUrl;
  } else if (isLoopbackHttpEndpoint(connection.httpUrl) && parsePortFromUrl(connection.httpUrl) !== rpcPort) {
    updates.httpUrl = rewriteLoopbackRpcEndpoint(connection.httpUrl, rpcPort);
  }

  if (Object.keys(updates).length === 0) {
    return connection;
  }
  return { ...connection, ...updates };
};

export const buildDefaultConnection = (): NodeConnection => ({
  id: makeId(),
  label: defaultDevConnectionLabel,
  mode: 'local',
  participationRole: 'full_node',
  wsUrl: defaultRpcUrl,
  httpUrl: defaultRpcUrl,
  dev: true,
  tmp: false,
  basePath: defaultDevBasePath,
  rpcPort: defaultRpcPort,
  p2pPort: defaultP2pPort,
  mineThreads: defaultMineThreads,
  miningIntent: false,
  ciphertextDaRetentionBlocks: 0,
  proofDaRetentionBlocks: 0,
  daStoreCapacity: 1024,
  rpcMethods: 'unsafe',
  rpcCorsAll: false,
  seeds: approvedSeeds,
  maxPeers: 50
});

export const buildDefaultConnections = () => [buildDefaultConnection()];

export const normalizeRpcControlPlane = (connection: NodeConnection): NodeConnection => {
  if (connection.mode !== 'local') {
    return connection.rpcMethods === 'safe' ? connection : { ...connection, rpcMethods: 'safe' };
  }
  if (connection.rpcExternal) {
    return connection.rpcMethods === 'safe' ? connection : { ...connection, rpcMethods: 'safe' };
  }
  return connection.rpcMethods === 'unsafe' ? connection : { ...connection, rpcMethods: 'unsafe' };
};

export const normalizeEditableConnection = (connection: NodeConnection): NodeConnection => {
  const {
    operatorEndpoint: _operatorEndpoint,
    workerName: _workerName,
    payoutAddress: _payoutAddress,
    poolAuthToken: _poolAuthToken,
    poolShareBits: _poolShareBits,
    ...sanitizedConnection
  } = connection as NodeConnection & {
    operatorEndpoint?: string;
    workerName?: string;
    payoutAddress?: string;
    poolAuthToken?: string;
    poolShareBits?: number;
  };
  const hasDefaultLocalLabel = legacyDefaultConnectionLabels.has(sanitizedConnection.label);
  const hasLegacyHegemonLabel = legacyHegemonConnectionLabels.has(sanitizedConnection.label?.trim());
  const isDefaultLocal =
    sanitizedConnection.mode === 'local' &&
    hasDefaultLocalLabel &&
    (!sanitizedConnection.basePath ||
      sanitizedConnection.basePath === '~/.hegemon-node' ||
      sanitizedConnection.basePath === defaultDevBasePath);
  const isDefaultTestnet =
    sanitizedConnection.mode === 'local' &&
    sanitizedConnection.label === 'Testnet node' &&
    (!sanitizedConnection.basePath || sanitizedConnection.basePath === '~/.hegemon-node-testnet');

  let next = normalizeLocalConnectionEndpoints(sanitizedConnection);
  const isLegacyHegemonLocalProfile =
    sanitizedConnection.mode === 'local' &&
    hasLegacyHegemonLabel &&
    Boolean(sanitizedConnection.dev) &&
    inferRpcPort(next) === defaultRpcPort &&
    isLoopbackRpcEndpoint(next.wsUrl) &&
    (!next.httpUrl || isLoopbackHttpEndpoint(next.httpUrl));
  if ((isDefaultLocal || isLegacyHegemonLocalProfile) && next.label !== defaultDevConnectionLabel) {
    next = { ...next, label: defaultDevConnectionLabel };
  }
  if (isDefaultLocal && (!next.basePath || next.basePath === '~/.hegemon-node')) {
    next = { ...next, basePath: defaultDevBasePath };
  }
  if ((isDefaultLocal || isDefaultTestnet) && (next.mineThreads ?? defaultMineThreads) > maxDesktopMineThreads) {
    next = { ...next, mineThreads: maxDesktopMineThreads };
  }
  if (
    isDefaultLocal &&
    inferRpcPort(next) === legacyDesktopRpcPort &&
    isLoopbackRpcEndpoint(next.wsUrl) &&
    (!next.httpUrl || isLoopbackHttpEndpoint(next.httpUrl))
  ) {
    next = {
      ...next,
      rpcPort: defaultRpcPort,
      wsUrl: rewriteLoopbackRpcEndpoint(next.wsUrl, defaultRpcPort),
      httpUrl: next.httpUrl
        ? rewriteLoopbackRpcEndpoint(next.httpUrl, defaultRpcPort)
        : deriveHttpUrl(rewriteLoopbackRpcEndpoint(next.wsUrl, defaultRpcPort))
    };
  }
  const inferredParticipationRole = inferParticipationRole(next);
  if (next.participationRole !== inferredParticipationRole) {
    next = { ...next, participationRole: inferredParticipationRole };
  }
  if (next.mode === 'remote' && !next.httpUrl?.trim()) {
    next = { ...next, httpUrl: deriveHttpUrl(next.wsUrl) };
  }
  next = normalizeRpcControlPlane(next);

  const currentSeeds = (next.seeds ?? '').trim();
  const normalizedSeeds = normalizeSeedsValue(next.seeds);
  if (currentSeeds && normalizedSeeds !== currentSeeds.toLowerCase()) {
    next = { ...next, seeds: normalizedSeeds };
  }
  if (isDefaultLocal || isDefaultTestnet) {
    if (normalizedSeeds !== approvedSeeds) {
      next = { ...next, seeds: approvedSeeds };
    }
  }

  if (next.mode === 'local') {
    if (next.p2pPort === 31333) {
      next = { ...next, p2pPort: canonicalTestnetP2pPort };
    }
    const listenAddrPort = parseListenAddrPort(next.listenAddr);
    if (listenAddrPort === 31333 && next.listenAddr) {
      next = {
        ...next,
        listenAddr: rewriteListenAddrPort(next.listenAddr, canonicalTestnetP2pPort)
      };
    }
  }

  if ((isDefaultLocal || isDefaultTestnet) && (!next.mineThreads || next.mineThreads === 1)) {
    next = { ...next, mineThreads: defaultMineThreads };
  }

  if (inferredParticipationRole !== 'authoring_pool' && next.miningIntent) {
    next = { ...next, miningIntent: false };
  }

  return next;
};

// Partial drafts are useful in a controlled input but must never be persisted
// or restored as mining instructions. Keep all unrelated connection settings.
export const normalizeConnection = (connection: NodeConnection): NodeConnection => {
  const next = normalizeEditableConnection(connection);
  if ((next.minerAddress !== undefined || next.miningIntent) &&
      validateShieldedAddressInput(next.minerAddress, 'Miner address')) {
    return { ...next, minerAddress: undefined, miningIntent: false };
  }
  return next;
};

export const shouldAutoStartDefaultProfile = (connection: NodeConnection): boolean => {
  const normalized = normalizeLocalConnectionEndpoints(connection);
  const role = inferParticipationRole(normalized);
  const miningProfileAllowed =
    role === 'authoring_pool' &&
    Boolean(normalized.miningIntent) &&
    !validateShieldedAddressInput(normalized.minerAddress ?? '', 'Miner address');
  const relayProfileAllowed = role === 'full_node' && !normalized.miningIntent;
  return (
    normalized.mode === 'local' &&
    normalized.label === defaultDevConnectionLabel &&
    Boolean(normalized.dev) &&
    !normalized.tmp &&
    !normalized.rpcExternal &&
    (relayProfileAllowed || miningProfileAllowed) &&
    inferRpcPort(normalized) === defaultRpcPort &&
    normalized.basePath === defaultDevBasePath &&
    isLoopbackRpcEndpoint(normalized.wsUrl) &&
    (!normalized.httpUrl || isLoopbackHttpEndpoint(normalized.httpUrl)) &&
    normalizeSeedsValue(normalized.seeds) === approvedSeeds
  );
};

export const findDefaultManagedConnection = (connections: NodeConnection[]) =>
  connections.find((connection) => shouldAutoStartDefaultProfile(connection)) ?? null;

// Never rewrite historical payout data or retired profile settings on startup.
// Keep active selections and sanitized profiles together in a separate entry.
const currentProfilesKey = 'hegemon.connectionSettings.v5';
export function openConnectionSettings(storage: Pick<Storage, 'getItem' | 'setItem'>) {
  let previous = storage.getItem(currentProfilesKey);
  const data = previous === null
    ? {
        profiles: JSON.parse(storage.getItem(connectionsKey) ?? '[]'),
        active: storage.getItem(activeConnectionKey),
        wallet: storage.getItem(walletConnectionKey)
      }
    : JSON.parse(previous);
  if (!Array.isArray(data?.profiles)) throw new Error('Invalid saved connection profiles.');
  const ids = new Set<string>();
  const profiles = data.profiles.map((raw: NodeConnection) => {
    if (typeof raw?.id !== 'string' || !raw.id || ids.has(raw.id) ||
        typeof raw.label !== 'string' || typeof raw.wsUrl !== 'string') {
      throw new Error('Invalid or duplicate connection profile.');
    }
    ids.add(raw.id);
    const normalized = normalizeConnection(raw);
    // An unrelated field such as a label cannot smuggle an old address back
    // into a rendered profile. Leave the original settings intact on failure.
    const { minerAddress, ...rest } = normalized;
    if (/shca1/i.test(JSON.stringify(rest)) ||
        (previous !== null && (raw.minerAddress !== minerAddress || 'payoutAddress' in raw))) {
      throw new Error('Unsupported saved connection data.');
    }
    return normalized;
  }) as NodeConnection[];

  return {
    profiles,
    active: ids.has(data.active) ? data.active as string : null,
    wallet: ids.has(data.wallet) ? data.wallet as string : null,
    save(rows: NodeConnection[], active: string, wallet: string) {
      if (storage.getItem(currentProfilesKey) !== previous) {
        throw new Error('Connection settings changed. Reload before editing.');
      }
      const profiles = rows.map(normalizeConnection);
      if (profiles.some(({ minerAddress: _, ...rest }) => /shca1/i.test(JSON.stringify(rest)))) {
        throw new Error('Use the mining payout field for an address.');
      }
      const next = JSON.stringify({ profiles, active, wallet });
      if (next !== previous) {
        storage.setItem(currentProfilesKey, next);
        previous = next;
      }
    }
  };
}
