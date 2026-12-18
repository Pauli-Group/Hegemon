import { contextBridge, ipcRenderer } from 'electron';
import type {
  Contact,
  DialogOpenOptions,
  NodeMiningRequest,
  NodeManagedStatus,
  NodeStartOptions,
  NodeSummaryRequest,
  WalletSendPlanRequest,
  WalletSendRequest
} from '../src/types';

// Keep stale addresses out of all renderer error banners, including
// exceptions returned by older native binaries.
async function invoke(channel: string, ...args: unknown[]) {
  try {
    return await ipcRenderer.invoke(channel, ...args);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/shca1/i.test(message)) throw new Error('Operation failed. Address details hidden.');
    throw error;
  }
}

contextBridge.exposeInMainWorld('hegemon', {
  node: {
    start: (options: NodeStartOptions) => invoke('node:start', options),
    stop: () => invoke('node:stop'),
    summary: (request: NodeSummaryRequest) => invoke('node:summary', request),
    setMining: (request: NodeMiningRequest) => invoke('node:setMining', request),
    logs: () => invoke('node:logs'),
    managedStatus: () => invoke('node:managedStatus') as Promise<NodeManagedStatus>
  },
  wallet: {
    init: (storePath: string, passphrase: string) => invoke('wallet:init', storePath, passphrase),
    restore: (storePath: string, passphrase: string) => invoke('wallet:restore', storePath, passphrase),
    status: (storePath: string, unlockToken: string, noSync?: boolean) =>
      invoke('wallet:status', storePath, unlockToken, noSync),
    sync: (storePath: string, unlockToken: string, wsUrl: string, forceRescan?: boolean) =>
      invoke('wallet:sync', storePath, unlockToken, wsUrl, forceRescan),
    send: (request: WalletSendRequest) => invoke('wallet:send', request),
    sendPlan: (request: WalletSendPlanRequest) => invoke('wallet:sendPlan', request),
    lock: () => invoke('wallet:lock'),
    disclosureCreate: (
      storePath: string,
      unlockToken: string,
      wsUrl: string,
      txId: string,
      output: number
    ) => invoke('wallet:disclosureCreate', storePath, unlockToken, wsUrl, txId, output),
    disclosureVerify: (
      storePath: string,
      unlockToken: string,
      wsUrl: string,
      packageJson: object
    ) => invoke('wallet:disclosureVerify', storePath, unlockToken, wsUrl, packageJson),
    disclosureList: (storePath: string, unlockToken: string) =>
      invoke('wallet:disclosureList', storePath, unlockToken)
  },
  contacts: {
    list: () => invoke('contacts:list'),
    save: (contacts: Contact[]) => invoke('contacts:save', contacts)
  },
  dialog: {
    openPath: (options: DialogOpenOptions) => invoke('dialog:openPath', options)
  },
  clipboard: {
    writeText: (text: string) => invoke('clipboard:writeText', text)
  }
});
