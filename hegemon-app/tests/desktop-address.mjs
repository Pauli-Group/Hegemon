// Run offline with Node 24+ and type stripping. No Electron instance, daemon,
// host wallet, RPC, network, subprocess, clipboard or real filesystem action.
import { registerHooks } from 'node:module';
import { test } from 'node:test';
import assert from 'node:assert/strict';

const handles = new Map();
const disk = { contacts: [], captured: [], clipboard: [], sent: 0 };
const synthetic = {
  app: { setName() {}, on() {}, whenReady: () => new Promise(() => {}), getPath: () => '/synthetic' },
  ipcMain: { handle: (name, fn) => handles.set(name, fn) },
  clipboard: { writeText: value => disk.clipboard.push(value) },
  disk,
  wallet: {
    restore: async () => disk.status,
    status: async () => disk.status,
    send: async input => { disk.sent++; return { txHash: '1234', recipients: disk.sentEcho ?? input.recipients }; },
    sendPlan: async () => { disk.sent++; return {}; },
    disclosureList: async () => disk.disclosures,
    disclosureCreate: async () => disk.package,
    disclosureVerify: async () => disk.verified
  }
};
globalThis.desktopAddressFixture = synthetic;
globalThis.fetch = () => { throw new Error('No network access permitted in this test'); };
const mock = {
  electron: `export const {app, ipcMain, clipboard} = globalThis.desktopAddressFixture;
    export const contextBridge={exposeInMainWorld: (_k,api) => globalThis.desktopAddressFixture.bridge=api};
    export const ipcRenderer={invoke: async ()=>{throw new Error(globalThis.desktopAddressFixture.fakeError)}};
    export const BrowserWindow={}, dialog={}, Menu={}, nativeImage={},session={};`,
  'node:child_process': 'export function spawn() {throw new Error("No child processes in this test")}',
  'node:fs/promises': `const {disk}=globalThis.desktopAddressFixture;
    export function readFile(){
      if (disk.readError) throw new Error('synthetic failure');
      return disk.malformed ?? JSON.stringify(disk.contacts)
    }
    export function writeFile(_p, value){ disk.captured.push(JSON.parse(value)) }
    export function mkdir(){} export function chmod(){} export function rename(){}`,
  './walletdClient': `export class WalletdClient {
    constructor() { return globalThis.desktopAddressFixture.wallet }
  }`,
  './binPaths': 'export function resolveBinaryPath(){throw new Error("No binary lookup in this test")}'
};
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (Object.hasOwn(mock, specifier)) {
      return { shortCircuit: true, url: 'data:text/javascript,' + encodeURIComponent(mock[specifier]) };
    }
    return next(/^\.{1,2}\/[^.]+$/.test(specifier) ? specifier+'.ts' : specifier, context);
  }
});
const { currentAddress, validateShieldedAddressInput, addressDraftError } = await import('../src/lib/address.ts');
const { buildDefaultConnection, normalizeConnection, shouldAutoStartDefaultProfile, openConnectionSettings } =
  await import('../src/lib/connections.ts');
const { formatAddress } = await import('../src/lib/format.ts');
await import('../electron/main.ts');
await import('../electron/preload.ts');
hooks.deregister();

function fixtureBytes() {
  const b = Buffer.alloc(1663);
  b[0] = 5;
  b[1] = 7;
  b.writeUInt32LE(0xffff_ffff, 3);
  b[7] = 1;
  b[39] = 2;
  b.fill(1, 95);
  b.fill(255, b.length - 32);
  return b;
}

// Independent bit-string encoder for checksum-valid synthetic fixtures.
function encode(bytes, residue = 0x2bc830a3n, oddPadding = false) {
  const bits = [...bytes].map(x => x.toString(2).padStart(8, '0')).join('');
  const symbols = bits.padEnd(5*Math.ceil(bits.length/5), oddPadding ? '1' : '0')
    .match(/.{5}/g).map(x => parseInt(x, 2));
  const hrp = [...Buffer.from('shca')];
  let c = 1n;
  for (const v of [...hrp.map(x => x>>5), 0, ...hrp.map(x => x&31), ...symbols, 0,0,0,0,0,0]) {
    const top = c >> 25n;
    c = ((c & 0x1ffffffn)<<5n) ^ BigInt(v);
    [0x3b6a57b2n,0x26508e6dn,0x1ea119fan,0x3d4233ddn,0x2a1462b3n]
      .forEach((m,i) => { if (top & (1n<<BigInt(i))) c ^= m; });
  }
  c ^= residue;
  for (let shift = 25n; shift>=0n; shift-=5n) symbols.push(Number((c>>shift)&31n));
  return 'shca1' + symbols.map(i => 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'[i]).join('');
}
const mutate = fn => { const b = fixtureBytes(); fn(b); return encode(b); };
const valid = encode(fixtureBytes());
const old = encode(Buffer.alloc(1639));
const malformed = valid.slice(0,-1) + (valid.endsWith('q') ? 'p' : 'q');
const invoke = (name, ...args) => handles.get(name)({}, ...args);

test('accepts the canonical address and supports partial typing', () => {
  assert.equal(valid.length, 2672);
  assert.equal(old.length, 2634);
  assert.equal(currentAddress(valid),valid);
  assert.equal(validateShieldedAddressInput(valid), null);
  for (const i of [0,1,4,5,6,9,15,2634,2671,2672]) assert.equal(addressDraftError(valid.slice(0,i),'A'), null);
  assert.notEqual(addressDraftError(old,'A'),null);
  assert.equal(formatAddress(old),'Address unavailable');
});
test('rejects obsolete, malformed and ambiguous input without rewriting', () => {
  for (const invalid of [null, {}, '', old, malformed, ' '+valid, valid+'\n', valid.toUpperCase(),
    valid.slice(0,5)+valid.slice(5).toUpperCase(), 'shca1\u200b'+valid.slice(5), valid.slice(0,-1),
    valid.replace('shca','abcd'), valid.slice(0,-1)+'b', encode(fixtureBytes(),1n),
    encode(fixtureBytes(),undefined,true), mutate(b=>b[0]=3),mutate(b=>b[0]=4),
    mutate(b=>b[1]=3),mutate(b=>b[2]=7)]) {
    assert.ok(validateShieldedAddressInput(invalid));
    assert.equal(currentAddress(invalid),'');
  }
});
test('canonical field boundaries for every limb and nonzero recipient/auth base', () => {
  const p = 0xffffffff00000001n;
  for (let i=7;i<95;i+=8) {
    assert.equal(validateShieldedAddressInput(mutate(b=>b.writeBigUInt64LE(p-1n,i))),null);
    assert.match(validateShieldedAddressInput(mutate(b=>b.writeBigUInt64LE(p,i))),/limb/);
  }
  for(const i of [7,39]) assert.match(validateShieldedAddressInput(mutate(b=>b.fill(0,i,i+32))),/zero/);
  assert.equal(validateShieldedAddressInput(mutate(b=>b.fill(0,71,95))),null);
});
test('ML-KEM packed pairs including final coefficient and unrestricted seed', () => {
  for (const i of [95,95+1533]) {
    const changed = (a,b) => mutate(bytes=>bytes.writeUIntLE(a|(b<<12),i,3));
    assert.equal(validateShieldedAddressInput(changed(3328,3328)),null);
    assert.match(validateShieldedAddressInput(changed(3329,0)),/ML-KEM/);
    assert.match(validateShieldedAddressInput(changed(0,3329)),/ML-KEM/);
  }
});
test('stale saved mining intent cannot auto-start or reach node launch', async () => {
  for (const minerAddress of [old, malformed, '', undefined]) {
    const saved = normalizeConnection({...buildDefaultConnection(),participationRole:'authoring_pool',
      minerAddress, miningIntent:true,payoutAddress:old});
    assert.equal(saved.miningIntent,false);
    assert.equal(saved.minerAddress,undefined);
    assert.equal(shouldAutoStartDefaultProfile(saved),false);
    assert.equal(JSON.stringify(saved).includes(old),false);
    await assert.rejects(invoke('node:start',{mineOnStart:true,minerAddress}), /Miner address/);
  }
  await assert.rejects(invoke('node:start',{mineOnStart:false,minerAddress:old}),/Miner address/);
  await assert.rejects(invoke('node:setMining',{enabled:true}), /managed/);
  assert.equal(shouldAutoStartDefaultProfile(normalizeConnection({...buildDefaultConnection(),
    participationRole:'authoring_pool',minerAddress:valid,miningIntent:true})),true);
});
test('native clipboard and disclosures refuse stale bytes including embedded values', async () => {
  const pkg = addr => ({claim:{recipient_address:addr}});
  for (const bad of [old,malformed,valid+' ',JSON.stringify(pkg(old)),
    JSON.stringify({...pkg(valid),memo:old}), '{"x":"'+old+'","x":"ok","claim":'+JSON.stringify(pkg(valid).claim)+'}']) {
    await assert.rejects(invoke('clipboard:writeText',bad));
  }
  assert.equal(disk.clipboard.length,0);
  await invoke('clipboard:writeText',valid);
  await invoke('clipboard:writeText',JSON.stringify(pkg(valid)));
  assert.equal(disk.clipboard.length,2);
});
test('hidden contacts survive edits on disk without reappearing in IPC',async()=>{
  const a={id:'a',name:'A',address:old,verified:true}, b={id:'b',name:'B',address:valid};
  disk.contacts=[a,b];
  assert.deepEqual(await invoke('contacts:list'),[b]);
  await assert.rejects(invoke('contacts:save',[a]));
  await assert.rejects(invoke('contacts:save',[{...b,notes:old}]));
  await invoke('contacts:save',[b]);
  assert.deepEqual(disk.captured,[[b,a]]);
});
function status(walletMode,primaryAddress) {
  return {walletMode,primaryAddress,pending:[{address:old,amount:4}],recent:[{address:old}],
    noteDetails:[{address:old,memo:old},{address:valid}]};
}
test('IPC blocks obsolete watch and full wallet addresses while preserving accounting',async()=>{
  for (const mode of ['watch_only','full']) {
    disk.status=status(mode,old);
    const session=await invoke('wallet:restore','fake','synthetic');
    const refreshed=await invoke('wallet:status','fake',session.unlockToken,true);
    for (const current of [session.status,refreshed]) {
      assert.equal(current.primaryAddress,'');
      assert.equal(JSON.stringify(current).includes(old),false);
      assert.equal(current.pending[0].amount,4);
      assert.equal(current.noteDetails[1].address,mode==='full'?valid:'');
    }
    const request={storePath:'fake',unlockToken:session.unlockToken,recipients:[{address:valid}]};
    await assert.rejects(invoke('wallet:send',request));
    await assert.rejects(invoke('wallet:sendPlan',request));
  }
  disk.status=status('watch_only',valid);
  const {unlockToken,status:watch}=await invoke('wallet:restore','fake','synthetic');
  assert.equal(watch.primaryAddress,'');
  await assert.rejects(invoke('wallet:sendPlan',{storePath:'fake',unlockToken,recipients:[{address:valid}]}),/full wallet/);
  assert.equal(disk.sent,0);
});
test('IPC checks every recipient and immediate disclosure inputs and outputs',async()=>{
  disk.status=status('full',valid);
  const {unlockToken}=await invoke('wallet:restore','fake','synthetic');
  const url='http://127.0.0.1:9944';
  const validRequest={storePath:'fake',unlockToken,wsUrl:url,recipients:[{address:valid}]};
  for(const method of ['wallet:send','wallet:sendPlan']) {
    for(const recipients of [[],[null],[{address:valid},{address:old}],[{address:malformed}]]){
      await assert.rejects(invoke(method,{...validRequest,recipients}), /recipient/i);
    }
    await invoke(method,validRequest);
  }
  assert.equal(disk.sent,2);
  disk.sentEcho=[{address:old}];
  assert.deepEqual(await invoke('wallet:send',validRequest),{txHash:'1234',recipients:[]});
  assert.equal(disk.sent,3);
  disk.disclosures=[{recipientAddress:old},{recipientAddress:valid}];
  assert.equal((await invoke('wallet:disclosureList','fake',unlockToken)).length,1);
  disk.package={claim:{recipient_address:old}};
  await assert.rejects(invoke('wallet:disclosureCreate','fake',unlockToken,url,'x',0));
  await assert.rejects(invoke('wallet:disclosureVerify','fake',unlockToken,url,disk.package));
  disk.verified={recipient_address:old};
  await assert.rejects(invoke('wallet:disclosureVerify','fake',unlockToken,url,{claim:{recipient_address:valid}}));
});

test('preload never relays stale destinations in error text',async()=>{
  synthetic.fakeError='Rejected '+old.toUpperCase();
  await assert.rejects(synthetic.bridge.wallet.status('fake','synthetic'),/^Error: Operation failed. Address details hidden./);
  synthetic.fakeError='Ordinary diagnostic';
  await assert.rejects(synthetic.bridge.node.logs(),/Ordinary diagnostic/);
});

test('saved legacy settings remain byte-identical when another profile is edited', () => {
  const stale = {...buildDefaultConnection(), id:'legacy', minerAddress:old, payoutAddress:old,
    miningIntent:true, participationRole:'authoring_pool', label:'Historical', maxPeers:19};
  const active = {...buildDefaultConnection(), id:'live', minerAddress:valid,
    miningIntent:true, participationRole:'authoring_pool'};
  const legacy = JSON.stringify([stale,active],null,4);
  const map = new Map([['hegemon.nodeConnections',legacy],['hegemon.activeConnection','legacy'],
    ['hegemon.walletConnection','live']]);
  const store = {getItem: k=>map.get(k)??null,setItem: (k,v)=>map.set(k,v)};
  const view = openConnectionSettings(store);
  assert.equal(view.active,'legacy');
  assert.equal(view.wallet,'live');
  assert.equal(JSON.stringify(view).includes(old), false);
  assert.equal(view.profiles[0].minerAddress,undefined);
  assert.equal(shouldAutoStartDefaultProfile(view.profiles[0]),false);
  assert.equal(view.profiles[0].maxPeers,19);
  view.profiles[1].maxPeers=22;
  view.save(view.profiles,'live','live');
  assert.equal(map.get('hegemon.nodeConnections'),legacy);
  assert.equal(map.get('hegemon.activeConnection'),'legacy');
  assert.equal(map.get('hegemon.connectionSettings.v5').includes(old),false);
  const reloaded = openConnectionSettings(store);
  assert.equal(reloaded.active,'live');
  assert.equal(reloaded.profiles[1].maxPeers,22);
  assert.equal(reloaded.profiles[1].minerAddress,valid);
  assert.equal(shouldAutoStartDefaultProfile(reloaded.profiles[0]),false);
  map.set('hegemon.connectionSettings.v5','unreadable');
  assert.throws(()=>reloaded.save(reloaded.profiles,'live','live'));
  assert.throws(()=>openConnectionSettings(store));
  assert.equal(map.get('hegemon.connectionSettings.v5'),'unreadable');
  assert.equal(map.get('hegemon.nodeConnections'),legacy);
});
test('read errors, changed files and duplicate IDs block contact replacement',async()=>{
  const writes = disk.captured.length;
  const b = {id:'safe',name:'B',address:valid};
  disk.contacts = [b];
  await invoke('contacts:list');
  disk.contacts.push({id:'new',name:'C',address:old});
  await assert.rejects(invoke('contacts:save',[b]),/changed/);
  disk.readError=true;
  await assert.rejects(invoke('contacts:list'),/Cannot read/);
  disk.readError=false;
  await assert.rejects(invoke('contacts:save',[b]));
  disk.malformed='{"bad"';
  await assert.rejects(invoke('contacts:list'),/Cannot parse/);
  await assert.rejects(invoke('contacts:save',[b]));
  disk.malformed=undefined;
  disk.contacts=[b,b];
  await assert.rejects(invoke('contacts:list'));
  assert.equal(disk.captured.length,writes);
});
