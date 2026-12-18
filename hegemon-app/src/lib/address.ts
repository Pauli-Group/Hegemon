// Mirror wallet/src/address.rs and the ML-KEM-1024 encapsulation-key modulus check.
// The renderer and Electron must reject exactly the same stale destinations.
export const shieldedAddressPrefix = 'shca1';
export const shieldedAddressLength = 2672;
const alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const goldilocks = 0xffff_ffff_0000_0001n;
const payloadLength = 1663;
const kemStart = 95;

function polymod(acc: number, group: number): number {
  const high = acc >>> 25;
  let next = ((acc & 0x1ffffff) << 5) ^ group;
  for (let i = 0; i < 5; ++i) {
    if ((high >>> i) & 1) next ^= generators[i];
  }
  return next;
}

const hrp = Array.from(shieldedAddressPrefix.slice(0, -1), ch => ch.charCodeAt(0));
const hrpChecksum = [...hrp.map(c => c >>> 5), 0, ...hrp.map(c => c & 31)].reduce(polymod, 1);

export function validateShieldedAddressInput(value: unknown, label = 'Address'): string | null {
  if (typeof value !== 'string' || !value) return `${label} is required.`;
  if (value.length !== shieldedAddressLength) {
    return `${label} requires the full ${shieldedAddressLength}-character address. Received ${value.length} characters.`;
  }
  if (!value.startsWith(shieldedAddressPrefix)) return `${label} must start with ${shieldedAddressPrefix}.`;

  const bytes = new Uint8Array(payloadLength);
  let check = hrpChecksum;
  let bits = 0;
  let carry = 0;
  let offset = 0;
  for (let i = shieldedAddressPrefix.length; i < value.length; ++i) {
    const group = alphabet.indexOf(value[i]);
    if (group < 0) return `${label} must use lowercase Bech32m without spaces.`;
    check = polymod(check, group);
    if (i >= value.length - 6) continue;
    carry = (carry << 5) | group;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[offset++] = carry >>> bits;
      carry &= (1 << bits) - 1;
    }
  }
  if (check !== 0x2bc830a3) return `${label} checksum is invalid.`;
  if (offset !== payloadLength || bits !== 1 || carry !== 0) return `${label} padding is invalid.`;
  const data = new DataView(bytes.buffer);
  if (bytes[0] !== 5 || data.getUint16(1, true) !== 7) {
    return `${label} must be a version 5 address with the Eta suite.`;
  }
  // Four recipient limbs, four authorization limbs and three extension limbs.
  for (let i = 7; i < kemStart; i += 8) {
    if (data.getBigUint64(i, true) >= goldilocks) return `${label} contains a noncanonical key limb.`;
  }
  if (!bytes.subarray(7, 39).some(Boolean) || !bytes.subarray(39, 71).some(Boolean)) {
    return `${label} contains a zero recipient or authorization key.`;
  }
  // 1,024 packed 12-bit coefficients followed by a 32-byte seed.
  for (let i = kemStart; i < kemStart + 1536; i += 3) {
    const low = bytes[i] | ((bytes[i + 1] & 15) << 8);
    const high = (bytes[i + 1] >>> 4) | (bytes[i + 2] << 4);
    if (low >= 3329 || high >= 3329) return `${label} contains a noncanonical ML-KEM key.`;
  }
  return null;
}

export function currentAddress(value: unknown): string {
  return typeof value === 'string' && !validateShieldedAddressInput(value) ? value : '';
}

export function requireAddress(value: unknown, label = 'Address'): void {
  const error = validateShieldedAddressInput(value, label);
  if (error) throw new Error(error);
}

// Permit a partially typed destination, but do not retain pasted legacy text.
// These four complete groups encode version 5 and the low twelve suite bits.
export function addressDraftError(value: string, label: string): string | null {
  const start = 'shca1q5rs';
  if (value.length < shieldedAddressLength && start.startsWith(value.slice(0, start.length)) &&
      /^[023456789acdefghjklmnpqrstuvwxyz]*$/.test(value.slice(5))) return null;
  return validateShieldedAddressInput(value, label);
}

export function hideAddressText(text: string): string {
  // Logs and free-text fields never need to reproduce a raw payment address.
  return /shca1/i.test(text) ? '[Address hidden]' : text;
}
