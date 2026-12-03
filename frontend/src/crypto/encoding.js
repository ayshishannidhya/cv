const utf8 = new TextEncoder();

export function encodeTuple(values) {
  return utf8.encode(JSON.stringify(values));
}

export function encodeBase64(bytes) {
  const input = new Uint8Array(bytes);
  let binary = '';
  for (let start = 0; start < input.length; start += 8192) {
    binary += String.fromCharCode(...input.subarray(start, start + 8192));
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function decodeBase64(value, length) {
  if (typeof value !== 'string' || (length !== undefined && value.length !== Math.ceil(length * 4 / 3)) ||
      !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('Invalid cryptographic encoding.');
  }
  const decoded = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), ch => ch.charCodeAt(0));
  if ((length !== undefined && decoded.length !== length) || encodeBase64(decoded) !== value) {
    throw new Error('Invalid cryptographic encoding.');
  }
  return decoded;
}

export function concatBytes(...parts) {
  const all = new Uint8Array(parts.reduce((size, part) => size + part.byteLength, 0));
  let position = 0;
  for (const part of parts) {
    all.set(new Uint8Array(part), position);
    position += part.byteLength;
  }
  return all;
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

export function encodeHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

export function isHash(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

export function decodeHash(value) {
  if (!isHash(value)) throw new Error('Invalid SHA-256 digest.');
  return Uint8Array.from(value.match(/../g), pair => Number.parseInt(pair, 16));
}
