import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const MAGIC = encoder.encode('PQE2');
const HEADER_SIZE = 7;
const METHOD_KEY = 1;
const METHOD_PASSWORD = 2;
const SALT_SIZE = 16;
const SCRYPT_LOG_N = 16;
const SCRYPT_MAX_LOG_N = 20;
const RSA_PARAMS = { name: 'RSA-OAEP', hash: 'SHA-256' };

function concat(...arrays) {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const array of arrays) {
    result.set(array, offset);
    offset += array.length;
  }
  return result;
}

function uint16(value) {
  return new Uint8Array([value >> 8, value & 255]);
}

function readUint16(bytes, offset) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function getSubtle() {
  if (!globalThis.crypto || !crypto.subtle) {
    throw new Error('RSA needs HTTPS or localhost.');
  }
  return crypto.subtle;
}

function mlKem(kem, name, label, publicSize, privateSize, blobSize) {
  return {
    name, label, publicSize, privateSize, blobSize,
    async generate() {
      const keys = kem.keygen();
      return { publicKey: keys.publicKey, privateKey: keys.secretKey };
    },
    async encapsulate(publicKey) {
      const { cipherText, sharedSecret } = kem.encapsulate(publicKey);
      return { blob: cipherText, material: concat(sharedSecret, cipherText) };
    },
    async decapsulate(blob, privateKey) {
      return concat(kem.decapsulate(blob, privateKey), blob);
    },
  };
}

const x25519Type = {
  name: 'X25519',
  label: 'X25519 (classical, not quantum safe)',
  publicSize: 32,
  privateSize: 32,
  blobSize: 32,
  async generate() {
    const privateKey = x25519.utils.randomPrivateKey();
    return { publicKey: x25519.getPublicKey(privateKey), privateKey };
  },
  async encapsulate(publicKey) {
    const ephemeral = x25519.utils.randomPrivateKey();
    const ephemeralPublic = x25519.getPublicKey(ephemeral);
    const shared = x25519.getSharedSecret(ephemeral, publicKey);
    return { blob: ephemeralPublic, material: concat(shared, ephemeralPublic, publicKey) };
  },
  async decapsulate(blob, privateKey) {
    const publicKey = x25519.getPublicKey(privateKey);
    return concat(x25519.getSharedSecret(privateKey, blob), blob, publicKey);
  },
};

const hybridType = {
  name: 'X25519+ML-KEM-768',
  label: 'X25519 + ML-KEM-768 (hybrid, recommended)',
  publicSize: 1216,
  privateSize: 2432,
  blobSize: 1120,
  async generate() {
    const classical = await x25519Type.generate();
    const quantum = ml_kem768.keygen();
    return {
      publicKey: concat(classical.publicKey, quantum.publicKey),
      privateKey: concat(classical.privateKey, quantum.secretKey),
    };
  },
  async encapsulate(publicKey) {
    const classicalPublic = publicKey.slice(0, 32);
    const ephemeral = x25519.utils.randomPrivateKey();
    const ephemeralPublic = x25519.getPublicKey(ephemeral);
    const classicalShared = x25519.getSharedSecret(ephemeral, classicalPublic);
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey.slice(32));
    return {
      blob: concat(ephemeralPublic, cipherText),
      material: concat(classicalShared, sharedSecret, ephemeralPublic, classicalPublic, cipherText),
    };
  },
  async decapsulate(blob, privateKey) {
    const classicalPrivate = privateKey.slice(0, 32);
    const classicalPublic = x25519.getPublicKey(classicalPrivate);
    const ephemeralPublic = blob.slice(0, 32);
    const cipherText = blob.slice(32);
    const classicalShared = x25519.getSharedSecret(classicalPrivate, ephemeralPublic);
    const quantumShared = ml_kem768.decapsulate(cipherText, privateKey.slice(32));
    return concat(classicalShared, quantumShared, ephemeralPublic, classicalPublic, cipherText);
  },
};

const rsaType = {
  name: 'RSA-3072',
  label: 'RSA-3072 OAEP (classical, not quantum safe)',
  publicSize: null,
  privateSize: null,
  blobSize: null,
  async generate() {
    const subtle = getSubtle();
    const pair = await subtle.generateKey(
      { ...RSA_PARAMS, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ['encrypt', 'decrypt']
    );
    return {
      publicKey: new Uint8Array(await subtle.exportKey('spki', pair.publicKey)),
      privateKey: new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey)),
    };
  },
  async encapsulate(publicKey) {
    const subtle = getSubtle();
    const secret = randomBytes(32);
    const key = await subtle.importKey('spki', publicKey, RSA_PARAMS, false, ['encrypt']);
    const wrapped = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, key, secret));
    const blob = concat(uint16(wrapped.length), wrapped);
    return { blob, material: concat(secret, blob) };
  },
  async decapsulate(blob, privateKey) {
    const subtle = getSubtle();
    const key = await subtle.importKey('pkcs8', privateKey, RSA_PARAMS, false, ['decrypt']);
    const secret = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, key, blob.slice(2)));
    return concat(secret, blob);
  },
};

export const KEY_TYPES = {
  1: mlKem(ml_kem768, 'ML-KEM-768', 'ML-KEM-768 (post-quantum)', 1184, 2400, 1088),
  2: mlKem(ml_kem1024, 'ML-KEM-1024', 'ML-KEM-1024 (post-quantum, higher margin)', 1568, 3168, 1568),
  3: hybridType,
  4: x25519Type,
  5: rsaType,
};

export const CIPHERS = {
  1: { name: 'AES-256-GCM', nonceSize: 12, create: gcm },
  2: { name: 'ChaCha20-Poly1305', nonceSize: 12, create: chacha20poly1305 },
  3: { name: 'XChaCha20-Poly1305', nonceSize: 24, create: xchacha20poly1305 },
};

function deriveFileKey(material) {
  return hkdf(sha256, material, undefined, encoder.encode('PQE2 file key'), 32);
}

function deriveKeyFromPassword(password, salt, logN) {
  return scryptAsync(encoder.encode(password), salt, { N: 2 ** logN, r: 8, p: 1, dkLen: 32 });
}

function toBase64(bytes) {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));
}

function toPem(typeId, bytes, kind) {
  const name = KEY_TYPES[typeId].name;
  const body = toBase64(bytes).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${name} ${kind} KEY-----\n${body}\n-----END ${name} ${kind} KEY-----`;
}

export async function generateKeyPair(typeId) {
  const keys = await KEY_TYPES[typeId].generate();
  return {
    publicKey: toPem(typeId, keys.publicKey, 'PUBLIC'),
    privateKey: toPem(typeId, keys.privateKey, 'PRIVATE'),
  };
}

function parseKey(text, kind) {
  const match = /-----BEGIN (?:(.+?) )?(PUBLIC|PRIVATE) KEY-----([\s\S]*?)-----END/.exec(text || '');
  if (!match) {
    throw new Error('That is not a valid key. Paste the full key block.');
  }
  const [, label, foundKind, body] = match;
  if (foundKind !== kind) {
    throw new Error(kind === 'PUBLIC'
      ? 'That is a private key. Encrypting needs a public key.'
      : 'That is a public key. Decrypting needs a private key.');
  }
  const name = label || 'RSA-3072';
  const typeId = Number(Object.keys(KEY_TYPES).find((id) => KEY_TYPES[id].name === name));
  if (!typeId) {
    throw new Error('Unsupported key type: ' + name);
  }
  let bytes;
  try {
    bytes = Uint8Array.from(atob(body.replace(/\s+/g, '')), (char) => char.charCodeAt(0));
  } catch {
    throw new Error('The key is damaged or incomplete.');
  }
  const expectedSize = KEY_TYPES[typeId][kind === 'PUBLIC' ? 'publicSize' : 'privateSize'];
  if (expectedSize && bytes.length !== expectedSize) {
    throw new Error('The key has the wrong length. It may be cut off.');
  }
  return { typeId, bytes };
}

export async function encryptFile({ name, data, cipherId, keyText, password }) {
  const cipher = CIPHERS[cipherId];
  let header;
  let fileKey;

  if (password !== null) {
    if (!password) {
      throw new Error('Enter a password.');
    }
    const salt = randomBytes(SALT_SIZE);
    header = concat(MAGIC, new Uint8Array([METHOD_PASSWORD, 0, cipherId]), salt, new Uint8Array([SCRYPT_LOG_N]));
    fileKey = await deriveKeyFromPassword(password, salt, SCRYPT_LOG_N);
  } else {
    const { typeId, bytes } = parseKey(keyText, 'PUBLIC');
    let result;
    try {
      result = await KEY_TYPES[typeId].encapsulate(bytes);
    } catch (error) {
      throw new Error(/HTTPS/.test(error.message) ? error.message : 'Could not use that key.');
    }
    header = concat(MAGIC, new Uint8Array([METHOD_KEY, typeId, cipherId]), result.blob);
    fileKey = deriveFileKey(result.material);
  }

  const nameBytes = encoder.encode(name);
  const nonce = randomBytes(cipher.nonceSize);
  const plaintext = concat(uint16(nameBytes.length), nameBytes, data);
  const sealed = cipher.create(fileKey, nonce, header).encrypt(plaintext);
  return concat(header, nonce, sealed);
}

export async function decryptFile({ data, keyText, password }) {
  const isOurs = data.length >= HEADER_SIZE && MAGIC.every((byte, i) => data[i] === byte);
  if (!isOurs) {
    throw new Error('This file was not made by this tool.');
  }

  const method = data[4];
  const typeId = data[5];
  const cipher = CIPHERS[data[6]];
  if (!cipher) {
    throw new Error('Unknown cipher in file.');
  }

  let fileKey;
  let headerEnd;

  if (method === METHOD_PASSWORD) {
    if (!password) {
      throw new Error('This file is password protected. Switch Method to Password.');
    }
    const logN = data[HEADER_SIZE + SALT_SIZE];
    if (logN > SCRYPT_MAX_LOG_N) {
      throw new Error('Unreasonable password settings in file.');
    }
    const salt = data.slice(HEADER_SIZE, HEADER_SIZE + SALT_SIZE);
    headerEnd = HEADER_SIZE + SALT_SIZE + 1;
    fileKey = await deriveKeyFromPassword(password, salt, logN);
  } else if (method === METHOD_KEY && KEY_TYPES[typeId]) {
    const type = KEY_TYPES[typeId];
    if (!keyText) {
      throw new Error('This file needs a private key (' + type.name + ').');
    }
    const key = parseKey(keyText, 'PRIVATE');
    if (key.typeId !== typeId) {
      throw new Error('Wrong key type. This file needs a ' + type.name + ' private key.');
    }
    const blobLength = type.blobSize ?? 2 + readUint16(data, HEADER_SIZE);
    headerEnd = HEADER_SIZE + blobLength;
    try {
      const material = await type.decapsulate(data.slice(HEADER_SIZE, headerEnd), key.bytes);
      fileKey = deriveFileKey(material);
    } catch {
      throw new Error('Decryption failed. Wrong key or damaged file.');
    }
  } else {
    throw new Error('Unknown file format.');
  }

  const header = data.slice(0, headerEnd);
  const nonce = data.slice(headerEnd, headerEnd + cipher.nonceSize);
  const sealed = data.slice(headerEnd + cipher.nonceSize);

  let plaintext;
  try {
    plaintext = cipher.create(fileKey, nonce, header).decrypt(sealed);
  } catch {
    throw new Error(method === METHOD_PASSWORD
      ? 'Decryption failed. Wrong password or damaged file.'
      : 'Decryption failed. Wrong key or damaged file.');
  }

  const nameLength = readUint16(plaintext, 0);
  const name = decoder.decode(plaintext.slice(2, 2 + nameLength)) || 'decrypted';
  return { name, data: plaintext.slice(2 + nameLength) };
}
