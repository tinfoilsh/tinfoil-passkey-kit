import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  hexToBytes,
} from "./codec.js";
import { invalidInput, operationFailed, PasskeyKeyError } from "./errors.js";
import type {
  CreatePinLockBundleOptions,
  PinLockBundle,
  PinLockRecoveryBundle,
  SealedPinLockPayload,
} from "./types.js";

const PIN_LOCK_VERSION = 1;
export const PIN_LOCK_DEFAULT_KDF_ITERATIONS = 600_000;
export const PIN_LOCK_MIN_KDF_ITERATIONS = 100_000;
export const PIN_LOCK_MAX_KDF_ITERATIONS = 5_000_000;

const PIN_MAX_UTF8_BYTES = 128;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const PRIVATE_KEY_BYTES = 32;
const PUBLIC_KEY_BYTES = 65;
const UNCOMPRESSED_POINT_PREFIX = 0x04;
const COORDINATE_BYTES = 32;
const WRAPPED_PRIVATE_KEY_BYTES = PRIVATE_KEY_BYTES + TAG_BYTES;

const textEncoder = new TextEncoder();
const PIN_WRAP_AAD_PREFIX = textEncoder.encode("tinfoil-passkey-kit-pin-wrap-v1:");
const PIN_RECOVERY_HKDF_INFO = textEncoder.encode("tinfoil-passkey-kit-pin-recovery-v1");
const PIN_RECOVERY_AAD_PREFIX = textEncoder.encode(
  "tinfoil-passkey-kit-pin-recovery-wrap-v1:",
);
const PIN_SEAL_HKDF_INFO = textEncoder.encode("tinfoil-passkey-kit-pin-seal-v1");
const PIN_SEAL_AAD_PREFIX = textEncoder.encode("tinfoil-passkey-kit-pin-seal-v1:");

const BUNDLE_REQUIRED_KEYS = [
  "version",
  "kdfIterations",
  "saltHex",
  "publicKeyHex",
  "ivHex",
  "wrappedPrivateKeyHex",
] as const;

const RECOVERY_KEYS = ["ivHex", "wrappedPrivateKeyHex"] as const;

const SEALED_PAYLOAD_KEYS = [
  "version",
  "ephemeralPublicKeyHex",
  "ivHex",
  "ciphertextBase64Url",
] as const;

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function isLowercaseHexOfBytes(value: unknown, byteLength: number): value is string {
  return (
    typeof value === "string" &&
    value.length === byteLength * 2 &&
    /^[0-9a-f]+$/.test(value)
  );
}

function assertExactKeys(
  record: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[],
  label: string,
  operation?: string,
): void {
  const keys = Object.keys(record);
  const allowed = new Set([...required, ...optional]);
  for (const key of keys) {
    if (!allowed.has(key)) {
      throw invalidInput(`${label} has unexpected field: ${key}`, operation);
    }
  }
  for (const key of required) {
    if (!(key in record) || record[key] === undefined) {
      throw invalidInput(`${label} is missing field: ${key}`, operation);
    }
  }
}

function validatePin(pin: unknown, operation?: string): Uint8Array {
  if (typeof pin !== "string" || pin.length === 0) {
    throw invalidInput("PIN must be a non-empty string", operation);
  }
  const bytes = textEncoder.encode(pin);
  if (bytes.length === 0 || bytes.length > PIN_MAX_UTF8_BYTES) {
    throw invalidInput(
      `PIN must be between 1 and ${PIN_MAX_UTF8_BYTES} UTF-8 bytes`,
      operation,
    );
  }
  return bytes;
}

function validateKdfIterations(iterations: unknown, operation?: string): number {
  if (
    typeof iterations !== "number" ||
    !Number.isInteger(iterations) ||
    iterations < PIN_LOCK_MIN_KDF_ITERATIONS ||
    iterations > PIN_LOCK_MAX_KDF_ITERATIONS
  ) {
    throw invalidInput(
      `kdfIterations must be an integer between ${PIN_LOCK_MIN_KDF_ITERATIONS} and ${PIN_LOCK_MAX_KDF_ITERATIONS}`,
      operation,
    );
  }
  return iterations;
}

function validateRecoveryKey(key: unknown, operation?: string): Uint8Array {
  if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) {
    throw invalidInput(`recoveryKey must be exactly ${KEY_BYTES} bytes`, operation);
  }
  return key;
}

function validatePrivateKey(privateKey: unknown, operation?: string): Uint8Array {
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== PRIVATE_KEY_BYTES) {
    throw invalidInput(
      `privateKey must be exactly ${PRIVATE_KEY_BYTES} bytes`,
      operation,
    );
  }
  return privateKey;
}

function decodePublicKeyHex(
  publicKeyHex: unknown,
  field: string,
  operation?: string,
): Uint8Array {
  if (!isLowercaseHexOfBytes(publicKeyHex, PUBLIC_KEY_BYTES)) {
    throw invalidInput(
      `${field} must be a lowercase ${PUBLIC_KEY_BYTES}-byte hex value`,
      operation,
    );
  }
  const bytes = hexToBytes(publicKeyHex);
  if (bytes[0] !== UNCOMPRESSED_POINT_PREFIX) {
    throw invalidInput(`${field} must be an uncompressed P-256 public key`, operation);
  }
  return bytes;
}

function decodeCiphertextBase64Url(value: unknown, operation?: string): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw invalidInput("ciphertextBase64Url must be canonical unpadded base64url", operation);
  }
  let bytes: Uint8Array;
  try {
    bytes = base64UrlToBytes(value);
  } catch {
    throw invalidInput("ciphertextBase64Url must be canonical unpadded base64url", operation);
  }
  if (bytes.length < TAG_BYTES || bytesToBase64Url(bytes) !== value) {
    throw invalidInput("ciphertextBase64Url must be canonical unpadded base64url", operation);
  }
  return bytes;
}

function validateRecoveryBundle(
  recovery: unknown,
  operation?: string,
): PinLockRecoveryBundle {
  if (!recovery || typeof recovery !== "object" || Array.isArray(recovery)) {
    throw invalidInput("recovery must be an object", operation);
  }
  const record = recovery as Record<string, unknown>;
  assertExactKeys(record, RECOVERY_KEYS, [], "pin lock recovery bundle", operation);
  if (!isLowercaseHexOfBytes(record.ivHex, IV_BYTES)) {
    throw invalidInput(`recovery.ivHex must be a lowercase ${IV_BYTES}-byte hex value`, operation);
  }
  if (!isLowercaseHexOfBytes(record.wrappedPrivateKeyHex, WRAPPED_PRIVATE_KEY_BYTES)) {
    throw invalidInput(
      `recovery.wrappedPrivateKeyHex must be a lowercase ${WRAPPED_PRIVATE_KEY_BYTES}-byte hex value`,
      operation,
    );
  }
  return {
    ivHex: record.ivHex,
    wrappedPrivateKeyHex: record.wrappedPrivateKeyHex,
  };
}

export function validatePinLockBundle(
  bundle: PinLockBundle,
  operation?: string,
): void {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
    throw invalidInput("pin lock bundle is required", operation);
  }
  const record = bundle as unknown as Record<string, unknown>;
  assertExactKeys(
    record,
    BUNDLE_REQUIRED_KEYS,
    ["recovery"],
    "pin lock bundle",
    operation,
  );
  if (record.version !== PIN_LOCK_VERSION) {
    throw invalidInput(`pin lock bundle version must be ${PIN_LOCK_VERSION}`, operation);
  }
  validateKdfIterations(record.kdfIterations, operation);
  if (!isLowercaseHexOfBytes(record.saltHex, SALT_BYTES)) {
    throw invalidInput(`saltHex must be a lowercase ${SALT_BYTES}-byte hex value`, operation);
  }
  decodePublicKeyHex(record.publicKeyHex, "publicKeyHex", operation);
  if (!isLowercaseHexOfBytes(record.ivHex, IV_BYTES)) {
    throw invalidInput(`ivHex must be a lowercase ${IV_BYTES}-byte hex value`, operation);
  }
  if (!isLowercaseHexOfBytes(record.wrappedPrivateKeyHex, WRAPPED_PRIVATE_KEY_BYTES)) {
    throw invalidInput(
      `wrappedPrivateKeyHex must be a lowercase ${WRAPPED_PRIVATE_KEY_BYTES}-byte hex value`,
      operation,
    );
  }
  if (record.recovery !== undefined) {
    validateRecoveryBundle(record.recovery, operation);
  }
}

export function validateSealedPinLockPayload(
  payload: SealedPinLockPayload,
  operation?: string,
): void {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw invalidInput("sealed pin lock payload is required", operation);
  }
  const record = payload as unknown as Record<string, unknown>;
  assertExactKeys(
    record,
    SEALED_PAYLOAD_KEYS,
    [],
    "sealed pin lock payload",
    operation,
  );
  if (record.version !== PIN_LOCK_VERSION) {
    throw invalidInput(
      `sealed pin lock payload version must be ${PIN_LOCK_VERSION}`,
      operation,
    );
  }
  decodePublicKeyHex(record.ephemeralPublicKeyHex, "ephemeralPublicKeyHex", operation);
  if (!isLowercaseHexOfBytes(record.ivHex, IV_BYTES)) {
    throw invalidInput(`ivHex must be a lowercase ${IV_BYTES}-byte hex value`, operation);
  }
  decodeCiphertextBase64Url(record.ciphertextBase64Url, operation);
}

async function derivePinWrappingKey(
  pinBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  operation: string,
): Promise<CryptoKey> {
  try {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      pinBytes as BufferSource,
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: salt as BufferSource,
        iterations,
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to derive PIN wrapping key", cause, operation);
  }
}

async function deriveRecoveryWrappingKey(
  recoveryKey: Uint8Array,
  operation: string,
): Promise<CryptoKey> {
  try {
    const ikm = await crypto.subtle.importKey(
      "raw",
      recoveryKey.slice(),
      "HKDF",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array() as BufferSource,
        info: PIN_RECOVERY_HKDF_INFO as BufferSource,
      },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to derive recovery wrapping key", cause, operation);
  }
}

async function deriveSealContentKey(
  sharedSecret: Uint8Array,
  ephemeralPublicKey: Uint8Array,
  recipientPublicKey: Uint8Array,
  operation: string,
): Promise<CryptoKey> {
  try {
    const ikm = await crypto.subtle.importKey(
      "raw",
      sharedSecret as BufferSource,
      "HKDF",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: concatBytes(ephemeralPublicKey, recipientPublicKey) as BufferSource,
        info: PIN_SEAL_HKDF_INFO as BufferSource,
      },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to derive content encryption key", cause, operation);
  }
}

async function importP256PublicKey(
  publicKeyBytes: Uint8Array,
  operation: string,
): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey(
      "raw",
      publicKeyBytes as BufferSource,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
  } catch (cause) {
    throw invalidInput("invalid P-256 public key", operation);
  }
}

async function importP256PrivateKey(
  privateKeyBytes: Uint8Array,
  publicKeyBytes: Uint8Array,
  operation: string,
): Promise<CryptoKey> {
  const x = publicKeyBytes.subarray(1, 1 + COORDINATE_BYTES);
  const y = publicKeyBytes.subarray(1 + COORDINATE_BYTES, PUBLIC_KEY_BYTES);
  const jwk: JsonWebKey = {
    kty: "EC",
    crv: "P-256",
    d: bytesToBase64Url(privateKeyBytes),
    x: bytesToBase64Url(x),
    y: bytesToBase64Url(y),
    ext: false,
  };
  try {
    return await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"],
    );
  } catch (cause) {
    throw operationFailed("invalid P-256 private key", cause, operation);
  }
}

function fixedScalarBytes(dBase64Url: string, operation: string): Uint8Array {
  const raw = base64UrlToBytes(dBase64Url);
  if (raw.length === PRIVATE_KEY_BYTES) return raw;
  if (raw.length > PRIVATE_KEY_BYTES) {
    throw operationFailed("exported P-256 private scalar exceeds 32 bytes", undefined, operation);
  }
  const padded = new Uint8Array(PRIVATE_KEY_BYTES);
  padded.set(raw, PRIVATE_KEY_BYTES - raw.length);
  return padded;
}

/**
 * Generates a P-256 PIN-lock keypair and wraps its private scalar under a
 * PBKDF2-SHA-256 key derived from `pin` (with AES-256-GCM authentication).
 * When `options.recoveryKey` (32 bytes, e.g. the user's DEK) is provided, a
 * second AES-256-GCM wrapper allows recovering the private key without the PIN.
 */
export async function createPinLockBundle(
  pin: string,
  options: CreatePinLockBundleOptions = {},
): Promise<PinLockBundle> {
  const operation = "createPinLockBundle";
  const kdfIterations =
    options.kdfIterations === undefined
      ? PIN_LOCK_DEFAULT_KDF_ITERATIONS
      : validateKdfIterations(options.kdfIterations, operation);
  const recoveryKeyCopy =
    options.recoveryKey === undefined
      ? undefined
      : validateRecoveryKey(options.recoveryKey, operation).slice();
  const pinBytes = validatePin(pin, operation);

  let privateKeyBytes: Uint8Array | undefined;
  try {
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"],
    );
    const publicKeyBytes = new Uint8Array(
      await crypto.subtle.exportKey("raw", keyPair.publicKey),
    );
    const jwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
    if (!jwk.d) {
      throw operationFailed("exported P-256 private key missing scalar", undefined, operation);
    }
    privateKeyBytes = fixedScalarBytes(jwk.d, operation);

    const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const wrappingKey = await derivePinWrappingKey(
      pinBytes,
      salt,
      kdfIterations,
      operation,
    );
    const pinAad = concatBytes(PIN_WRAP_AAD_PREFIX, publicKeyBytes);
    const wrapped = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv as BufferSource, additionalData: pinAad as BufferSource },
        wrappingKey,
        privateKeyBytes as BufferSource,
      ),
    );

    const bundle: PinLockBundle = {
      version: PIN_LOCK_VERSION,
      kdfIterations,
      saltHex: bytesToHex(salt),
      publicKeyHex: bytesToHex(publicKeyBytes),
      ivHex: bytesToHex(iv),
      wrappedPrivateKeyHex: bytesToHex(wrapped),
    };

    if (recoveryKeyCopy) {
      const recoveryIv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
      const recoveryWrappingKey = await deriveRecoveryWrappingKey(
        recoveryKeyCopy,
        operation,
      );
      const recoveryAad = concatBytes(PIN_RECOVERY_AAD_PREFIX, publicKeyBytes);
      const recoveryWrapped = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: recoveryIv as BufferSource,
            additionalData: recoveryAad as BufferSource,
          },
          recoveryWrappingKey,
          privateKeyBytes as BufferSource,
        ),
      );
      bundle.recovery = {
        ivHex: bytesToHex(recoveryIv),
        wrappedPrivateKeyHex: bytesToHex(recoveryWrapped),
      };
    }

    return bundle;
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to create PIN lock bundle", cause, operation);
  } finally {
    pinBytes.fill(0);
    recoveryKeyCopy?.fill(0);
    privateKeyBytes?.fill(0);
  }
}

/**
 * Unwraps the 32-byte P-256 private scalar from `bundle` using `pin`.
 * The AES-256-GCM authentication tag verifies both the PIN and `publicKeyHex`.
 * Callers should zero the returned bytes once unlocking finishes.
 */
export async function unwrapPinLockPrivateKey(
  bundle: PinLockBundle,
  pin: string,
): Promise<Uint8Array> {
  const operation = "unwrapPinLockPrivateKey";
  validatePinLockBundle(bundle, operation);
  const pinBytes = validatePin(pin, operation);
  const publicKeyBytes = hexToBytes(bundle.publicKeyHex);
  const salt = hexToBytes(bundle.saltHex);
  const iv = hexToBytes(bundle.ivHex);
  const wrapped = hexToBytes(bundle.wrappedPrivateKeyHex);

  let privateKeyBytes: Uint8Array | undefined;
  try {
    const wrappingKey = await derivePinWrappingKey(
      pinBytes,
      salt,
      bundle.kdfIterations,
      operation,
    );
    const pinAad = concatBytes(PIN_WRAP_AAD_PREFIX, publicKeyBytes);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: pinAad as BufferSource },
      wrappingKey,
      wrapped as BufferSource,
    );
    privateKeyBytes = new Uint8Array(plaintext);
    validatePrivateKey(privateKeyBytes, operation);
    await importP256PrivateKey(privateKeyBytes, publicKeyBytes, operation);
    return privateKeyBytes;
  } catch (cause) {
    privateKeyBytes?.fill(0);
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to unwrap PIN lock private key", cause, operation);
  } finally {
    pinBytes.fill(0);
  }
}

/**
 * Unwraps the 32-byte P-256 private scalar from `bundle.recovery` using a
 * 32-byte recovery key (such as the user's DEK).
 * Callers should zero the returned bytes once unlocking finishes.
 */
export async function unwrapPinLockPrivateKeyWithRecoveryKey(
  bundle: PinLockBundle,
  recoveryKey: Uint8Array,
): Promise<Uint8Array> {
  const operation = "unwrapPinLockPrivateKeyWithRecoveryKey";
  validatePinLockBundle(bundle, operation);
  const recoveryKeyCopy = validateRecoveryKey(recoveryKey, operation).slice();
  if (!bundle.recovery) {
    recoveryKeyCopy.fill(0);
    throw invalidInput("pin lock bundle has no recovery wrapper", operation);
  }

  const publicKeyBytes = hexToBytes(bundle.publicKeyHex);
  const iv = hexToBytes(bundle.recovery.ivHex);
  const wrapped = hexToBytes(bundle.recovery.wrappedPrivateKeyHex);

  let privateKeyBytes: Uint8Array | undefined;
  try {
    const wrappingKey = await deriveRecoveryWrappingKey(recoveryKeyCopy, operation);
    const recoveryAad = concatBytes(PIN_RECOVERY_AAD_PREFIX, publicKeyBytes);
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as BufferSource,
        additionalData: recoveryAad as BufferSource,
      },
      wrappingKey,
      wrapped as BufferSource,
    );
    privateKeyBytes = new Uint8Array(plaintext);
    validatePrivateKey(privateKeyBytes, operation);
    await importP256PrivateKey(privateKeyBytes, publicKeyBytes, operation);
    return privateKeyBytes;
  } catch (cause) {
    privateKeyBytes?.fill(0);
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to recover PIN lock private key", cause, operation);
  } finally {
    recoveryKeyCopy.fill(0);
  }
}

/**
 * Checks whether `pin` authenticates `bundle` via AES-256-GCM decryption.
 * Returns `false` for a wrong PIN; throws `invalid_input` for malformed inputs.
 */
export async function verifyPinLock(
  bundle: PinLockBundle,
  pin: string,
): Promise<boolean> {
  try {
    const privateKey = await unwrapPinLockPrivateKey(bundle, pin);
    privateKey.fill(0);
    return true;
  } catch (cause) {
    if (cause instanceof PasskeyKeyError && cause.category === "operation_failed") {
      return false;
    }
    throw cause;
  }
}

/**
 * Encrypts `plaintext` to a PIN-lock bundle's public key using ephemeral
 * ECDH P-256 + HKDF-SHA-256 + AES-256-GCM. Requires no secret key material.
 */
export async function sealForPinLock(
  publicKeyHex: string,
  plaintext: Uint8Array,
): Promise<SealedPinLockPayload> {
  const operation = "sealForPinLock";
  if (!(plaintext instanceof Uint8Array)) {
    throw invalidInput("plaintext must be a Uint8Array", operation);
  }
  const recipientPublicKeyBytes = decodePublicKeyHex(
    publicKeyHex,
    "publicKeyHex",
    operation,
  );
  const recipientPublicKey = await importP256PublicKey(
    recipientPublicKeyBytes,
    operation,
  );

  let sharedSecret: Uint8Array | undefined;
  try {
    const ephemeral = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"],
    );
    const ephemeralPublicKeyBytes = new Uint8Array(
      await crypto.subtle.exportKey("raw", ephemeral.publicKey),
    );
    sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "ECDH", public: recipientPublicKey },
        ephemeral.privateKey,
        KEY_BYTES * 8,
      ),
    );
    const contentKey = await deriveSealContentKey(
      sharedSecret,
      ephemeralPublicKeyBytes,
      recipientPublicKeyBytes,
      operation,
    );
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const aad = concatBytes(
      PIN_SEAL_AAD_PREFIX,
      ephemeralPublicKeyBytes,
      recipientPublicKeyBytes,
    );
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
        contentKey,
        plaintext as BufferSource,
      ),
    );
    return {
      version: PIN_LOCK_VERSION,
      ephemeralPublicKeyHex: bytesToHex(ephemeralPublicKeyBytes),
      ivHex: bytesToHex(iv),
      ciphertextBase64Url: bytesToBase64Url(ciphertext),
    };
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to seal payload for PIN lock", cause, operation);
  } finally {
    sharedSecret?.fill(0);
  }
}

/**
 * Decrypts a `SealedPinLockPayload` using an already-unwrapped 32-byte P-256
 * private key and its matching uncompressed public key hex.
 */
export async function openPinLockPayload(
  privateKey: Uint8Array,
  publicKeyHex: string,
  sealed: SealedPinLockPayload,
): Promise<Uint8Array> {
  const operation = "openPinLockPayload";
  validatePrivateKey(privateKey, operation);
  const recipientPublicKeyBytes = decodePublicKeyHex(
    publicKeyHex,
    "publicKeyHex",
    operation,
  );
  validateSealedPinLockPayload(sealed, operation);

  const ephemeralPublicKeyBytes = hexToBytes(sealed.ephemeralPublicKeyHex);
  const iv = hexToBytes(sealed.ivHex);
  const ciphertext = decodeCiphertextBase64Url(sealed.ciphertextBase64Url, operation);

  const ephemeralPublicKey = await importP256PublicKey(
    ephemeralPublicKeyBytes,
    operation,
  );
  const recipientPrivateKey = await importP256PrivateKey(
    privateKey,
    recipientPublicKeyBytes,
    operation,
  );

  let sharedSecret: Uint8Array | undefined;
  try {
    sharedSecret = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: "ECDH", public: ephemeralPublicKey },
        recipientPrivateKey,
        KEY_BYTES * 8,
      ),
    );
    const contentKey = await deriveSealContentKey(
      sharedSecret,
      ephemeralPublicKeyBytes,
      recipientPublicKeyBytes,
      operation,
    );
    const aad = concatBytes(
      PIN_SEAL_AAD_PREFIX,
      ephemeralPublicKeyBytes,
      recipientPublicKeyBytes,
    );
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
      contentKey,
      ciphertext as BufferSource,
    );
    return new Uint8Array(plaintext);
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to open sealed PIN lock payload", cause, operation);
  } finally {
    sharedSecret?.fill(0);
  }
}

export async function openPinLockPayloadWithPin(
  bundle: PinLockBundle,
  sealed: SealedPinLockPayload,
  pin: string,
): Promise<Uint8Array> {
  const privateKey = await unwrapPinLockPrivateKey(bundle, pin);
  try {
    return await openPinLockPayload(privateKey, bundle.publicKeyHex, sealed);
  } finally {
    privateKey.fill(0);
  }
}

export async function openPinLockPayloadWithRecoveryKey(
  bundle: PinLockBundle,
  sealed: SealedPinLockPayload,
  recoveryKey: Uint8Array,
): Promise<Uint8Array> {
  const privateKey = await unwrapPinLockPrivateKeyWithRecoveryKey(bundle, recoveryKey);
  try {
    return await openPinLockPayload(privateKey, bundle.publicKeyHex, sealed);
  } finally {
    privateKey.fill(0);
  }
}

export function encodePinLockBundle(bundle: PinLockBundle): string {
  validatePinLockBundle(bundle, "encodePinLockBundle");
  const canonical: PinLockBundle = {
    version: bundle.version,
    kdfIterations: bundle.kdfIterations,
    saltHex: bundle.saltHex,
    publicKeyHex: bundle.publicKeyHex,
    ivHex: bundle.ivHex,
    wrappedPrivateKeyHex: bundle.wrappedPrivateKeyHex,
    ...(bundle.recovery
      ? {
          recovery: {
            ivHex: bundle.recovery.ivHex,
            wrappedPrivateKeyHex: bundle.recovery.wrappedPrivateKeyHex,
          },
        }
      : {}),
  };
  return JSON.stringify(canonical);
}

export function decodePinLockBundle(record: string): PinLockBundle {
  const operation = "decodePinLockBundle";
  if (typeof record !== "string" || record.length === 0) {
    throw invalidInput("pin lock bundle JSON must be a non-empty string", operation);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(record);
  } catch {
    throw invalidInput("pin lock bundle must be valid JSON", operation);
  }
  validatePinLockBundle(parsed as PinLockBundle, operation);
  const bundle = parsed as PinLockBundle;
  return {
    version: bundle.version,
    kdfIterations: bundle.kdfIterations,
    saltHex: bundle.saltHex,
    publicKeyHex: bundle.publicKeyHex,
    ivHex: bundle.ivHex,
    wrappedPrivateKeyHex: bundle.wrappedPrivateKeyHex,
    ...(bundle.recovery
      ? {
          recovery: {
            ivHex: bundle.recovery.ivHex,
            wrappedPrivateKeyHex: bundle.recovery.wrappedPrivateKeyHex,
          },
        }
      : {}),
  };
}

export function encodeSealedPinLockPayload(payload: SealedPinLockPayload): string {
  validateSealedPinLockPayload(payload, "encodeSealedPinLockPayload");
  const canonical: SealedPinLockPayload = {
    version: payload.version,
    ephemeralPublicKeyHex: payload.ephemeralPublicKeyHex,
    ivHex: payload.ivHex,
    ciphertextBase64Url: payload.ciphertextBase64Url,
  };
  return JSON.stringify(canonical);
}

export function decodeSealedPinLockPayload(record: string): SealedPinLockPayload {
  const operation = "decodeSealedPinLockPayload";
  if (typeof record !== "string" || record.length === 0) {
    throw invalidInput("sealed pin lock payload JSON must be a non-empty string", operation);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(record);
  } catch {
    throw invalidInput("sealed pin lock payload must be valid JSON", operation);
  }
  validateSealedPinLockPayload(parsed as SealedPinLockPayload, operation);
  const payload = parsed as SealedPinLockPayload;
  return {
    version: payload.version,
    ephemeralPublicKeyHex: payload.ephemeralPublicKeyHex,
    ivHex: payload.ivHex,
    ciphertextBase64Url: payload.ciphertextBase64Url,
  };
}
