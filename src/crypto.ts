import {
  base64UrlToBytes,
  bytesEqual,
  bytesToBase64Url,
  bytesToHex,
  hexToBytes,
} from "./codec.js";
import { invalidInput, operationFailed, PasskeyKeyError } from "./errors.js";
import type { PasskeyKeyProfile, WrappedKey } from "./types.js";

const KEY_BYTES = 32;
const PRF_OUTPUT_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const REMOVAL_SECRET_BYTES = 32;
const ROTATED_SALT_RANDOM_BYTES = 32;
// WebAuthn's limit on a credential ID's length.
const MAX_CREDENTIAL_ID_BYTES = 1023;
const REMOVAL_SECRET_INFO = new TextEncoder().encode("tinfoil-passkey-kit-removal-v1");
export const PROFILE_KEYS = [
  "version",
  "relyingPartyId",
  "prfSalt",
  "hkdfInfo",
] as const;

function assertBytes(value: unknown, name: string, allowEmpty = false): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || (!allowEmpty && value.length === 0)) {
    throw invalidInput(`${name} must be ${allowEmpty ? "a" : "a non-empty"} Uint8Array`);
  }
}

export function copyAndValidateProfile(profile: PasskeyKeyProfile): PasskeyKeyProfile {
  if (!profile || typeof profile !== "object") throw invalidInput("profile is required");
  const keys = Object.keys(profile).sort();
  const expected = [...PROFILE_KEYS].sort();
  if (keys.length !== expected.length || keys.some((key, index) => key !== expected[index])) {
    throw invalidInput(`profile must contain exactly ${PROFILE_KEYS.join(", ")}`);
  }
  if (profile.version !== 1) {
    throw invalidInput("profile.version must be 1");
  }
  if (typeof profile.relyingPartyId !== "string" || profile.relyingPartyId.length === 0) {
    throw invalidInput("profile.relyingPartyId must be a non-empty string");
  }
  assertBytes(profile.prfSalt, "profile.prfSalt");
  assertBytes(profile.hkdfInfo, "profile.hkdfInfo");
  return {
    version: profile.version,
    relyingPartyId: profile.relyingPartyId,
    prfSalt: profile.prfSalt.slice(),
    hkdfInfo: profile.hkdfInfo.slice(),
  };
}

export function profilesEqual(
  left: PasskeyKeyProfile,
  right: PasskeyKeyProfile,
): boolean {
  return (
    left.version === right.version &&
    left.relyingPartyId === right.relyingPartyId &&
    bytesEqual(left.prfSalt, right.prfSalt) &&
    bytesEqual(left.hkdfInfo, right.hkdfInfo)
  );
}

/** A salt for a rotated wrapped key: `prfSalt` followed by random bytes. */
export function rotatedSalt(prfSalt: Uint8Array): Uint8Array {
  const salt = new Uint8Array(prfSalt.length + ROTATED_SALT_RANDOM_BYTES);
  salt.set(prfSalt);
  crypto.getRandomValues(salt.subarray(prfSalt.length));
  return salt;
}

/** Whether `wrapped` is `profile`, or `profile` at a rotated salt. */
export function profileMatches(wrapped: PasskeyKeyProfile, profile: PasskeyKeyProfile): boolean {
  const rotated = wrapped.prfSalt.length === profile.prfSalt.length + ROTATED_SALT_RANDOM_BYTES;
  const prfSalt = rotated ? wrapped.prfSalt.subarray(0, profile.prfSalt.length) : wrapped.prfSalt;
  return profilesEqual({ ...wrapped, prfSalt }, profile);
}

export function decodeCanonicalBase64Url(
  value: unknown,
  field: string,
  operation?: string,
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw invalidInput(`${field} must be unpadded base64url`, operation);
  }
  try {
    const bytes = base64UrlToBytes(value);
    if (bytes.length === 0 || bytesToBase64Url(bytes) !== value) {
      throw invalidInput(`${field} must use canonical unpadded base64url`, operation);
    }
    return bytes;
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw invalidInput(`${field} must be unpadded base64url`, operation);
  }
}

export function validateCredentialId(credentialId: string, operation?: string): void {
  if (decodeCanonicalBase64Url(credentialId, "credentialId", operation).length > MAX_CREDENTIAL_ID_BYTES) {
    throw invalidInput(`credentialId must be at most ${MAX_CREDENTIAL_ID_BYTES} bytes`, operation);
  }
}

export function validateKey(key: Uint8Array, operation?: string): void {
  if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) {
    throw invalidInput(`key must be exactly ${KEY_BYTES} bytes`, operation);
  }
}

export function validateWrappedKey(wrapped: WrappedKey, profile: PasskeyKeyProfile): void {
  if (!wrapped || typeof wrapped !== "object") throw invalidInput("wrapped key is required");
  const keys = Object.keys(wrapped).sort();
  const expected = ["profile", "credentialId", "kekIvHex", "wrappedKeyHex"].sort();
  if (keys.length !== expected.length || keys.some((key, index) => key !== expected[index])) {
    throw invalidInput("wrapped key has unexpected fields");
  }
  const wrappedProfile = copyAndValidateProfile(wrapped.profile);
  if (!profileMatches(wrappedProfile, profile)) {
    throw invalidInput("wrapped key profile mismatch");
  }
  validateCredentialId(wrapped.credentialId);
  if (!/^[0-9a-f]{24}$/.test(wrapped.kekIvHex)) {
    throw invalidInput("kekIvHex must be a lowercase 12-byte hex value");
  }
  const ciphertextHexLength = (KEY_BYTES + AES_GCM_TAG_BYTES) * 2;
  if (!new RegExp(`^[0-9a-f]{${ciphertextHexLength}}$`).test(wrapped.wrappedKeyHex)) {
    throw invalidInput("wrappedKeyHex has an invalid format or length");
  }
}

export async function deriveWrappingKey(
  prfOutput: Uint8Array,
  profile: PasskeyKeyProfile,
): Promise<CryptoKey> {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length !== PRF_OUTPUT_BYTES) {
    throw invalidInput(`PRF output must be exactly ${PRF_OUTPUT_BYTES} bytes`);
  }
  try {
    const ikm = await crypto.subtle.importKey("raw", prfOutput.slice(), "HKDF", false, [
      "deriveKey",
    ]);
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array() as BufferSource,
        info: profile.hkdfInfo as BufferSource,
      },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to derive wrapping key", cause);
  }
}

/**
 * Wraps exactly 32 key bytes with a key derived from raw WebAuthn PRF
 * output, without starting a ceremony or accessing storage. The PRF
 * output is secret key material: callers must avoid logging,
 * transmitting, or retaining it longer than necessary. High-level
 * applications should prefer a manager's `createAndWrapKey`.
 */
export async function wrapKey(
  profile: PasskeyKeyProfile,
  credentialId: string,
  prfOutput: Uint8Array,
  key: Uint8Array,
  operation = "wrapKey",
): Promise<WrappedKey> {
  const validatedProfile = copyAndValidateProfile(profile);
  validateCredentialId(credentialId, operation);
  validateKey(key, operation);
  try {
    const wrappingKey = await deriveWrappingKey(prfOutput, validatedProfile);
    const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource },
      wrappingKey,
      key as BufferSource,
    );
    return {
      profile: validatedProfile,
      credentialId,
      kekIvHex: bytesToHex(iv),
      wrappedKeyHex: bytesToHex(new Uint8Array(ciphertext)),
    };
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to wrap key", cause, operation);
  }
}

/**
 * Unwraps a `WrappedKey` with a key derived from raw WebAuthn PRF
 * output, without starting a ceremony or accessing storage. The PRF
 * output is secret key material: callers must avoid logging,
 * transmitting, or retaining it longer than necessary. High-level
 * applications should prefer a manager's `recoverKey`.
 */
export async function unwrapKey(
  profile: PasskeyKeyProfile,
  prfOutput: Uint8Array,
  wrapped: WrappedKey,
  operation = "unwrapKey",
): Promise<Uint8Array> {
  const validatedProfile = copyAndValidateProfile(profile);
  validateWrappedKey(wrapped, validatedProfile);
  try {
    const wrappingKey = await deriveWrappingKey(prfOutput, validatedProfile);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: hexToBytes(wrapped.kekIvHex) as BufferSource },
      wrappingKey,
      hexToBytes(wrapped.wrappedKeyHex) as BufferSource,
    );
    const key = new Uint8Array(plaintext);
    validateKey(key, operation);
    return key;
  } catch (cause) {
    if (cause instanceof PasskeyKeyError) throw cause;
    throw operationFailed("failed to recover key", cause, operation);
  }
}

/**
 * Derives the secret that proves its holder knows the PRF output of the
 * passkey `wrapped` was wrapped under, for a server that deletes a wrapped key only on that
 * proof. It is HKDF-SHA-256 of the raw WebAuthn PRF output, salted with
 * the wrapped key's IV, under an info of its own: it reveals nothing about
 * the key-encryption key, and each wrapped key has its own. Send it only
 * to remove that wrapped key; store `removalVerifierHex` of it instead.
 * PRF output that does not open `wrapped` is refused with
 * `operation_failed`: a server that takes the first verifier sent for a
 * wrapped key would otherwise let that output's holder remove a wrapped key
 * its passkey does not open.
 */
export async function deriveRemovalSecret(
  profile: PasskeyKeyProfile,
  prfOutput: Uint8Array,
  wrapped: WrappedKey,
): Promise<Uint8Array> {
  const validatedProfile = copyAndValidateProfile(profile);
  validateWrappedKey(wrapped, validatedProfile);
  validatePrfOutput(prfOutput);
  // The secret must come from the very output and wrapped key that opened,
  // whatever the caller changes while the key is opened.
  const output = prfOutput.slice();
  const opened = { ...wrapped, profile: validatedProfile };
  try {
    (await unwrapKey(validatedProfile, output, opened, "deriveRemovalSecret")).fill(0);
    return await deriveOpenedRemovalSecret(output, opened);
  } finally {
    output.fill(0);
  }
}

/**
 * `deriveRemovalSecret` for a wrapped key `prfOutput` is known to open, as a
 * manager's ceremony has just opened it, without opening it again.
 */
export async function deriveOpenedRemovalSecret(
  prfOutput: Uint8Array,
  wrapped: WrappedKey,
): Promise<Uint8Array> {
  validatePrfOutput(prfOutput);
  try {
    const ikm = await crypto.subtle.importKey("raw", prfOutput.slice(), "HKDF", false, [
      "deriveBits",
    ]);
    const secret = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: hexToBytes(wrapped.kekIvHex) as BufferSource,
        info: REMOVAL_SECRET_INFO as BufferSource,
      },
      ikm,
      REMOVAL_SECRET_BYTES * 8,
    );
    return new Uint8Array(secret);
  } catch (cause) {
    throw operationFailed("failed to derive removal secret", cause);
  }
}

function validatePrfOutput(prfOutput: Uint8Array): void {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length !== PRF_OUTPUT_BYTES) {
    throw invalidInput(`PRF output must be exactly ${PRF_OUTPUT_BYTES} bytes`);
  }
}

/**
 * A removal secret as the lowercase hex a server takes to remove its
 * wrapped key. The hex is the secret itself: send it only for that removal.
 */
export function removalSecretHex(removalSecret: Uint8Array): string {
  validateRemovalSecret(removalSecret);
  return bytesToHex(removalSecret);
}

function validateRemovalSecret(removalSecret: Uint8Array): void {
  if (!(removalSecret instanceof Uint8Array) || removalSecret.length !== REMOVAL_SECRET_BYTES) {
    throw invalidInput(`removal secret must be exactly ${REMOVAL_SECRET_BYTES} bytes`);
  }
}

/**
 * The lowercase hex SHA-256 of a removal secret, which a server stores
 * with the wrapped key to check the secret against when it is removed.
 * It is not secret.
 */
export async function removalVerifierHex(removalSecret: Uint8Array): Promise<string> {
  validateRemovalSecret(removalSecret);
  try {
    return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", removalSecret.slice())));
  } catch (cause) {
    throw operationFailed("failed to derive removal verifier", cause);
  }
}
