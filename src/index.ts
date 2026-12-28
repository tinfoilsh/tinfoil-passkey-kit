export { PasskeyKeyError } from "./errors.js";
export type { PasskeyKeyErrorCategory } from "./errors.js";
export { createPasskeyKeyManager } from "./kit.js";
export {
  deriveRemovalSecret,
  removalSecretHex,
  removalVerifierHex,
  unwrapKey,
  wrapKey,
} from "./crypto.js";
export {
  PIN_LOCK_DEFAULT_KDF_ITERATIONS,
  PIN_LOCK_MAX_KDF_ITERATIONS,
  PIN_LOCK_MIN_KDF_ITERATIONS,
  createPinLockBundle,
  decodePinLockBundle,
  decodeSealedPinLockPayload,
  encodePinLockBundle,
  encodeSealedPinLockPayload,
  openPinLockPayload,
  openPinLockPayloadWithPin,
  openPinLockPayloadWithRecoveryKey,
  sealForPinLock,
  unwrapPinLockPrivateKey,
  unwrapPinLockPrivateKeyWithRecoveryKey,
  validatePinLockBundle,
  validateSealedPinLockPayload,
  verifyPinLock,
} from "./pin-lock.js";
export {
  decodeWrappedKeyRecord,
  encodeWrappedKeyRecord,
} from "./wrapped-key-record-codec.js";
export {
  createInsecureBrowserLocalStoragePasskeyKeyStorage,
  createMemoryPasskeyKeyStorage,
} from "./storage.js";
export type { CachedPRFResult, PasskeyKeyStorage } from "./storage.js";
export type {
  CreateAndWrapKeyInput,
  CreatePinLockBundleOptions,
  CreatedWrappedKey,
  EvaluatedCredential,
  EvaluateCredentialInput,
  EnrollmentAttachment,
  PasskeyAttachment,
  PasskeyCapability,
  PasskeyInteraction,
  PasskeyKeyManager,
  PasskeyKeyManagerConfig,
  PasskeyKeyProfile,
  PasskeyUser,
  PinLockBundle,
  PinLockRecoveryBundle,
  PRFResult,
  RecoveredKey,
  RecoverKeyInput,
  RewrapKeyInput,
  RewrappedKey,
  SealedPinLockPayload,
  UnwrapKeyWithPRFResultInput,
  WrapKeyWithPRFResultInput,
  WrappedKey,
  WrappedKeyRecord,
} from "./types.js";
