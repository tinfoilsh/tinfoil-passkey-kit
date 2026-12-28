import {
  createPinLockBundle,
  decodePinLockBundle,
  decodeSealedPinLockPayload,
  decodeWrappedKeyRecord,
  deriveRemovalSecret,
  encodePinLockBundle,
  encodeSealedPinLockPayload,
  encodeWrappedKeyRecord,
  openPinLockPayload,
  openPinLockPayloadWithPin,
  openPinLockPayloadWithRecoveryKey,
  removalSecretHex,
  removalVerifierHex,
  sealForPinLock,
  unwrapKey,
  unwrapPinLockPrivateKey,
  unwrapPinLockPrivateKeyWithRecoveryKey,
  validatePinLockBundle,
  validateSealedPinLockPayload,
  verifyPinLock,
  wrapKey,
} from "../../src/index.js";
import type {
  CachedPRFResult,
  CreateAndWrapKeyInput,
  CreatePinLockBundleOptions,
  CreatedWrappedKey,
  EvaluateCredentialInput,
  EvaluatedCredential,
  PasskeyAttachment,
  PasskeyKeyManager,
  PasskeyKeyManagerConfig,
  PasskeyKeyProfile,
  PasskeyKeyStorage,
  PinLockBundle,
  PinLockRecoveryBundle,
  RecoveredKey,
  RecoverKeyInput,
  RewrapKeyInput,
  RewrappedKey,
  SealedPinLockPayload,
  UnwrapKeyWithPRFResultInput,
  WrapKeyWithPRFResultInput,
  WrappedKey,
  WrappedKeyRecord,
} from "../../src/index.js";

type Equal<Left, Right> =
  (<Value>() => Value extends Left ? 1 : 2) extends
  (<Value>() => Value extends Right ? 1 : 2)
    ? true
    : false;
type Assert<Value extends true> = Value;

type ProfileFields = Assert<
  Equal<
    keyof PasskeyKeyProfile,
    | "version"
    | "relyingPartyId"
    | "prfSalt"
    | "hkdfInfo"
  >
>;
type WrappedKeyFields = Assert<
  Equal<
    keyof WrappedKey,
    "profile" | "credentialId" | "kekIvHex" | "wrappedKeyHex"
  >
>;
type ManagerMethods = Assert<
  Equal<
    keyof PasskeyKeyManager,
    | "capability"
    | "createAndWrapKey"
    | "recoverKey"
    | "evaluateCredential"
    | "wrapKeyWithPRFResult"
    | "unwrapKeyWithPRFResult"
    | "recoverKeyFromCache"
    | "rewrapKeyFromCache"
    | "clearLocalState"
    | "cancelActiveCeremony"
  >
>;
type ManagerConfigFields = Assert<
  Equal<
    keyof PasskeyKeyManagerConfig,
    | "profile"
    | "relyingPartyName"
    | "timeoutMs"
    | "storage"
    | "enrollmentAttachment"
  >
>;
type CreateInputFields = Assert<
  Equal<keyof CreateAndWrapKeyInput, "user" | "key" | "excludeCredentialIds" | "signal">
>;
type RecoverInputFields = Assert<
  Equal<
    keyof RecoverKeyInput,
    "wrappedKeys" | "preferredCredentialId" | "signal" | "interaction"
  >
>;
type RewrapInputFields = Assert<
  Equal<keyof RewrapKeyInput, "key" | "allowCrossPlatformCredentialIds">
>;
type WrapWithPRFInputFields = Assert<
  Equal<
    keyof WrapKeyWithPRFResultInput,
    "keyMaterial" | "credentialId" | "prfResult"
  >
>;
type UnwrapWithPRFInputFields = Assert<
  Equal<keyof UnwrapKeyWithPRFResultInput, "wrappedKey" | "prfResult">
>;
type EvaluateInputFields = Assert<
  Equal<
    keyof EvaluateCredentialInput,
    "credentialIds" | "preferredCredentialId" | "signal" | "interaction"
  >
>;
type AttachmentValues = Assert<
  Equal<PasskeyAttachment, "platform" | "cross-platform">
>;
type CreatedWrappedKeyFields = Assert<
  Equal<
    keyof CreatedWrappedKey,
    | "credentialId"
    | "wrappedKey"
    | "authenticatorAttachment"
    | "removalVerifierHex"
    | "aaguid"
    | "transports"
  >
>;
type EvaluatedCredentialFields = Assert<
  Equal<
    keyof EvaluatedCredential,
    "credentialId" | "prfResult" | "authenticatorAttachment"
  >
>;
type RecoveredKeyFields = Assert<
  Equal<
    keyof RecoveredKey,
    "credentialId" | "key" | "wrappedKey" | "authenticatorAttachment" | "removalVerifierHex"
  >
>;
type RewrappedKeyFields = Assert<Equal<keyof RewrappedKey, "wrappedKey" | "removalVerifierHex">>;
type WrappedKeyRecordFields = Assert<
  Equal<
    keyof WrappedKeyRecord,
    "version" | "profile" | "credentialId" | "kekIvHex" | "wrappedKeyHex"
  >
>;
type WrappedKeyRecordProfileFields = Assert<
  Equal<
    keyof WrappedKeyRecord["profile"],
    "version" | "relyingPartyId" | "prfSalt" | "hkdfInfo"
  >
>;
const encodeSignature: (wrappedKey: WrappedKey) => string = encodeWrappedKeyRecord;
const decodeSignature: (json: string) => WrappedKey = decodeWrappedKeyRecord;
const wrapKeySignature: (
  profile: PasskeyKeyProfile,
  credentialId: string,
  prfOutput: Uint8Array,
  key: Uint8Array,
  operation?: string,
) => Promise<WrappedKey> = wrapKey;
const unwrapKeySignature: (
  profile: PasskeyKeyProfile,
  prfOutput: Uint8Array,
  wrapped: WrappedKey,
  operation?: string,
) => Promise<Uint8Array> = unwrapKey;
const deriveRemovalSecretSignature: (
  profile: PasskeyKeyProfile,
  prfOutput: Uint8Array,
  wrapped: WrappedKey,
) => Promise<Uint8Array> = deriveRemovalSecret;
const removalVerifierHexSignature: (removalSecret: Uint8Array) => Promise<string> =
  removalVerifierHex;
const removalSecretHexSignature: (removalSecret: Uint8Array) => string = removalSecretHex;
type StorageMethods = Assert<
  Equal<
    PasskeyKeyStorage,
    {
      loadCachedPRFResult(): CachedPRFResult | null;
      saveCachedPRFResult(result: CachedPRFResult): void;
      loadLocalCredentialId(): string | null;
      saveLocalCredentialId(credentialId: string): void;
      clear(): void;
    }
  >
>;

const createPinLockBundleSignature: (
  pin: string,
  options?: CreatePinLockBundleOptions,
) => Promise<PinLockBundle> = createPinLockBundle;
const verifyPinLockSignature: (
  bundle: PinLockBundle,
  pin: string,
) => Promise<boolean> = verifyPinLock;
const unwrapPinLockPrivateKeySignature: (
  bundle: PinLockBundle,
  pin: string,
) => Promise<Uint8Array> = unwrapPinLockPrivateKey;
const unwrapPinLockPrivateKeyWithRecoveryKeySignature: (
  bundle: PinLockBundle,
  recoveryKey: Uint8Array,
) => Promise<Uint8Array> = unwrapPinLockPrivateKeyWithRecoveryKey;
const sealForPinLockSignature: (
  publicKeyHex: string,
  plaintext: Uint8Array,
) => Promise<SealedPinLockPayload> = sealForPinLock;
const openPinLockPayloadSignature: (
  privateKey: Uint8Array,
  publicKeyHex: string,
  sealed: SealedPinLockPayload,
) => Promise<Uint8Array> = openPinLockPayload;
const openPinLockPayloadWithPinSignature: (
  bundle: PinLockBundle,
  sealed: SealedPinLockPayload,
  pin: string,
) => Promise<Uint8Array> = openPinLockPayloadWithPin;
const openPinLockPayloadWithRecoveryKeySignature: (
  bundle: PinLockBundle,
  sealed: SealedPinLockPayload,
  recoveryKey: Uint8Array,
) => Promise<Uint8Array> = openPinLockPayloadWithRecoveryKey;
const encodePinLockBundleSignature: (bundle: PinLockBundle) => string =
  encodePinLockBundle;
const decodePinLockBundleSignature: (record: string) => PinLockBundle =
  decodePinLockBundle;
const encodeSealedPinLockPayloadSignature: (
  payload: SealedPinLockPayload,
) => string = encodeSealedPinLockPayload;
const decodeSealedPinLockPayloadSignature: (
  record: string,
) => SealedPinLockPayload = decodeSealedPinLockPayload;
const validatePinLockBundleSignature: (bundle: PinLockBundle) => void =
  validatePinLockBundle;
const validateSealedPinLockPayloadSignature: (
  payload: SealedPinLockPayload,
) => void = validateSealedPinLockPayload;
type PinLockBundleFields = Assert<
  Equal<
    keyof PinLockBundle,
    | "version"
    | "kdfIterations"
    | "saltHex"
    | "publicKeyHex"
    | "ivHex"
    | "wrappedPrivateKeyHex"
    | "recovery"
  >
>;
type PinLockRecoveryBundleFields = Assert<
  Equal<keyof PinLockRecoveryBundle, "ivHex" | "wrappedPrivateKeyHex">
>;
type SealedPinLockPayloadFields = Assert<
  Equal<
    keyof SealedPinLockPayload,
    "version" | "ephemeralPublicKeyHex" | "ivHex" | "ciphertextBase64Url"
  >
>;

export type ContractSurface =
  | ProfileFields
  | WrappedKeyFields
  | ManagerMethods
  | ManagerConfigFields
  | CreateInputFields
  | RecoverInputFields
  | RewrapInputFields
  | WrapWithPRFInputFields
  | UnwrapWithPRFInputFields
  | EvaluateInputFields
  | AttachmentValues
  | CreatedWrappedKeyFields
  | EvaluatedCredentialFields
  | RecoveredKeyFields
  | RewrappedKeyFields
  | WrappedKeyRecordFields
  | WrappedKeyRecordProfileFields
  | PinLockBundleFields
  | PinLockRecoveryBundleFields
  | SealedPinLockPayloadFields
  | StorageMethods;

export const contractCodec = {
  encodeSignature,
  decodeSignature,
  wrapKeySignature,
  unwrapKeySignature,
  deriveRemovalSecretSignature,
  removalVerifierHexSignature,
  removalSecretHexSignature,
  createPinLockBundleSignature,
  verifyPinLockSignature,
  unwrapPinLockPrivateKeySignature,
  unwrapPinLockPrivateKeyWithRecoveryKeySignature,
  sealForPinLockSignature,
  openPinLockPayloadSignature,
  openPinLockPayloadWithPinSignature,
  openPinLockPayloadWithRecoveryKeySignature,
  encodePinLockBundleSignature,
  decodePinLockBundleSignature,
  encodeSealedPinLockPayloadSignature,
  decodeSealedPinLockPayloadSignature,
  validatePinLockBundleSignature,
  validateSealedPinLockPayloadSignature,
};
