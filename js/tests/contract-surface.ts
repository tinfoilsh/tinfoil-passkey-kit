import {
  decodeWrappedKeyRecord,
  deriveRemovalSecret,
  encodeWrappedKeyRecord,
  removalSecretHex,
  removalVerifierHex,
  unwrapKey,
  wrapKey,
} from "../../src/index.js";
import type {
  CachedPRFResult,
  CreateAndWrapKeyInput,
  CreatedWrappedKey,
  EvaluateCredentialInput,
  EvaluatedCredential,
  PasskeyAttachment,
  PasskeyKeyManager,
  PasskeyKeyManagerConfig,
  PasskeyKeyProfile,
  PasskeyKeyStorage,
  RecoveredKey,
  RecoverKeyInput,
  RewrapKeyInput,
  RewrappedKey,
  RotatedWrappedKey,
  RotateKeyInput,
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
    | "rotateKey"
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
    | "rotateOnRecover"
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
type RotateInputFields = Assert<
  Equal<
    keyof RotateKeyInput,
    | "wrappedKeys"
    | "preferredCredentialId"
    | "signal"
    | "interaction"
    | "nextKey"
    | "allowCrossPlatformCredentialIds"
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
    | "credentialId"
    | "key"
    | "wrappedKey"
    | "authenticatorAttachment"
    | "removalVerifierHex"
    | "rotated"
  >
>;
type RewrappedKeyFields = Assert<Equal<keyof RewrappedKey, "wrappedKey" | "removalVerifierHex">>;
type RotatedWrappedKeyFields = Assert<
  Equal<keyof RotatedWrappedKey, "wrappedKey" | "removalVerifierHex" | "replacedRemovalSecretHex">
>;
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

export type ContractSurface =
  | ProfileFields
  | WrappedKeyFields
  | ManagerMethods
  | ManagerConfigFields
  | CreateInputFields
  | RecoverInputFields
  | RotateInputFields
  | RewrapInputFields
  | WrapWithPRFInputFields
  | UnwrapWithPRFInputFields
  | EvaluateInputFields
  | AttachmentValues
  | CreatedWrappedKeyFields
  | EvaluatedCredentialFields
  | RecoveredKeyFields
  | RotatedWrappedKeyFields
  | WrappedKeyRecordFields
  | WrappedKeyRecordProfileFields
  | StorageMethods;

export const contractCodec = {
  encodeSignature,
  decodeSignature,
  wrapKeySignature,
  unwrapKeySignature,
  deriveRemovalSecretSignature,
  removalVerifierHexSignature,
  removalSecretHexSignature,
};
