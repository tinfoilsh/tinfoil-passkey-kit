import type { PasskeyKeyStorage } from "./storage.js";

export interface PasskeyKeyProfile {
  version: 1;
  relyingPartyId: string;
  prfSalt: Uint8Array;
  hkdfInfo: Uint8Array;
}

export interface WrappedKey {
  profile: PasskeyKeyProfile;
  credentialId: string;
  kekIvHex: string;
  wrappedKeyHex: string;
}

export interface PasskeyUser {
  id: Uint8Array;
  name: string;
  displayName?: string;
}

export type PasskeyCapability = "supported" | "unsupported" | "unknown";
export type PasskeyInteraction = "interactive" | "immediatelyAvailable";
export type EnrollmentAttachment = "platform" | "any";
export type PasskeyAttachment = "platform" | "cross-platform";

export interface CreateAndWrapKeyInput {
  user: PasskeyUser;
  key: Uint8Array;
  /**
   * Credential IDs the user already has. An authenticator that holds one
   * refuses with `already_registered` instead of creating a second passkey
   * for the user, which would replace that one. Without it, nothing is
   * excluded.
   */
  excludeCredentialIds?: string[];
  signal?: AbortSignal;
}

export interface CreatedWrappedKey {
  credentialId: string;
  wrappedKey: WrappedKey;
  authenticatorAttachment: PasskeyAttachment | null;
  /** `removalVerifierHex` of the wrapped key's removal secret, for the server that stores it. */
  removalVerifierHex: string;
  /**
   * The authenticator's AAGUID as a lowercase UUID, which names the password
   * manager that holds the passkey, or `null` when the browser or
   * authenticator does not disclose it. Reported by the authenticator and
   * unverified: for display only.
   */
  aaguid: string | null;
  /**
   * The transports the registration reports, such as `internal`, `hybrid`, or
   * `usb`, as `getTransports()` gives them, or an empty list where the
   * browser does not report them.
   */
  transports: string[];
}

export interface RecoverKeyInput {
  wrappedKeys: WrappedKey[];
  preferredCredentialId?: string;
  signal?: AbortSignal;
  interaction?: PasskeyInteraction;
}

export interface RotateKeyInput extends RecoverKeyInput {
  /** A key to wrap in place of the recovered one, for a host that replaces the key as well. */
  nextKey?: Uint8Array;
  /** As in `RewrapKeyInput`: a ceremony with one of these security keys rotates too. */
  allowCrossPlatformCredentialIds?: string[];
}

export interface EvaluateCredentialInput {
  credentialIds: string[];
  preferredCredentialId?: string;
  signal?: AbortSignal;
  interaction?: PasskeyInteraction;
}

export interface PRFResult {
  output: Uint8Array;
}

export interface EvaluatedCredential {
  credentialId: string;
  prfResult: PRFResult;
  authenticatorAttachment: PasskeyAttachment | null;
}

export interface WrapKeyWithPRFResultInput {
  keyMaterial: Uint8Array;
  credentialId: string;
  prfResult: PRFResult;
}

export interface UnwrapKeyWithPRFResultInput {
  wrappedKey: WrappedKey;
  prfResult: PRFResult;
}

export interface RecoveredKey {
  credentialId: string;
  key: Uint8Array;
  /** The wrapped key that gave the key back, of the wrapped keys for `credentialId`. */
  wrappedKey: WrappedKey;
  authenticatorAttachment: PasskeyAttachment | null;
  /** `removalVerifierHex` of the removal secret of the wrapped key that gave the key back. */
  removalVerifierHex: string;
  /**
   * A replacement for `wrappedKey` under a fresh PRF salt, when the ceremony
   * rotated. It wraps `nextKey` instead of `key` when `rotateKey` was given one.
   */
  rotated?: RotatedWrappedKey;
}

export interface RewrappedKey {
  wrappedKey: WrappedKey;
  /** `removalVerifierHex` of the new wrapped key's removal secret, for the server that stores it. */
  removalVerifierHex: string;
}

export interface RotatedWrappedKey extends RewrappedKey {
  /** The removal secret, as `removalSecretHex` gives it, of the wrapped key this one replaces. */
  replacedRemovalSecretHex: string;
}

export interface RewrapKeyInput {
  key: Uint8Array;
  /**
   * Credential IDs the caller knows to be security keys, whose output is the
   * same on every device: a result cached from a `cross-platform` ceremony
   * with one of them wraps too. None by default.
   */
  allowCrossPlatformCredentialIds?: string[];
}

export interface PasskeyKeyManagerConfig {
  profile: PasskeyKeyProfile;
  relyingPartyName: string;
  timeoutMs?: number;
  storage?: PasskeyKeyStorage;
  enrollmentAttachment?: EnrollmentAttachment;
  rotateOnRecover?: boolean;
}

export interface PasskeyKeyManager {
  capability(input: {
    operation: "enroll" | "recover";
  }): Promise<PasskeyCapability>;
  createAndWrapKey(input: CreateAndWrapKeyInput): Promise<CreatedWrappedKey>;
  recoverKey(input: RecoverKeyInput): Promise<RecoveredKey>;
  rotateKey(input: RotateKeyInput): Promise<RecoveredKey>;
  evaluateCredential(input: EvaluateCredentialInput): Promise<EvaluatedCredential>;
  wrapKeyWithPRFResult(input: WrapKeyWithPRFResultInput): Promise<WrappedKey>;
  unwrapKeyWithPRFResult(input: UnwrapKeyWithPRFResultInput): Promise<Uint8Array>;
  recoverKeyFromCache(input: RecoverKeyInput): Promise<RecoveredKey | null>;
  rewrapKeyFromCache(input: RewrapKeyInput): Promise<RewrappedKey | null>;
  clearLocalState(): void;
  cancelActiveCeremony(): void;
}

export interface WrappedKeyRecord {
  version: 1;
  profile: {
    version: 1;
    relyingPartyId: string;
    prfSalt: string;
    hkdfInfo: string;
  };
  credentialId: string;
  kekIvHex: string;
  wrappedKeyHex: string;
}
