import {
  copyAndValidateProfile,
  deriveOpenedRemovalSecret,
  profilesEqual,
  removalSecretHex,
  removalVerifierHex,
  unwrapKey,
  validateCredentialId,
  validateKey,
  validateWrappedKey,
  wrapKey,
} from "./crypto.js";
import { bytesToHex } from "./codec.js";
import { invalidInput, PasskeyKeyError } from "./errors.js";
import { capability as detectCapability } from "./support.js";
import type { CachedPRFResult } from "./storage.js";
import type {
  CreateAndWrapKeyInput,
  EvaluateCredentialInput,
  PasskeyAttachment,
  PasskeyKeyManager,
  PasskeyKeyManagerConfig,
  PasskeyUser,
  RecoveredKey,
  RecoverKeyInput,
  RotateKeyInput,
  UnwrapKeyWithPRFResultInput,
  WrapKeyWithPRFResultInput,
  WrappedKey,
} from "./types.js";
import {
  createPrfCredential,
  evaluatePrfCredential,
  type CeremonyContext,
  type InternalPrfResult,
  type PrfInputs,
} from "./webauthn.js";

const DEFAULT_TIMEOUT_MS = 60_000;
const MIN_TIMEOUT_MS = 1;
const MAX_TIMEOUT_MS = 2_147_483_647;
const ROTATED_SALT_RANDOM_BYTES = 32;

interface ActiveCeremony {
  token: symbol;
  operation: string;
  cancel(error: PasskeyKeyError): void;
}

function mapCeremonyError(error: unknown, operation: string): PasskeyKeyError {
  if (error instanceof PasskeyKeyError) {
    if (error.operation) return error;
    return new PasskeyKeyError(error.category, error.message, {
      cause: error.cause,
      operation,
    });
  }
  if (error instanceof DOMException && error.name === "NotAllowedError") {
    return new PasskeyKeyError(
      "cancelled",
      "the prompt was dismissed or no eligible credential was available",
      { cause: error, operation },
    );
  }
  if (error instanceof DOMException && error.name === "AbortError") {
    return new PasskeyKeyError("cancelled", "the passkey operation was cancelled", {
      cause: error,
      operation,
    });
  }
  return new PasskeyKeyError("operation_failed", "the passkey operation failed", {
    cause: error,
    operation,
  });
}

function context(
  profile: PasskeyKeyProfileSnapshot,
  relyingPartyName: string,
  timeoutMs: number,
): CeremonyContext {
  return {
    rpId: profile.relyingPartyId,
    rpName: relyingPartyName,
    prfInput: profile.prfSalt,
    timeoutMs,
  };
}

type PasskeyKeyProfileSnapshot = ReturnType<typeof copyAndValidateProfile>;

function copyUser(user: PasskeyUser): PasskeyUser {
  if (!user || typeof user !== "object") throw invalidInput("user is required");
  return {
    id: user.id instanceof Uint8Array ? user.id.slice() : user.id,
    name: user.name,
    displayName: user.displayName,
  };
}

async function removalVerifierOf(wrapped: WrappedKey, prfOutput: Uint8Array): Promise<string> {
  return removalVerifierHex(await deriveOpenedRemovalSecret(prfOutput, wrapped));
}

function outputWraps(
  source: { credentialId: string; authenticatorAttachment?: PasskeyAttachment | null },
  securityKeys: string[],
): boolean {
  return (
    source.authenticatorAttachment === "platform" ||
    (source.authenticatorAttachment === "cross-platform" &&
      securityKeys.includes(source.credentialId))
  );
}

function copyCredentialIds(
  credentialIds: string[] | undefined,
  field: string,
  operation: string,
): string[] {
  if (credentialIds === undefined) return [];
  if (!Array.isArray(credentialIds)) {
    throw invalidInput(`${field} must be an array`, operation);
  }
  const copied = [...credentialIds];
  for (const credentialId of copied) validateCredentialId(credentialId, operation);
  return copied;
}

function copyWrappedKeys(wrappedKeys: WrappedKey[]): WrappedKey[] {
  if (!Array.isArray(wrappedKeys) || wrappedKeys.length === 0) {
    throw invalidInput("at least one wrapped key is required");
  }
  return wrappedKeys.map((wrapped) => {
    if (!wrapped || typeof wrapped !== "object") {
      throw invalidInput("wrapped key is required");
    }
    return {
      ...wrapped,
      profile: copyAndValidateProfile(wrapped.profile),
    };
  });
}

export function createPasskeyKeyManager(
  config: PasskeyKeyManagerConfig,
): PasskeyKeyManager {
  if (!config || typeof config !== "object") throw invalidInput("manager config is required");
  const profile = copyAndValidateProfile(config.profile);
  if (
    typeof config.relyingPartyName !== "string" ||
    config.relyingPartyName.length === 0
  ) {
    throw invalidInput("relyingPartyName must be a non-empty string");
  }
  const relyingPartyName = config.relyingPartyName;
  if (
    config.timeoutMs !== undefined &&
    (!Number.isFinite(config.timeoutMs) ||
      config.timeoutMs < MIN_TIMEOUT_MS ||
      config.timeoutMs > MAX_TIMEOUT_MS)
  ) {
    throw invalidInput(
      `timeoutMs must be between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}`,
    );
  }
  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const enrollmentAttachment = config.enrollmentAttachment ?? "platform";
  if (enrollmentAttachment !== "platform" && enrollmentAttachment !== "any") {
    throw invalidInput("enrollmentAttachment must be platform or any");
  }
  const rotateOnRecover = config.rotateOnRecover ?? false;
  if (typeof rotateOnRecover !== "boolean") {
    throw invalidInput("rotateOnRecover must be a boolean");
  }
  let activeCeremony: ActiveCeremony | null = null;

  // A rotated salt is the profile's salt followed by ROTATED_SALT_RANDOM_BYTES random bytes.
  function profileFor(record: PasskeyKeyProfileSnapshot): PasskeyKeyProfileSnapshot {
    const rotated =
      record.prfSalt.length === profile.prfSalt.length + ROTATED_SALT_RANDOM_BYTES &&
      profile.prfSalt.every((byte, index) => byte === record.prfSalt[index]);
    return rotated ? { ...profile, prfSalt: record.prfSalt } : profile;
  }

  async function runCeremony<Result extends InternalPrfResult>(
    operation: string,
    callerSignal: AbortSignal | undefined,
    perform: (signal: AbortSignal) => Promise<Result>,
  ): Promise<Result> {
    if (activeCeremony) {
      throw new PasskeyKeyError(
        "operation_in_progress",
        "another passkey ceremony is in progress",
        { operation },
      );
    }
    if (callerSignal?.aborted) {
      throw new PasskeyKeyError("cancelled", "the passkey operation was cancelled", {
        cause: callerSignal.reason,
        operation,
      });
    }

    const token = Symbol(operation);
    const controller = new AbortController();
    let rejectInterruption: ((error: PasskeyKeyError) => void) | undefined;
    const interrupted = new Promise<never>((_, reject) => {
      rejectInterruption = reject;
    });
    const cancel = (error: PasskeyKeyError) => {
      rejectInterruption?.(error);
      controller.abort(error);
    };
    activeCeremony = { token, operation, cancel };
    const cancelFromCaller = () =>
      cancel(
        new PasskeyKeyError("cancelled", "the passkey operation was cancelled", {
          cause: callerSignal?.reason,
          operation,
        }),
      );
    callerSignal?.addEventListener("abort", cancelFromCaller, { once: true });
    const timeout = setTimeout(
      () =>
        cancel(
          new PasskeyKeyError("timeout", "the passkey operation timed out", {
            operation,
          }),
        ),
      timeoutMs,
    );

    try {
      return await Promise.race([perform(controller.signal), interrupted]);
    } catch (error) {
      throw mapCeremonyError(error, operation);
    } finally {
      clearTimeout(timeout);
      callerSignal?.removeEventListener("abort", cancelFromCaller);
      if (activeCeremony?.token === token) activeCeremony = null;
    }
  }

  function recordSuccessfulCredential(
    result: InternalPrfResult,
    prfSalt = profile.prfSalt,
  ): void {
    try {
      config.storage?.saveCachedPRFResult({
        profile: copyAndValidateProfile({ ...profile, prfSalt }),
        credentialId: result.credentialId,
        prfOutput: result.prfOutput.slice(),
        authenticatorAttachment: result.authenticatorAttachment,
      });
    } catch {
      // Storage is best-effort and cannot invalidate a successful ceremony.
    }
    if (result.authenticatorAttachment === "platform") {
      try {
        config.storage?.saveLocalCredentialId(result.credentialId);
      } catch {
        // Storage is best-effort and cannot invalidate a successful ceremony.
      }
    }
  }

  function loadCachedResult(): CachedPRFResult | null {
    let result: CachedPRFResult | null;
    try {
      result = config.storage?.loadCachedPRFResult() ?? null;
    } catch {
      return null;
    }
    if (!result) return null;
    let cachedProfile: PasskeyKeyProfileSnapshot;
    try {
      cachedProfile = copyAndValidateProfile(result.profile);
      validateCredentialId(result.credentialId);
    } catch {
      return null;
    }
    if (
      !profilesEqual(cachedProfile, profileFor(cachedProfile)) ||
      !(result.prfOutput instanceof Uint8Array) ||
      result.prfOutput.length !== 32
    ) return null;
    const attachment = result.authenticatorAttachment;
    return {
      profile: cachedProfile,
      credentialId: result.credentialId,
      prfOutput: result.prfOutput.slice(),
      authenticatorAttachment:
        attachment === "platform" || attachment === "cross-platform" ? attachment : null,
    };
  }

  function loadPreferredCredentialId(): string | null {
    try {
      return config.storage?.loadLocalCredentialId() ?? null;
    } catch {
      return null;
    }
  }

  function orderedCredentialIds(
    credentialIds: string[],
    preferredCredentialId?: string,
  ): string[] {
    if (!Array.isArray(credentialIds) || credentialIds.length === 0) {
      throw invalidInput("at least one credentialId is required");
    }
    // Skip candidates that are not canonical base64url instead of
    // failing the ceremony: one malformed ID (e.g. a legacy record
    // written by another client) must not block assertion against
    // the valid ones.
    const unique = [...new Set(credentialIds)].filter((credentialId) => {
      try {
        validateCredentialId(credentialId);
        return true;
      } catch {
        return false;
      }
    });
    if (unique.length === 0) {
      throw invalidInput("no credentialId is valid unpadded base64url");
    }
    const preferred = preferredCredentialId ?? loadPreferredCredentialId();
    if (!preferred || !unique.includes(preferred)) return unique;
    return [preferred, ...unique.filter((credentialId) => credentialId !== preferred)];
  }

  function copyPRFOutput(
    prfResult: { output: Uint8Array },
    operation: string,
  ): Uint8Array {
    if (
      !prfResult ||
      typeof prfResult !== "object" ||
      !(prfResult.output instanceof Uint8Array) ||
      prfResult.output.length !== 32
    ) {
      throw invalidInput("prfResult.output must be exactly 32 bytes", operation);
    }
    return prfResult.output.slice();
  }

  async function wrapKeyWithPRFResult(
    input: WrapKeyWithPRFResultInput,
    operation = "wrapKeyWithPRFResult",
  ): Promise<WrappedKey> {
    if (!input || typeof input !== "object") throw invalidInput("input is required", operation);
    validateKey(input.keyMaterial, operation);
    validateCredentialId(input.credentialId, operation);
    const keyMaterial = input.keyMaterial.slice();
    const prfOutput = copyPRFOutput(input.prfResult, operation);
    return wrapKey(
      profile,
      input.credentialId,
      prfOutput,
      keyMaterial,
      operation,
    );
  }

  async function unwrapKeyWithPRFResult(
    input: UnwrapKeyWithPRFResultInput,
    operation = "unwrapKeyWithPRFResult",
  ): Promise<Uint8Array> {
    if (!input || typeof input !== "object") throw invalidInput("input is required", operation);
    const wrappedKey = {
      ...input.wrappedKey,
      profile: copyAndValidateProfile(input.wrappedKey?.profile),
    };
    const recordProfile = profileFor(wrappedKey.profile);
    validateWrappedKey(wrappedKey, recordProfile);
    const prfOutput = copyPRFOutput(input.prfResult, operation);
    return unwrapKey(recordProfile, prfOutput, wrappedKey, operation);
  }

  /**
   * The first of `wrappedKeys` for `credentialId` that its output from
   * `outputFor` opens, in order, with the key it gives back: a host may hold
   * several for one credential, as one per registry.
   */
  async function openFirst(
    wrappedKeys: WrappedKey[],
    credentialId: string,
    outputFor: (wrappedKey: WrappedKey) => Uint8Array | undefined,
    operation: string,
  ): Promise<{ wrappedKey: WrappedKey; key: Uint8Array; output: Uint8Array }> {
    const candidates = wrappedKeys.filter((candidate) => candidate.credentialId === credentialId);
    if (candidates.length === 0) throw invalidInput("credential has no matching wrapped key", operation);
    let failure: unknown;
    for (const wrappedKey of candidates) {
      const output = outputFor(wrappedKey);
      if (!output) continue;
      try {
        const key = await unwrapKeyWithPRFResult({ wrappedKey, prfResult: { output } }, operation);
        return { wrappedKey, key, output };
      } catch (error) {
        failure = error;
      }
    }
    throw failure;
  }

  async function createAndWrapKey(input: CreateAndWrapKeyInput) {
    if (!input || typeof input !== "object") throw invalidInput("input is required");
    validateKey(input.key, "createAndWrapKey");
    const key = input.key.slice();
    const user = copyUser(input.user);
    const excludeCredentialIds = copyCredentialIds(
      input.excludeCredentialIds,
      "excludeCredentialIds",
      "createAndWrapKey",
    );
    const result = await runCeremony("createAndWrapKey", input.signal, (signal) =>
      createPrfCredential(
        context(profile, relyingPartyName, timeoutMs),
        user,
        signal,
        enrollmentAttachment,
        excludeCredentialIds,
      ),
    );
    recordSuccessfulCredential(result);
    const wrappedKey = await wrapKeyWithPRFResult(
      {
        keyMaterial: key,
        credentialId: result.credentialId,
        prfResult: { output: result.prfOutput },
      },
      "createAndWrapKey",
    );
    return {
      credentialId: result.credentialId,
      wrappedKey,
      authenticatorAttachment: result.authenticatorAttachment,
      removalVerifierHex: await removalVerifierOf(wrappedKey, result.prfOutput),
      aaguid: result.aaguid,
      transports: result.transports,
    };
  }

  function prepareRecovery(input: RecoverKeyInput) {
    if (!input || typeof input !== "object") throw invalidInput("input is required");
    // Skip malformed candidates (wrong profile, non-canonical
    // credential ID, bad lengths) rather than failing the whole set,
    // so one corrupt or foreign bundle cannot block recovery from the
    // healthy ones. Throw only when no usable candidate remains.
    if (!Array.isArray(input.wrappedKeys) || input.wrappedKeys.length === 0) {
      throw invalidInput("at least one wrapped key is required");
    }
    const wrappedKeys: WrappedKey[] = [];
    for (const candidate of input.wrappedKeys) {
      try {
        const [wrapped] = copyWrappedKeys([candidate]);
        validateWrappedKey(wrapped, profileFor(wrapped.profile));
        wrappedKeys.push(wrapped);
      } catch {
        // Skipped: malformed candidate.
      }
    }
    if (wrappedKeys.length === 0) {
      throw invalidInput("no wrapped key matches this profile and format");
    }
    return wrappedKeys;
  }

  async function evaluateCredential(
    input: EvaluateCredentialInput,
    operation = "evaluateCredential",
    inputs?: Map<string, PrfInputs>,
    second?: Uint8Array,
  ) {
    if (!input || typeof input !== "object") throw invalidInput("input is required");
    const interaction = input.interaction ?? "interactive";
    if (interaction !== "interactive" && interaction !== "immediatelyAvailable") {
      throw invalidInput("interaction must be interactive or immediatelyAvailable", operation);
    }
    if (interaction === "immediatelyAvailable") {
      throw new PasskeyKeyError(
        "unsupported",
        "immediatelyAvailable credential evaluation is not supported in browsers",
        { operation },
      );
    }
    const credentialIds = orderedCredentialIds(
      input.credentialIds,
      input.preferredCredentialId,
    );
    const result = await runCeremony(operation, input.signal, (signal) =>
      evaluatePrfCredential(
        context(profile, relyingPartyName, timeoutMs),
        credentialIds,
        signal,
        inputs,
        second,
      ),
    );
    recordSuccessfulCredential(result, inputs?.get(result.credentialId)?.first);
    return result;
  }

  async function recoverKey(
    input: RotateKeyInput,
    operation = "recoverKey",
    rotate = rotateOnRecover,
  ): Promise<RecoveredKey> {
    const wrappedKeys = prepareRecovery(input);
    if (input.nextKey !== undefined) validateKey(input.nextKey, operation);
    const nextKey = input.nextKey?.slice();
    const securityKeys = copyCredentialIds(
      input.allowCrossPlatformCredentialIds,
      "allowCrossPlatformCredentialIds",
      operation,
    );
    const sameSalt = (salt: Uint8Array) => (other: Uint8Array) =>
      bytesToHex(salt) === bytesToHex(other);
    const saltsOf = new Map<string, Uint8Array[]>();
    for (const { credentialId, profile: { prfSalt } } of wrappedKeys) {
      const salts = saltsOf.get(credentialId) ?? [];
      if (!salts.some(sameSalt(prfSalt))) salts.push(prfSalt);
      saltsOf.set(credentialId, salts);
    }
    const ownSalts = [...saltsOf.values()].some(
      (salts) => salts.length > 1 || salts[0].length !== profile.prfSalt.length,
    );
    const nextSalt = rotate
      ? new Uint8Array(profile.prfSalt.length + ROTATED_SALT_RANDOM_BYTES)
      : undefined;
    if (nextSalt) {
      nextSalt.set(profile.prfSalt);
      crypto.getRandomValues(nextSalt.subarray(profile.prfSalt.length));
    }
    const result = await evaluateCredential(
      {
        credentialIds: wrappedKeys.map((wrapped) => wrapped.credentialId),
        preferredCredentialId: input.preferredCredentialId,
        signal: input.signal,
        interaction: input.interaction,
      },
      operation,
      ownSalts
        ? new Map([...saltsOf].map(([id, [first, second = nextSalt]]) => [id, { first, second }]))
        : undefined,
      nextSalt,
    );
    // A credential listed at two salts spends its second PRF input on the second salt.
    const salts = saltsOf.get(result.credentialId) ?? [];
    const outputs = [result.prfOutput, salts.length > 1 ? result.nextPrfOutput : undefined];
    const opened = await openFirst(
      wrappedKeys,
      result.credentialId,
      (wrapped) => outputs[salts.findIndex(sameSalt(wrapped.profile.prfSalt))],
      operation,
    );
    if (opened.output !== result.prfOutput) {
      recordSuccessfulCredential(
        { ...result, prfOutput: opened.output },
        opened.wrappedKey.profile.prfSalt,
      );
    }
    const recovered: RecoveredKey = {
      credentialId: result.credentialId,
      key: opened.key,
      wrappedKey: opened.wrappedKey,
      authenticatorAttachment: result.authenticatorAttachment,
      removalVerifierHex: await removalVerifierOf(opened.wrappedKey, opened.output),
    };
    if (
      !nextSalt ||
      salts.length > 1 ||
      !result.nextPrfOutput ||
      !outputWraps(result, securityKeys)
    ) return recovered;
    const wrappedKey = await wrapKey(
      { ...profile, prfSalt: nextSalt },
      result.credentialId,
      result.nextPrfOutput,
      nextKey ?? opened.key,
      operation,
    );
    const rotated = {
      wrappedKey,
      removalVerifierHex: await removalVerifierOf(wrappedKey, result.nextPrfOutput),
      replacedRemovalSecretHex: removalSecretHex(
        await deriveOpenedRemovalSecret(opened.output, opened.wrappedKey),
      ),
    };
    recordSuccessfulCredential({ ...result, prfOutput: result.nextPrfOutput }, nextSalt);
    return { ...recovered, rotated };
  }

  return {
    async capability(input) {
      if (
        !input ||
        typeof input !== "object" ||
        (input.operation !== "enroll" && input.operation !== "recover")
      ) {
        throw invalidInput("operation must be enroll or recover", "capability");
      }
      return detectCapability(input.operation, enrollmentAttachment);
    },

    createAndWrapKey,

    async evaluateCredential(input) {
      const result = await evaluateCredential(input);
      return {
        credentialId: result.credentialId,
        prfResult: { output: result.prfOutput.slice() },
        authenticatorAttachment: result.authenticatorAttachment,
      };
    },

    wrapKeyWithPRFResult(input) {
      return wrapKeyWithPRFResult(input);
    },

    unwrapKeyWithPRFResult(input) {
      return unwrapKeyWithPRFResult(input);
    },

    recoverKey(input) {
      return recoverKey(input);
    },

    rotateKey(input) {
      return recoverKey(input, "rotateKey", true);
    },

    async recoverKeyFromCache(input) {
      const wrappedKeys = prepareRecovery(input);
      const cached = loadCachedResult();
      if (!cached) return null;
      try {
        const opened = await openFirst(
          wrappedKeys,
          cached.credentialId,
          () => cached.prfOutput,
          "recoverKeyFromCache",
        );
        return {
          credentialId: cached.credentialId,
          key: opened.key,
          wrappedKey: opened.wrappedKey,
          authenticatorAttachment: cached.authenticatorAttachment ?? null,
          removalVerifierHex: await removalVerifierOf(opened.wrappedKey, cached.prfOutput),
        };
      } catch {
        return null;
      }
    },

    async rewrapKeyFromCache(input) {
      if (!input || typeof input !== "object") throw invalidInput("input is required");
      validateKey(input.key, "rewrapKeyFromCache");
      const securityKeys = copyCredentialIds(
        input.allowCrossPlatformCredentialIds,
        "allowCrossPlatformCredentialIds",
        "rewrapKeyFromCache",
      );
      const cached = loadCachedResult();
      if (!cached) return null;
      // Output from a passkey on another device may differ from what that
      // device gets for the same passkey, so only this device's wraps, or a
      // security key's, which is the same everywhere, once the caller says
      // the credential is one.
      if (!outputWraps(cached, securityKeys)) return null;
      const wrappedKey = await wrapKey(
        cached.profile,
        cached.credentialId,
        cached.prfOutput,
        input.key.slice(),
        "rewrapKeyFromCache",
      );
      return { wrappedKey, removalVerifierHex: await removalVerifierOf(wrappedKey, cached.prfOutput) };
    },

    clearLocalState() {
      try {
        config.storage?.clear();
      } catch {
        // Storage is best-effort.
      }
    },

    cancelActiveCeremony() {
      const operation = activeCeremony?.operation;
      activeCeremony?.cancel(
        new PasskeyKeyError("cancelled", "the passkey operation was cancelled", {
          operation,
        }),
      );
    },
  };
}
