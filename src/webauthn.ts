import { base64UrlToBytes, bytesToBase64Url } from "./codec.js";
import { invalidInput, PasskeyKeyError } from "./errors.js";
import type { EnrollmentAttachment, PasskeyAttachment, PasskeyUser } from "./types.js";

const CHALLENGE_BYTES = 32;
const MAX_USER_HANDLE_BYTES = 64;
const PRF_OUTPUT_BYTES = 32;
const MAX_BYTE_VALUE = 255;

export interface CeremonyContext {
  rpId: string;
  rpName: string;
  prfInput: Uint8Array;
  timeoutMs: number;
}

export interface PrfInputs {
  first: Uint8Array;
  second?: Uint8Array;
}

export interface InternalPrfResult {
  credentialId: string;
  prfOutput: Uint8Array;
  nextPrfOutput?: Uint8Array;
  authenticatorAttachment: PasskeyAttachment | null;
}

export interface InternalCreatedResult extends InternalPrfResult {
  aaguid: string | null;
  transports: string[];
}

interface PrfExtensionResults {
  prf?: {
    enabled?: boolean;
    results?: { first?: unknown; second?: unknown };
  };
}

function extensionResults(credential: PublicKeyCredential): PrfExtensionResults {
  return credential.getClientExtensionResults() as PrfExtensionResults;
}

function credentialId(credential: PublicKeyCredential): string {
  const rawId = new Uint8Array(credential.rawId);
  if (rawId.length === 0) throw invalidInput("credential ID must not be empty");
  return bytesToBase64Url(rawId);
}

function authenticatorAttachment(
  credential: PublicKeyCredential,
): PasskeyAttachment | null {
  const attachment = credential.authenticatorAttachment;
  return attachment === "platform" || attachment === "cross-platform"
    ? attachment
    : null;
}

// Authenticator data: a 32-byte RP ID hash, a flags byte, a 4-byte sign
// count, then, when the attested-credential flag is set, the AAGUID.
const AUTHENTICATOR_DATA_FLAGS_OFFSET = 32;
const ATTESTED_CREDENTIAL_FLAG = 0x40;
const AAGUID_OFFSET = 37;
const AAGUID_BYTES = 16;

/** The AAGUID a registration reports, as a lowercase UUID, or null when it reports none. */
function aaguidOf(credential: PublicKeyCredential): string | null {
  const response = credential.response as Partial<AuthenticatorAttestationResponse> | undefined;
  if (typeof response?.getAuthenticatorData !== "function") return null;
  let data: Uint8Array;
  try {
    data = new Uint8Array(response.getAuthenticatorData());
  } catch {
    return null;
  }
  if (
    data.length < AAGUID_OFFSET + AAGUID_BYTES ||
    (data[AUTHENTICATOR_DATA_FLAGS_OFFSET] & ATTESTED_CREDENTIAL_FLAG) === 0
  ) {
    return null;
  }
  const aaguid = data.slice(AAGUID_OFFSET, AAGUID_OFFSET + AAGUID_BYTES);
  if (aaguid.every((byte) => byte === 0)) return null;
  const hex = Array.from(aaguid, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** The transports a registration reports, or none where the browser does not say. */
function transportsOf(credential: PublicKeyCredential): string[] {
  const response = credential.response as Partial<AuthenticatorAttestationResponse> | undefined;
  if (typeof response?.getTransports !== "function") return [];
  try {
    const transports: unknown = response.getTransports();
    return Array.isArray(transports)
      ? transports.filter((transport): transport is string => typeof transport === "string")
      : [];
  } catch {
    return [];
  }
}

function prfBytes(value: unknown): Uint8Array {
  let prfOutput: Uint8Array;
  if (Array.isArray(value)) {
    // 1Password's browser extension can return a plain array instead of BufferSource.
    if (value.length !== PRF_OUTPUT_BYTES) {
      throw invalidInput(`PRF output must be ${PRF_OUTPUT_BYTES} bytes`);
    }
    prfOutput = new Uint8Array(PRF_OUTPUT_BYTES);
    for (let index = 0; index < PRF_OUTPUT_BYTES; index++) {
      const byte = value[index];
      if (
        !Object.prototype.hasOwnProperty.call(value, index) ||
        !Number.isInteger(byte) || byte < 0 || byte > MAX_BYTE_VALUE
      ) {
        throw invalidInput("PRF output must contain only integer bytes");
      }
      prfOutput[index] = byte;
    }
  } else if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    const bytes = value instanceof ArrayBuffer
      ? new Uint8Array(value)
      : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    prfOutput = bytes.slice();
  } else {
    throw invalidInput("PRF output must be a buffer or byte array");
  }
  if (prfOutput.length !== PRF_OUTPUT_BYTES) {
    throw invalidInput(`PRF output must be ${PRF_OUTPUT_BYTES} bytes`);
  }
  return prfOutput;
}

function nextPrfBytes(second: unknown, first: Uint8Array): Uint8Array | undefined {
  if (!second) return undefined;
  try {
    const output = prfBytes(second);
    // An output equal to the first was not evaluated at the second input.
    return output.every((byte, index) => byte === first[index]) ? undefined : output;
  } catch {
    return undefined;
  }
}

function resultFromCredential(credential: PublicKeyCredential): InternalPrfResult {
  const results = extensionResults(credential).prf?.results;
  if (!results?.first) {
    throw new PasskeyKeyError("unsupported", "the authenticator returned no PRF output");
  }
  const prfOutput = prfBytes(results.first);
  return {
    credentialId: credentialId(credential),
    prfOutput,
    nextPrfOutput: nextPrfBytes(results.second, prfOutput),
    authenticatorAttachment: authenticatorAttachment(credential),
  };
}

export async function createPrfCredential(
  context: CeremonyContext,
  user: PasskeyUser,
  signal: AbortSignal,
  enrollmentAttachment: EnrollmentAttachment,
  excludeCredentialIds: string[],
): Promise<InternalCreatedResult> {
  if (!(user?.id instanceof Uint8Array) || user.id.length === 0) {
    throw invalidInput("user.id must be a non-empty Uint8Array");
  }
  if (user.id.length > MAX_USER_HANDLE_BYTES) {
    throw invalidInput(`user.id must be at most ${MAX_USER_HANDLE_BYTES} bytes`);
  }
  if (typeof user.name !== "string" || user.name.length === 0) {
    throw invalidInput("user.name must be a non-empty string");
  }
  if (user.displayName !== undefined && (typeof user.displayName !== "string" || !user.displayName)) {
    throw invalidInput("user.displayName must be a non-empty string");
  }

  const options: CredentialCreationOptions = {
    signal,
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(CHALLENGE_BYTES)),
      rp: { id: context.rpId, name: context.rpName },
      user: {
        id: user.id.slice(),
        name: user.name,
        displayName: user.displayName ?? user.name,
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: enrollmentAttachment === "platform" ? "platform" : undefined,
        residentKey: "preferred",
        userVerification: "required",
      },
      excludeCredentials: excludeCredentialIds.map((credentialId) => ({
        type: "public-key",
        id: base64UrlToBytes(credentialId) as BufferSource,
      })),
      timeout: context.timeoutMs,
      extensions: {
        prf: { eval: { first: context.prfInput.slice() } },
      } as AuthenticationExtensionsClientInputs,
    },
  };
  let created: Credential | null;
  try {
    created = await navigator.credentials.create(options);
  } catch (error) {
    // Creation refuses with InvalidStateError for an excluded credential the
    // authenticator holds; without exclusions the error means something
    // else, such as a request already pending.
    if (
      excludeCredentialIds.length > 0 &&
      error instanceof DOMException &&
      error.name === "InvalidStateError"
    ) {
      throw new PasskeyKeyError(
        "already_registered",
        "the authenticator already holds one of the excluded credentials",
        { cause: error },
      );
    }
    throw error;
  }
  const credential = created as PublicKeyCredential | null;

  if (!credential) {
    throw new PasskeyKeyError(
      "cancelled",
      "credential creation was cancelled or no eligible credential was available",
    );
  }
  const extension = extensionResults(credential).prf;
  if (!extension?.enabled) {
    throw new PasskeyKeyError("unsupported", "the authenticator does not support PRF");
  }
  const registration = { aaguid: aaguidOf(credential), transports: transportsOf(credential) };
  if (extension.results?.first) return { ...resultFromCredential(credential), ...registration };

  return { ...(await evaluatePrfCredential(context, [credentialId(credential)], signal)), ...registration };
}

export async function evaluatePrfCredential(
  context: CeremonyContext,
  credentialIds: string[],
  signal: AbortSignal,
  byCredential?: Map<string, PrfInputs>,
  second?: Uint8Array,
): Promise<InternalPrfResult> {
  const inputs = ({ first, second }: PrfInputs) => ({
    first: first.slice(),
    ...(second && { second: second.slice() }),
  });
  const assertion = (await navigator.credentials.get({
    signal,
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(CHALLENGE_BYTES)),
      rpId: context.rpId,
      allowCredentials: credentialIds.map((credentialId) => ({
        type: "public-key",
        id: base64UrlToBytes(credentialId) as BufferSource,
      })),
      userVerification: "required",
      timeout: context.timeoutMs,
      extensions: {
        prf: byCredential
          ? {
              evalByCredential: Object.fromEntries(
                credentialIds.map((id) => [
                  id,
                  inputs(byCredential.get(id) ?? { first: context.prfInput }),
                ]),
              ),
            }
          : { eval: inputs({ first: context.prfInput, second }) },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!assertion) {
    throw new PasskeyKeyError(
      "cancelled",
      "credential evaluation was cancelled or no eligible credential was available",
    );
  }
  return resultFromCredential(assertion);
}
