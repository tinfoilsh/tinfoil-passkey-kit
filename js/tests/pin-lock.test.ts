import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  PIN_LOCK_DEFAULT_KDF_ITERATIONS,
  PIN_LOCK_MAX_KDF_ITERATIONS,
  PIN_LOCK_MIN_KDF_ITERATIONS,
  PasskeyKeyError,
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
  verifyPinLock,
  type PinLockBundle,
  type SealedPinLockPayload,
} from "../../src/index.js";
import { hexToBytes } from "../../src/codec.js";

const FIXTURE = JSON.parse(
  readFileSync(resolve(process.cwd(), "Fixtures/pin-lock-interop.json"), "utf8"),
) as {
  pin: string;
  wrongPin: string;
  recoveryKeyHex: string;
  plaintext: string;
  bundle: PinLockBundle;
  canonicalBundle: string;
  sealed: SealedPinLockPayload;
  canonicalSealed: string;
  emptySealed: SealedPinLockPayload;
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function makeRecoveryKey(seed: number): Uint8Array {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < bytes.length; i++) bytes[i] = (seed + i) & 0xff;
  return bytes;
}

describe("pin-lock crypto", () => {
  it("opens the shared interop fixture with the PIN and with the recovery key", async () => {
    const bundle = decodePinLockBundle(FIXTURE.canonicalBundle);
    const sealed = decodeSealedPinLockPayload(FIXTURE.canonicalSealed);
    expect(encodePinLockBundle(bundle)).toBe(FIXTURE.canonicalBundle);
    expect(encodeSealedPinLockPayload(sealed)).toBe(FIXTURE.canonicalSealed);

    expect(await verifyPinLock(bundle, FIXTURE.pin)).toBe(true);
    expect(await verifyPinLock(bundle, FIXTURE.wrongPin)).toBe(false);

    const openedWithPin = await openPinLockPayloadWithPin(
      bundle,
      sealed,
      FIXTURE.pin,
    );
    expect(decoder.decode(openedWithPin)).toBe(FIXTURE.plaintext);

    const recoveryKey = hexToBytes(FIXTURE.recoveryKeyHex);
    const openedWithRecovery = await openPinLockPayloadWithRecoveryKey(
      bundle,
      sealed,
      recoveryKey,
    );
    expect(decoder.decode(openedWithRecovery)).toBe(FIXTURE.plaintext);

    const openedEmpty = await openPinLockPayloadWithPin(
      bundle,
      FIXTURE.emptySealed,
      FIXTURE.pin,
    );
    expect(openedEmpty.length).toBe(0);
  });

  it("seals multiple payloads with only the public key and unwraps the private key once", async () => {
    const recoveryKey = makeRecoveryKey(7);
    const bundle = await createPinLockBundle("2580", {
      recoveryKey,
      kdfIterations: PIN_LOCK_MIN_KDF_ITERATIONS,
    });
    expect(bundle.version).toBe(1);
    expect(bundle.kdfIterations).toBe(PIN_LOCK_MIN_KDF_ITERATIONS);
    expect(bundle.recovery).toBeDefined();

    const p1 = encoder.encode('{"key":"secret-1"}');
    const p2 = encoder.encode('{"chat":"local-only-message"}');
    const s1 = await sealForPinLock(bundle.publicKeyHex, p1);
    const s2 = await sealForPinLock(bundle.publicKeyHex, p2);
    expect(s1.ephemeralPublicKeyHex).not.toBe(s2.ephemeralPublicKeyHex);
    expect(s1.ivHex).not.toBe(s2.ivHex);

    const privateKey = await unwrapPinLockPrivateKey(bundle, "2580");
    try {
      expect(await openPinLockPayload(privateKey, bundle.publicKeyHex, s1)).toEqual(p1);
      expect(await openPinLockPayload(privateKey, bundle.publicKeyHex, s2)).toEqual(p2);
    } finally {
      privateKey.fill(0);
    }

    const recoveredPrivateKey = await unwrapPinLockPrivateKeyWithRecoveryKey(
      bundle,
      recoveryKey,
    );
    try {
      expect(
        await openPinLockPayload(recoveredPrivateKey, bundle.publicKeyHex, s1),
      ).toEqual(p1);
    } finally {
      recoveredPrivateKey.fill(0);
    }
  });

  it("creates bundles without a recovery wrapper and rejects recovery calls on them", async () => {
    const bundle = await createPinLockBundle("9999", {
      kdfIterations: PIN_LOCK_MIN_KDF_ITERATIONS,
    });
    expect(bundle.recovery).toBeUndefined();
    expect(decodePinLockBundle(encodePinLockBundle(bundle)).recovery).toBeUndefined();

    await expect(
      unwrapPinLockPrivateKeyWithRecoveryKey(bundle, makeRecoveryKey(1)),
    ).rejects.toMatchObject({
      name: "PasskeyKeyError",
      category: "invalid_input",
    });
  });

  it("uses the default KDF iteration count when unspecified", async () => {
    const bundle = await createPinLockBundle("1357");
    expect(bundle.kdfIterations).toBe(PIN_LOCK_DEFAULT_KDF_ITERATIONS);
    expect(await verifyPinLock(bundle, "1357")).toBe(true);
  });

  it("rejects wrong PIN, wrong recovery key, and tampered ciphertext or AAD-bound public key", async () => {
    const bundle = FIXTURE.bundle;
    const sealed = FIXTURE.sealed;

    await expect(
      unwrapPinLockPrivateKey(bundle, FIXTURE.wrongPin),
    ).rejects.toMatchObject({
      name: "PasskeyKeyError",
      category: "operation_failed",
    });

    await expect(
      unwrapPinLockPrivateKeyWithRecoveryKey(bundle, makeRecoveryKey(99)),
    ).rejects.toMatchObject({
      name: "PasskeyKeyError",
      category: "operation_failed",
    });

    const otherBundle = await createPinLockBundle("1111", {
      kdfIterations: PIN_LOCK_MIN_KDF_ITERATIONS,
    });
    const swappedPublicKeyBundle: PinLockBundle = {
      ...bundle,
      publicKeyHex: otherBundle.publicKeyHex,
    };
    expect(await verifyPinLock(swappedPublicKeyBundle, FIXTURE.pin)).toBe(false);

    const tamperedCiphertext =
      (sealed.ciphertextBase64Url[0] === "A" ? "B" : "A") +
      sealed.ciphertextBase64Url.slice(1);
    await expect(
      openPinLockPayloadWithPin(
        bundle,
        { ...sealed, ciphertextBase64Url: tamperedCiphertext },
        FIXTURE.pin,
      ),
    ).rejects.toMatchObject({
      name: "PasskeyKeyError",
      category: "operation_failed",
    });
  });

  it("rejects malformed inputs, out-of-bounds KDF iterations, and unexpected JSON fields", async () => {
    await expect(createPinLockBundle("")).rejects.toBeInstanceOf(PasskeyKeyError);
    await expect(
      createPinLockBundle("1234", { kdfIterations: PIN_LOCK_MIN_KDF_ITERATIONS - 1 }),
    ).rejects.toMatchObject({ category: "invalid_input" });
    await expect(
      createPinLockBundle("1234", { kdfIterations: PIN_LOCK_MAX_KDF_ITERATIONS + 1 }),
    ).rejects.toMatchObject({ category: "invalid_input" });
    await expect(
      createPinLockBundle("1234", { recoveryKey: new Uint8Array(16) }),
    ).rejects.toMatchObject({ category: "invalid_input" });

    expect(() =>
      decodePinLockBundle(JSON.stringify({ ...FIXTURE.bundle, extra: true })),
    ).toThrow(PasskeyKeyError);
    expect(() =>
      decodeSealedPinLockPayload(JSON.stringify({ ...FIXTURE.sealed, extra: true })),
    ).toThrow(PasskeyKeyError);
  });
});
