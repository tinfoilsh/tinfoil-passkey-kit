import { afterEach, describe, expect, it, vi } from "vitest";
import { bufferSourceToArrayBuffer, bytesToBase64Url } from "../../src/codec.js";
import { deriveRemovalSecret, removalVerifierHex, wrapKey } from "../../src/crypto.js";
import { createPasskeyKeyManager } from "../../src/kit.js";
import {
  createInsecureBrowserLocalStoragePasskeyKeyStorage,
  createMemoryPasskeyKeyStorage,
} from "../../src/storage.js";
import type { PasskeyKeyProfile, WrappedKey } from "../../src/types.js";

const originalCredentials = navigator.credentials;
const encoder = new TextEncoder();
const MAX_TIMEOUT_MS = 2_147_483_647;
const TIMEOUT_EPSILON_MS = 0.001;
const profile: PasskeyKeyProfile = {
  version: 1,
  relyingPartyId: "example.com",
  prfSalt: encoder.encode("test-prf"),
  hkdfInfo: encoder.encode("test-kek"),
};
const user = { id: new Uint8Array([9, 8, 7]), name: "person@example.com" };

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  Object.defineProperty(navigator, "credentials", {
    value: originalCredentials,
    configurable: true,
  });
});

function installCredentials(credentials: Partial<CredentialsContainer>): void {
  Object.defineProperty(navigator, "credentials", {
    value: credentials,
    configurable: true,
  });
}

function credential(options: {
  rawId?: Uint8Array;
  prf?: Uint8Array;
  enabled?: boolean;
  attachment?: AuthenticatorAttachment;
} = {}): PublicKeyCredential {
  const rawId = options.rawId ?? new Uint8Array([1, 2, 3]);
  return {
    rawId: rawId.buffer,
    authenticatorAttachment: options.attachment ?? "platform",
    getClientExtensionResults: () => ({
      prf: {
        enabled: options.enabled ?? true,
        results: options.prf ? { first: options.prf.buffer } : undefined,
      },
    }),
  } as unknown as PublicKeyCredential;
}

function createManager(
  options: Partial<Parameters<typeof createPasskeyKeyManager>[0]> = {},
) {
  return createPasskeyKeyManager({
    profile,
    relyingPartyName: "Example",
    ...options,
  });
}

async function createFixture(storage = createMemoryPasskeyKeyStorage()) {
  const prf = new Uint8Array(32).fill(3);
  const rawId = new Uint8Array([1, 2, 3]);
  installCredentials({
    create: vi.fn(async () => credential({ rawId, prf, attachment: "platform" })),
    get: vi.fn(async () => credential({ rawId, prf, attachment: "cross-platform" })),
  });
  const manager = createManager({ storage });
  const key = new Uint8Array(32).map((_, index) => index);
  const created = await manager.createAndWrapKey({ user, key });
  return { created, key, manager, storage };
}

describe("contract flows", () => {
  it("creates and recovers a wrapped key", async () => {
    const { created, key, manager } = await createFixture();
    const recovered = await manager.recoverKey({
      wrappedKeys: [created.wrappedKey],
    });
    expect(recovered).toEqual({
      credentialId: created.credentialId,
      key,
      wrappedKey: created.wrappedKey,
      authenticatorAttachment: "cross-platform",
      removalVerifierHex: created.removalVerifierHex,
    });
  });

  it("reports the verifier of the removal secret of the wrapped key it made", async () => {
    const { created } = await createFixture();
    const secret = await deriveRemovalSecret(
      profile,
      new Uint8Array(32).fill(3),
      created.wrappedKey,
    );
    expect(created.removalVerifierHex).toBe(await removalVerifierHex(secret));
  });

  it("reports the AAGUID and transports a registration discloses, and none otherwise", async () => {
    const userPresentVerified = 0x05;
    const attestedCredential = 0x40;
    const disclosed = [
      0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21,
      0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4,
    ];
    const registration = (flags: number, aaguid: number[], transports?: string[]) => ({
      ...credential({ prf: new Uint8Array(32) }),
      response: {
        getAuthenticatorData: () => {
          const data = new Uint8Array(37 + 16 + 2);
          data[32] = flags;
          data.set(aaguid, 37);
          return data.buffer;
        },
        ...(transports ? { getTransports: () => transports } : {}),
      },
    });
    const create = vi
      .fn()
      .mockResolvedValueOnce(registration(userPresentVerified | attestedCredential, disclosed, ["usb", "nfc"]))
      .mockResolvedValueOnce(registration(userPresentVerified | attestedCredential, new Array(16).fill(0)))
      .mockResolvedValueOnce(registration(userPresentVerified, disclosed));
    installCredentials({ create } as Partial<CredentialsContainer>);
    const manager = createManager();

    const created = [];
    for (let index = 0; index < 3; index++) {
      const { aaguid, transports } = await manager.createAndWrapKey({ user, key: new Uint8Array(32) });
      created.push({ aaguid, transports });
    }

    expect(created).toEqual([
      { aaguid: "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", transports: ["usb", "nfc"] },
      { aaguid: null, transports: [] },
      { aaguid: null, transports: [] },
    ]);
  });

  it("rewraps from the cache only output from a passkey on this device", async () => {
    const { created, manager, storage } = await createFixture();
    expect(storage.loadCachedPRFResult()?.authenticatorAttachment).toBe("platform");
    await expect(
      manager.rewrapKeyFromCache({ key: new Uint8Array(32) }),
    ).resolves.toMatchObject({ wrappedKey: { credentialId: created.credentialId } });

    await manager.recoverKey({ wrappedKeys: [created.wrappedKey] });

    await expect(manager.rewrapKeyFromCache({ key: new Uint8Array(32) })).resolves.toBeNull();
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [created.wrappedKey] }),
    ).resolves.toMatchObject({ authenticatorAttachment: "cross-platform" });
  });

  it("rewraps from another device's output only for a credential the caller says is a security key", async () => {
    const { created, manager, storage } = await createFixture();
    await manager.recoverKey({ wrappedKeys: [created.wrappedKey] });
    expect(storage.loadCachedPRFResult()?.authenticatorAttachment).toBe("cross-platform");
    const key = new Uint8Array(32).fill(7);

    await expect(
      manager.rewrapKeyFromCache({ key, allowCrossPlatformCredentialIds: ["BAUG"] }),
    ).resolves.toBeNull();
    const rewrapped = await manager.rewrapKeyFromCache({
      key,
      allowCrossPlatformCredentialIds: ["BAUG", created.credentialId],
    });
    expect(rewrapped?.wrappedKey.credentialId).toBe(created.credentialId);
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [rewrapped!.wrappedKey] }),
    ).resolves.toMatchObject({ key, removalVerifierHex: rewrapped!.removalVerifierHex });
    for (const malformed of ["AQID=", "A".repeat(1366)]) {
      await expect(
        manager.rewrapKeyFromCache({ key, allowCrossPlatformCredentialIds: [malformed] }),
      ).rejects.toMatchObject({ category: "invalid_input", operation: "rewrapKeyFromCache" });
    }
  });

  it("reports which of several wrapped keys for the credential opened, with its verifier", async () => {
    const key = new Uint8Array(32).fill(4);
    const output = new Uint8Array(32).fill(6);
    const other = await wrapKey(profile, "BAUG", new Uint8Array(32).fill(7), key);
    const stale = await wrapKey(profile, "AQID", new Uint8Array(32).fill(5), key);
    const current = await wrapKey(profile, "AQID", output, key);
    installCredentials({
      get: vi.fn(async () => credential({ rawId: new Uint8Array([1, 2, 3]), prf: output })),
    });
    const manager = createManager({ storage: createMemoryPasskeyKeyStorage() });
    const opened = {
      credentialId: "AQID",
      key,
      wrappedKey: current,
      removalVerifierHex: await removalVerifierHex(await deriveRemovalSecret(profile, output, current)),
    };

    await expect(manager.recoverKey({ wrappedKeys: [other, stale, current] })).resolves.toMatchObject(opened);
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [other, stale, current] }),
    ).resolves.toMatchObject(opened);
  });

  it("never rewraps with a cached result of unknown attachment", async () => {
    const { created, manager, storage } = await createFixture();
    const cached = storage.loadCachedPRFResult()!;
    storage.saveCachedPRFResult({
      profile: cached.profile,
      credentialId: cached.credentialId,
      prfOutput: cached.prfOutput,
      authenticatorAttachment: null,
    });

    await expect(manager.rewrapKeyFromCache({ key: new Uint8Array(32) })).resolves.toBeNull();
    await expect(
      manager.rewrapKeyFromCache({
        key: new Uint8Array(32),
        allowCrossPlatformCredentialIds: [cached.credentialId],
      }),
    ).resolves.toBeNull();
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [created.wrappedKey] }),
    ).resolves.toMatchObject({ authenticatorAttachment: null });
  });

  it("uses profile RP fields and snapshots profile and user bytes", async () => {
    const mutableProfile = {
      ...profile,
      prfSalt: profile.prfSalt.slice(),
      hkdfInfo: profile.hkdfInfo.slice(),
    };
    const mutableUser = { ...user, id: user.id.slice() };
    const create = vi.fn(async (options: CredentialCreationOptions) => {
      expect(options.publicKey?.rp).toEqual({ id: "example.com", name: "Example" });
      expect(
        new Uint8Array(bufferSourceToArrayBuffer(options.publicKey!.user.id)),
      ).toEqual(user.id);
      const first = (
        options.publicKey!.extensions as unknown as {
          prf: { eval: { first: Uint8Array } };
        }
      ).prf.eval.first;
      expect(first).toEqual(profile.prfSalt);
      return credential({ prf: new Uint8Array(32) });
    });
    installCredentials({ create } as Partial<CredentialsContainer>);
    const pending = createManager({ profile: mutableProfile }).createAndWrapKey({
      user: mutableUser,
      key: new Uint8Array(32),
    });
    mutableProfile.prfSalt[0] = 0;
    mutableProfile.hkdfInfo[0] = 0;
    mutableUser.id[0] = 0;
    await pending;
  });

  it("has no storage by default and cache methods match credential IDs", async () => {
    const prf = new Uint8Array(32).fill(4);
    installCredentials({ create: vi.fn(async () => credential({ prf })) });
    const noStorage = createManager();
    const created = await noStorage.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    await expect(
      noStorage.recoverKeyFromCache({ wrappedKeys: [created.wrappedKey] }),
    ).resolves.toBeNull();

    const { manager, storage, created: cached } = await createFixture();
    expect(storage.loadCachedPRFResult()?.credentialId).toBe(cached.credentialId);
    const stranger: WrappedKey = { ...cached.wrappedKey, credentialId: "BAUG" };
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [stranger] }),
    ).resolves.toBeNull();
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [cached.wrappedKey] }),
    ).resolves.toMatchObject({ credentialId: cached.credentialId });
  });

  it("rewraps only with the latest successful cached credential", async () => {
    const storage = createMemoryPasskeyKeyStorage();
    const firstPrf = new Uint8Array(32).fill(1);
    const secondPrf = new Uint8Array(32).fill(2);
    const create = vi
      .fn()
      .mockResolvedValueOnce(
        credential({ rawId: new Uint8Array([1]), prf: firstPrf }),
      )
      .mockResolvedValueOnce(
        credential({ rawId: new Uint8Array([2]), prf: secondPrf }),
      );
    installCredentials({ create } as Partial<CredentialsContainer>);
    const manager = createManager({ storage });
    await manager.createAndWrapKey({ user, key: new Uint8Array(32) });
    await manager.createAndWrapKey({ user, key: new Uint8Array(32) });
    const rewrapped = await manager.rewrapKeyFromCache({
      key: new Uint8Array(32),
    });
    expect(rewrapped?.wrappedKey.credentialId).toBe("Ag");
  });

  it("rejects the latest cached credential from another profile", async () => {
    const otherProfile: PasskeyKeyProfile = {
      ...profile,
      hkdfInfo: encoder.encode("other-kek"),
    };
    const storage = createMemoryPasskeyKeyStorage();
    const create = vi
      .fn()
      .mockResolvedValueOnce(
        credential({ rawId: new Uint8Array([1]), prf: new Uint8Array(32).fill(1) }),
      )
      .mockResolvedValueOnce(
        credential({ rawId: new Uint8Array([2]), prf: new Uint8Array(32).fill(2) }),
      );
    const get = vi.fn();
    installCredentials({ create, get } as Partial<CredentialsContainer>);
    const firstManager = createManager({ profile, storage });
    const secondManager = createManager({ profile: otherProfile, storage });
    const first = await firstManager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    await secondManager.createAndWrapKey({ user, key: new Uint8Array(32) });

    expect(storage.loadCachedPRFResult()?.credentialId).toBe("Ag");
    await expect(
      firstManager.rewrapKeyFromCache({ key: new Uint8Array(32) }),
    ).resolves.toBeNull();
    await expect(
      secondManager.rewrapKeyFromCache({ key: new Uint8Array(32) }),
    ).resolves.toMatchObject({ wrappedKey: { credentialId: "Ag" } });
    await expect(
      secondManager.recoverKey({ wrappedKeys: [first.wrappedKey] }),
    ).rejects.toMatchObject({ category: "invalid_input" });
    expect(get).not.toHaveBeenCalled();
  });

  it("rejects a cached record carrying a different profile", async () => {
    const otherProfile: PasskeyKeyProfile = {
      ...profile,
      prfSalt: encoder.encode("other-prf"),
    };
    const manager = createManager({
      storage: {
        loadCachedPRFResult: () => ({
          profile: otherProfile,
          credentialId: "AQ",
          prfOutput: new Uint8Array(32),
          authenticatorAttachment: null,
        }),
        saveCachedPRFResult: () => {},
        loadLocalCredentialId: () => null,
        saveLocalCredentialId: () => {},
        clear: () => {},
      },
    });
    await expect(
      manager.rewrapKeyFromCache({ key: new Uint8Array(32) }),
    ).resolves.toBeNull();
  });

  it("namespaces browser storage without changing the storage interface", () => {
    const first = createInsecureBrowserLocalStoragePasskeyKeyStorage("first");
    const second = createInsecureBrowserLocalStoragePasskeyKeyStorage("second");
    const cached = {
      profile: {
        ...profile,
        prfSalt: profile.prfSalt.slice(),
        hkdfInfo: profile.hkdfInfo.slice(),
      },
      credentialId: "AQ",
      prfOutput: new Uint8Array(32).fill(7),
      authenticatorAttachment: "platform" as const,
    };
    first.saveCachedPRFResult(cached);
    first.saveLocalCredentialId("AQ");
    cached.profile.prfSalt[0] = 0;
    cached.prfOutput[0] = 0;

    expect(first.loadCachedPRFResult()).toMatchObject({
      credentialId: "AQ",
      authenticatorAttachment: "platform",
    });
    expect(first.loadCachedPRFResult()?.prfOutput[0]).toBe(7);
    expect(first.loadLocalCredentialId()).toBe("AQ");
    expect(second.loadCachedPRFResult()).toBeNull();
    expect(second.loadLocalCredentialId()).toBeNull();
    first.clear();
    second.clear();
  });

  it("treats every browser storage operation as best effort", () => {
    const storage = createInsecureBrowserLocalStoragePasskeyKeyStorage("blocked");
    const cached = {
      profile,
      credentialId: "AQ",
      prfOutput: new Uint8Array(32),
      authenticatorAttachment: null,
    };

    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    expect(storage.loadCachedPRFResult()).toBeNull();
    expect(storage.loadLocalCredentialId()).toBeNull();

    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("full");
    });
    expect(() => storage.saveCachedPRFResult(cached)).not.toThrow();
    expect(() => storage.saveLocalCredentialId("AQ")).not.toThrow();

    vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    expect(() => storage.clear()).not.toThrow();
  });

  it("catches every host storage operation independently", async () => {
    installCredentials({
      create: vi.fn(async () => credential({ prf: new Uint8Array(32) })),
    });
    const manager = createManager({
      storage: {
        loadCachedPRFResult: () => {
          throw new Error("load cache");
        },
        saveCachedPRFResult: () => {
          throw new Error("save cache");
        },
        loadLocalCredentialId: () => {
          throw new Error("load local");
        },
        saveLocalCredentialId: () => {
          throw new Error("save local");
        },
        clear: () => {
          throw new Error("clear");
        },
      },
    });
    const created = await manager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    await expect(
      manager.recoverKeyFromCache({ wrappedKeys: [created.wrappedKey] }),
    ).resolves.toBeNull();
    await expect(
      manager.rewrapKeyFromCache({ key: new Uint8Array(32) }),
    ).resolves.toBeNull();
    expect(() => manager.clearLocalState()).not.toThrow();
  });

  it("orders an explicit or stored preferred credential first", async () => {
    const get = vi.fn(async (options: CredentialRequestOptions) => {
      const ids = options.publicKey!.allowCredentials!.map((item) =>
        bytesToBase64Url(
          new Uint8Array(bufferSourceToArrayBuffer(item.id)),
        ),
      );
      expect(ids).toEqual(["Ag", "AQ"]);
      return credential({ rawId: new Uint8Array([2]), prf: new Uint8Array(32) });
    });
    installCredentials({ get } as Partial<CredentialsContainer>);
    const wrappedKeys = ["AQ", "Ag"].map(
      (credentialId): WrappedKey => ({
        profile,
        credentialId,
        kekIvHex: "00".repeat(12),
        wrappedKeyHex: "00".repeat(48),
      }),
    );
    await expect(
      createManager().recoverKey({
        wrappedKeys,
        preferredCredentialId: "Ag",
      }),
    ).rejects.toMatchObject({ category: "operation_failed" });
    expect(get).toHaveBeenCalledOnce();
  });

  it("skips malformed recovery candidates instead of aborting", async () => {
    const { created, key, manager } = await createFixture();
    const foreignProfileKey: WrappedKey = {
      profile: { ...profile, prfSalt: encoder.encode("other") },
      credentialId: "AQ",
      kekIvHex: "00".repeat(12),
      wrappedKeyHex: "00".repeat(48),
    };
    const paddedCredentialKey: WrappedKey = {
      profile,
      credentialId: "AQID==",
      kekIvHex: "00".repeat(12),
      wrappedKeyHex: "00".repeat(48),
    };

    const recovered = await manager.recoverKey({
      wrappedKeys: [foreignProfileKey, paddedCredentialKey, created.wrappedKey],
    });

    expect(recovered.credentialId).toBe(created.credentialId);
    expect(recovered.key).toEqual(key);
  });

  it("fails recovery only when no candidate is usable", async () => {
    installCredentials({ get: vi.fn() });
    const paddedCredentialKey: WrappedKey = {
      profile,
      credentialId: "AQID==",
      kekIvHex: "00".repeat(12),
      wrappedKeyHex: "00".repeat(48),
    };
    await expect(
      createManager().recoverKey({ wrappedKeys: [paddedCredentialKey] }),
    ).rejects.toMatchObject({ category: "invalid_input" });
  });

  it("names the call that refused a credential ID to wrap under", async () => {
    await expect(
      createManager().wrapKeyWithPRFResult({
        keyMaterial: new Uint8Array(32),
        credentialId: "A".repeat(1366),
        prfResult: { output: new Uint8Array(32) },
      }),
    ).rejects.toMatchObject({ category: "invalid_input", operation: "wrapKeyWithPRFResult" });
  });

  it("skips malformed credential IDs during direct evaluation", async () => {
    const prf = new Uint8Array(32).fill(3);
    const get = vi.fn(async (options: CredentialRequestOptions) => {
      const ids = options.publicKey!.allowCredentials!.map((item) =>
        bytesToBase64Url(
          new Uint8Array(bufferSourceToArrayBuffer(item.id)),
        ),
      );
      expect(ids).toEqual(["AQID"]);
      return credential({ rawId: new Uint8Array([1, 2, 3]), prf });
    });
    installCredentials({ get } as Partial<CredentialsContainer>);

    const evaluated = await createManager().evaluateCredential({
      credentialIds: ["AQID==", "not base64!", "AQID"],
    });

    expect(evaluated.credentialId).toBe("AQID");
    expect(get).toHaveBeenCalledOnce();
  });
});

describe("capability", () => {
  it("separates platform enrollment from general recovery", async () => {
    installCredentials({ create: vi.fn(), get: vi.fn() });
    vi.stubGlobal("PublicKeyCredential", {
      isUserVerifyingPlatformAuthenticatorAvailable: vi.fn(async () => false),
      getClientCapabilities: vi.fn(async () => ({ "extension:prf": true })),
    });
    const manager = createManager();
    await expect(manager.capability({ operation: "enroll" })).resolves.toBe(
      "unsupported",
    );
    await expect(manager.capability({ operation: "recover" })).resolves.toBe(
      "supported",
    );
  });

  it("lets any-attachment enrollment proceed without a platform authenticator", async () => {
    installCredentials({ create: vi.fn(), get: vi.fn() });
    vi.stubGlobal("PublicKeyCredential", {
      isUserVerifyingPlatformAuthenticatorAvailable: vi.fn(async () => false),
      getClientCapabilities: vi.fn(async () => ({ "extension:prf": true })),
    });
    await expect(
      createManager({ enrollmentAttachment: "any" }).capability({
        operation: "enroll",
      }),
    ).resolves.toBe("supported");
  });

  it("returns unknown when PRF capability cannot be determined", async () => {
    installCredentials({ create: vi.fn(), get: vi.fn() });
    vi.stubGlobal("PublicKeyCredential", {
      isUserVerifyingPlatformAuthenticatorAvailable: vi.fn(async () => true),
    });
    await expect(
      createManager().capability({ operation: "enroll" }),
    ).resolves.toBe("unknown");
  });

  it("uses the standardized extension:prf capability", async () => {
    installCredentials({ create: vi.fn(), get: vi.fn() });
    vi.stubGlobal("PublicKeyCredential", {
      isUserVerifyingPlatformAuthenticatorAvailable: vi.fn(async () => true),
      getClientCapabilities: vi.fn(async () => ({ "extension:prf": true })),
    });
    await expect(
      createManager().capability({ operation: "enroll" }),
    ).resolves.toBe("supported");

    vi.stubGlobal("PublicKeyCredential", {
      isUserVerifyingPlatformAuthenticatorAvailable: vi.fn(async () => true),
      getClientCapabilities: vi.fn(async () => ({ "extension-prf": true })),
    });
    await expect(
      createManager().capability({ operation: "enroll" }),
    ).resolves.toBe("unknown");
  });
});

describe("enrollment attachment", () => {
  it("requests a platform authenticator unless enrollment allows any", async () => {
    const attachments: Array<AuthenticatorAttachment | undefined> = [];
    installCredentials({
      create: vi.fn(async (options: CredentialCreationOptions) => {
        attachments.push(
          options.publicKey?.authenticatorSelection?.authenticatorAttachment,
        );
        return credential({ prf: new Uint8Array(32) });
      }),
    } as Partial<CredentialsContainer>);
    await createManager().createAndWrapKey({ user, key: new Uint8Array(32) });
    await createManager({ enrollmentAttachment: "any" }).createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    expect(attachments).toEqual(["platform", undefined]);
  });

  it("excludes the given credentials when creating and refuses malformed ones first", async () => {
    const excluded: string[][] = [];
    const create = vi.fn(async (options: CredentialCreationOptions) => {
      excluded.push(
        (options.publicKey?.excludeCredentials ?? []).map((descriptor) =>
          bytesToBase64Url(new Uint8Array(bufferSourceToArrayBuffer(descriptor.id))),
        ),
      );
      return credential({ prf: new Uint8Array(32) });
    });
    installCredentials({ create } as Partial<CredentialsContainer>);
    const manager = createManager();

    await manager.createAndWrapKey({ user, key: new Uint8Array(32), excludeCredentialIds: ["AQID", "BAUG"] });
    for (const malformed of ["A+", "A".repeat(1366)]) {
      await expect(
        manager.createAndWrapKey({ user, key: new Uint8Array(32), excludeCredentialIds: ["AQID", malformed] }),
      ).rejects.toMatchObject({ category: "invalid_input", operation: "createAndWrapKey" });
    }

    expect(excluded).toEqual([["AQID", "BAUG"]]);
  });

  it("maps InvalidStateError to already_registered only when creation excluded credentials", async () => {
    const refusing = (name: string) =>
      vi.fn(async () => {
        throw new DOMException("", name);
      });
    const createRefused = (name: string, excludeCredentialIds?: string[]) => {
      installCredentials({ create: refusing(name) });
      return createManager().createAndWrapKey({ user, key: new Uint8Array(32), excludeCredentialIds });
    };

    await expect(createRefused("InvalidStateError", ["AQID"])).rejects.toMatchObject({
      category: "already_registered",
      operation: "createAndWrapKey",
    });
    // Without exclusions it means something else, such as a request already pending.
    for (const excluded of [undefined, []]) {
      await expect(createRefused("InvalidStateError", excluded)).rejects.toMatchObject({
        category: "operation_failed",
      });
    }
    for (const name of ["SecurityError", "NotSupportedError", "UnknownError"]) {
      await expect(createRefused(name, ["AQID"])).rejects.toMatchObject({ category: "operation_failed" });
    }
    await expect(createRefused("AbortError", ["AQID"])).rejects.toMatchObject({ category: "cancelled" });

    // A passkey was created: its PRF follow-up refusing is no match.
    installCredentials({ create: vi.fn(async () => credential()), get: refusing("InvalidStateError") });
    await expect(
      createManager().createAndWrapKey({ user, key: new Uint8Array(32), excludeCredentialIds: ["AQID"] }),
    ).rejects.toMatchObject({ category: "operation_failed" });
    installCredentials({ get: refusing("InvalidStateError") });
    await expect(
      createManager().evaluateCredential({ credentialIds: ["AQID"] }),
    ).rejects.toMatchObject({ category: "operation_failed" });
  });

  it("keeps the local credential when a roaming authenticator enrolls", async () => {
    const storage = createMemoryPasskeyKeyStorage();
    installCredentials({
      create: vi
        .fn()
        .mockResolvedValueOnce(
          credential({
            rawId: new Uint8Array([1]),
            prf: new Uint8Array(32).fill(5),
            attachment: "platform",
          }),
        )
        .mockResolvedValueOnce(
          credential({
            rawId: new Uint8Array([2]),
            prf: new Uint8Array(32).fill(6),
            attachment: "cross-platform",
          }),
        ),
    });
    const manager = createManager({ storage, enrollmentAttachment: "any" });
    const local = await manager.createAndWrapKey({ user, key: new Uint8Array(32) });
    const roaming = await manager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    expect(local.authenticatorAttachment).toBe("platform");
    expect(roaming.authenticatorAttachment).toBe("cross-platform");
    expect(storage.loadLocalCredentialId()).toBe(local.credentialId);
    expect(storage.loadCachedPRFResult()?.credentialId).toBe(
      roaming.credentialId,
    );
  });

  it("reports an unreported attachment as null without claiming the credential", async () => {
    const storage = createMemoryPasskeyKeyStorage();
    const unreported = credential({ prf: new Uint8Array(32).fill(7) });
    Object.defineProperty(unreported, "authenticatorAttachment", { value: null });
    installCredentials({ create: vi.fn(async () => unreported) });
    const created = await createManager({
      storage,
      enrollmentAttachment: "any",
    }).createAndWrapKey({ user, key: new Uint8Array(32) });
    expect(created.authenticatorAttachment).toBeNull();
    expect(storage.loadCachedPRFResult()?.credentialId).toBe(created.credentialId);
    expect(storage.loadLocalCredentialId()).toBeNull();
  });

  it("rejects an unknown enrollment attachment", () => {
    expect(() =>
      createManager({ enrollmentAttachment: "cross-platform" as never }),
    ).toThrowError(expect.objectContaining({ category: "invalid_input" }));
  });
});

describe("credential evaluation", () => {
  it("returns a defensive raw PRF result and caches only with configured storage", async () => {
    const rawPrf = new Uint8Array(32).map((_, index) => index);
    const get = vi.fn(async () =>
      credential({ rawId: new Uint8Array([1]), prf: rawPrf }),
    );
    installCredentials({ get } as Partial<CredentialsContainer>);
    localStorage.clear();
    const withoutStorage = createManager();
    const uncached = await withoutStorage.evaluateCredential({ credentialIds: ["AQ"] });
    expect(uncached).toEqual({
      credentialId: "AQ",
      prfResult: { output: new Uint8Array(32).map((_, index) => index) },
      authenticatorAttachment: "platform",
    });
    expect(localStorage.length).toBe(0);

    const storage = createMemoryPasskeyKeyStorage();
    const withStorage = createManager({ storage });
    const evaluated = await withStorage.evaluateCredential({ credentialIds: ["AQ"] });
    rawPrf[0] = 99;
    evaluated.prfResult.output[1] = 99;
    const cached = storage.loadCachedPRFResult();
    expect(cached?.prfOutput[0]).toBe(0);
    expect(cached?.prfOutput[1]).toBe(1);
    expect(cached?.prfOutput).not.toBe(evaluated.prfResult.output);
  });

  it("supports interactive evaluation and rejects immediatelyAvailable before a ceremony", async () => {
    const get = vi.fn(async () =>
      credential({ rawId: new Uint8Array([1]), prf: new Uint8Array(32) }),
    );
    installCredentials({ get } as Partial<CredentialsContainer>);
    const manager = createManager();
    await expect(
      manager.evaluateCredential({
        credentialIds: ["AQ"],
        interaction: "immediatelyAvailable",
      }),
    ).rejects.toMatchObject({ category: "unsupported" });
    await expect(
      manager.recoverKey({
        wrappedKeys: [
          {
            profile,
            credentialId: "AQ",
            kekIvHex: "00".repeat(12),
            wrappedKeyHex: "00".repeat(48),
          },
        ],
        interaction: "immediatelyAvailable",
      }),
    ).rejects.toMatchObject({ category: "unsupported" });
    expect(get).not.toHaveBeenCalled();
    await expect(
      manager.evaluateCredential({
        credentialIds: ["AQ"],
        interaction: "interactive",
      }),
    ).resolves.toMatchObject({ credentialId: "AQ" });
    expect(get).toHaveBeenCalledOnce();
  });

  it("orders the preferred credential for direct evaluation", async () => {
    const get = vi.fn(async (options: CredentialRequestOptions) => {
      const ids = options.publicKey!.allowCredentials!.map((item) =>
        bytesToBase64Url(new Uint8Array(bufferSourceToArrayBuffer(item.id))),
      );
      expect(ids).toEqual(["Ag", "AQ"]);
      return credential({ rawId: new Uint8Array([2]), prf: new Uint8Array(32) });
    });
    installCredentials({ get } as Partial<CredentialsContainer>);
    await createManager().evaluateCredential({
      credentialIds: ["AQ", "Ag"],
      preferredCredentialId: "Ag",
    });
  });
});

describe("explicit PRF key operations", () => {
  it("wraps and unwraps defensive copies without storage or ceremonies", async () => {
    const storage = {
      loadCachedPRFResult: vi.fn(() => null),
      saveCachedPRFResult: vi.fn(),
      loadLocalCredentialId: vi.fn(() => null),
      saveLocalCredentialId: vi.fn(),
      clear: vi.fn(),
    };
    const create = vi.fn();
    const get = vi.fn();
    installCredentials({ create, get } as Partial<CredentialsContainer>);
    const manager = createManager({ storage });
    const keyMaterial = new Uint8Array(32).map((_, index) => index);
    const prfOutput = new Uint8Array(32).map((_, index) => 255 - index);
    const expectedKey = keyMaterial.slice();
    const expectedPRF = prfOutput.slice();
    const pendingWrap = manager.wrapKeyWithPRFResult({
      keyMaterial,
      credentialId: "AQ",
      prfResult: { output: prfOutput },
    });
    keyMaterial.fill(0);
    prfOutput.fill(0);
    const wrappedKey = await pendingWrap;
    const unwrapPRF = expectedPRF.slice();
    const pendingUnwrap = manager.unwrapKeyWithPRFResult({
      wrappedKey,
      prfResult: { output: unwrapPRF },
    });
    unwrapPRF.fill(0);
    await expect(pendingUnwrap).resolves.toEqual(expectedKey);
    expect(create).not.toHaveBeenCalled();
    expect(get).not.toHaveBeenCalled();
    for (const method of Object.values(storage)) expect(method).not.toHaveBeenCalled();
  });

  it("validates key, PRF, credential, profile, and authenticated ciphertext", async () => {
    const manager = createManager();
    const prfResult = { output: new Uint8Array(32) };
    await expect(
      manager.wrapKeyWithPRFResult({
        keyMaterial: new Uint8Array(31),
        credentialId: "AQ",
        prfResult,
      }),
    ).rejects.toMatchObject({ category: "invalid_input" });
    await expect(
      manager.wrapKeyWithPRFResult({
        keyMaterial: new Uint8Array(32),
        credentialId: "AB",
        prfResult,
      }),
    ).rejects.toMatchObject({ category: "invalid_input" });
    await expect(
      manager.wrapKeyWithPRFResult({
        keyMaterial: new Uint8Array(32),
        credentialId: "AQ",
        prfResult: { output: new Uint8Array(31) },
      }),
    ).rejects.toMatchObject({ category: "invalid_input" });

    const wrappedKey = await manager.wrapKeyWithPRFResult({
      keyMaterial: new Uint8Array(32),
      credentialId: "AQ",
      prfResult,
    });
    await expect(
      manager.unwrapKeyWithPRFResult({
        wrappedKey: {
          ...wrappedKey,
          profile: { ...profile, hkdfInfo: encoder.encode("other") },
        },
        prfResult,
      }),
    ).rejects.toMatchObject({ category: "invalid_input" });
    await expect(
      manager.unwrapKeyWithPRFResult({
        wrappedKey: {
          ...wrappedKey,
          wrappedKeyHex: `${wrappedKey.wrappedKeyHex[0] === "0" ? "1" : "0"}${wrappedKey.wrappedKeyHex.slice(1)}`,
        },
        prfResult,
      }),
    ).rejects.toMatchObject({ category: "operation_failed" });
  });

  it("does not occupy or inspect the active ceremony slot", async () => {
    installCredentials({
      create: vi.fn(() => new Promise(() => {})),
    } as Partial<CredentialsContainer>);
    const manager = createManager();
    const ceremony = manager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    ceremony.catch(() => {});
    await expect(
      manager.wrapKeyWithPRFResult({
        keyMaterial: new Uint8Array(32),
        credentialId: "AQ",
        prfResult: { output: new Uint8Array(32) },
      }),
    ).resolves.toBeDefined();
    manager.cancelActiveCeremony();
    await expect(ceremony).rejects.toMatchObject({ category: "cancelled" });
  });
});

describe("ceremony lifecycle", () => {
  it("maps missing wrapped key entries to invalid input", async () => {
    await expect(
      createManager().recoverKey({ wrappedKeys: [null] as never }),
    ).rejects.toMatchObject({ category: "invalid_input" });
  });

  it("enforces inclusive timeout boundaries", () => {
    expect(() => createManager({ timeoutMs: 0.999 })).toThrowError(
      expect.objectContaining({ category: "invalid_input" }),
    );
    expect(() => createManager({ timeoutMs: 1 })).not.toThrow();
    expect(() => createManager({ timeoutMs: MAX_TIMEOUT_MS })).not.toThrow();
    expect(() =>
      createManager({ timeoutMs: MAX_TIMEOUT_MS + TIMEOUT_EPSILON_MS }),
    ).toThrowError(
      expect.objectContaining({ category: "invalid_input" }),
    );
  });

  it("maps NotAllowed to cancelled with its documented ambiguity", async () => {
    installCredentials({
      create: vi.fn(async () => {
        throw new DOMException("", "NotAllowedError");
      }),
    });
    await expect(
      createManager().createAndWrapKey({
        user,
        key: new Uint8Array(32),
      }),
    ).rejects.toMatchObject({
      category: "cancelled",
      message: expect.stringContaining("no eligible credential"),
    });
  });

  it("rejects concurrent ceremonies and releases after caller cancellation", async () => {
    const create = vi.fn((options: CredentialCreationOptions) =>
      new Promise((_, reject) => {
        options.signal?.addEventListener("abort", () =>
          reject(new DOMException("", "AbortError")),
        );
      }),
    );
    installCredentials({ create } as Partial<CredentialsContainer>);
    const manager = createManager();
    const controller = new AbortController();
    const first = manager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
      signal: controller.signal,
    });
    await expect(
      manager.createAndWrapKey({ user, key: new Uint8Array(32) }),
    ).rejects.toMatchObject({ category: "operation_in_progress" });
    controller.abort();
    await expect(first).rejects.toMatchObject({ category: "cancelled" });
    create.mockResolvedValueOnce(credential({ prf: new Uint8Array(32) }));
    await expect(
      manager.createAndWrapKey({ user, key: new Uint8Array(32) }),
    ).resolves.toBeDefined();
  });

  it("supports explicit cancellation", async () => {
    let ceremonySignal: AbortSignal | undefined;
    installCredentials({
      create: vi.fn(
        (options: CredentialCreationOptions) =>
          new Promise(() => {
            ceremonySignal = options.signal;
          }),
      ),
    } as Partial<CredentialsContainer>);
    const manager = createManager();
    const pending = manager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    manager.cancelActiveCeremony();
    await expect(pending).rejects.toMatchObject({ category: "cancelled" });
    expect(ceremonySignal?.aborted).toBe(true);
  });

  it("aborts on timeout, ignores late completion, and permits the next ceremony", async () => {
    vi.useFakeTimers();
    let resolveLate!: (value: PublicKeyCredential) => void;
    let ceremonySignal: AbortSignal | undefined;
    const storage = createMemoryPasskeyKeyStorage();
    const create = vi
      .fn()
      .mockImplementationOnce(
        (options: CredentialCreationOptions) =>
          new Promise((resolve) => {
            ceremonySignal = options.signal;
            resolveLate = resolve;
          }),
      )
      .mockResolvedValueOnce(credential({ prf: new Uint8Array(32) }));
    installCredentials({ create } as Partial<CredentialsContainer>);
    const manager = createManager({ timeoutMs: 25, storage });
    const first = manager.createAndWrapKey({
      user,
      key: new Uint8Array(32),
    });
    first.catch(() => {});
    await vi.advanceTimersByTimeAsync(25);
    await expect(first).rejects.toMatchObject({ category: "timeout" });
    expect(ceremonySignal?.aborted).toBe(true);
    resolveLate(credential({ prf: new Uint8Array(32).fill(9) }));
    await Promise.resolve();
    expect(storage.loadCachedPRFResult()).toBeNull();
    await expect(
      manager.createAndWrapKey({ user, key: new Uint8Array(32) }),
    ).resolves.toBeDefined();
  });
});
