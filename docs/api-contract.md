# API Contract

JavaScript and Swift expose the same concepts with platform conventions:
`Uint8Array` in JavaScript and `Data` in Swift, `prf` in JavaScript and `PRF`
in Swift. Exact signatures are in [`src`](../src) and
[`Sources/TinfoilPasskeyKit`](../Sources/TinfoilPasskeyKit).

Kotlin ([`kotlin`](../kotlin)) exposes the profile, `WrappedKey`, the
standalone `wrapKey` and `unwrapKey`, the removal proof, the record codec, and
errors, with no manager, ceremony, capability, or storage. Non-secret bytes are `ByteArray`.
PRF output, keys, and removal secrets are `PrfOutput`, `KeyMaterial`, and
`RemovalSecret`, which copy their 32 bytes, never print them, and can be erased; an erased one is refused and
equals only itself. Kotlin values check their inputs when they are constructed:
an invalid `PasskeyKeyProfile`, `WrappedKey`, `PrfOutput`, `KeyMaterial`, or
`RemovalSecret` cannot exist, so the refusals of malformed input below happen at construction,
with the same categories. A profile mismatch, an erased secret, and an
authenticated-decryption failure are refused when the value is used.

## Profile

`PasskeyKeyProfile` has exactly `version`, `relyingPartyId`, `prfSalt`, and
`hkdfInfo`. Its values select the cryptographic domain and are not secret. Only
version `1` is supported; any other version is `invalid_input`. Keys are
exactly 32 bytes.

## Wrapped key record

`WrappedKey` is the runtime model: the profile plus `credentialId`, `kekIvHex`,
and `wrappedKeyHex`. Its canonical JSON form is:

```ts
interface WrappedKeyRecord {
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
```

- The record has exactly these fields, and record and profile versions must
  both be `1`.
- `prfSalt`, `hkdfInfo`, and `credentialId` are unpadded base64url. A
  `credentialId` is canonical and 1 to 1023 bytes, WebAuthn's limit, wherever
  the kit takes one. The two hex fields are lowercase.
- `encodeWrappedKeyRecord` emits UTF-8 JSON in the shown key order with no
  insignificant whitespace (Swift returns `Data`, Kotlin a `String`). `decodeWrappedKeyRecord`
  accepts any key order and insignificant whitespace, but rejects missing or
  additional fields, invalid encodings, and unsupported versions.

## Manager

A manager is bound to exactly one profile: `createPasskeyKeyManager({ profile,
relyingPartyName, storage?, timeoutMs?, enrollmentAttachment? })` in JavaScript and
`PasskeyKeyManager(profile:relyingPartyName:storage:presentationAnchorProvider:timeout:)`
in Swift. No operation accepts a per-call profile. The relying-party name is
presentation configuration, not profile identity; AuthenticationServices does
not accept it. Swift requires a presentation anchor provider. The timeout
defaults to 60 seconds.

- `createAndWrapKey` creates a passkey for the user and wraps a 32-byte key,
  embedding the manager profile in the `WrappedKey`. The user `id` is a stable
  opaque handle, `name` is the account identifier, and `displayName` defaults
  to `name`. Creation is always interactive. An authenticator keeps one passkey
  per relying party and user handle, so a second one replaces the first; pass
  every credential ID the user already has as `excludeCredentialIds`, and an
  authenticator reporting that it holds one of them refuses with
  `already_registered` instead. Apple's path for saving a passkey on another
  device reports a match as `operation_failed`; no passkey is created either
  way.
- `recoverKey` skips wrapped keys that are malformed or whose profile differs
  from the manager's, failing with `invalid_input` only when none remain; in
  JavaScript a rotated salt (see Rotation) counts as the profile's. It
  authenticates only against the remaining credential IDs and returns the
  matched credential ID, the key, and the wrapped key that gave it back. Of
  several wrapped keys for the matched credential, it tries each in order and
  reports the first that opens; `recoverKeyFromCache` does the same.
- `recoverKeyFromCache` and `rewrapKeyFromCache` never start a ceremony and
  return `null` when no usable matching-profile cache exists. Storage failures
  do not discard a successful ceremony. `rewrapKeyFromCache` also returns
  `null` unless the cached output came from a `platform` ceremony: a passkey
  on another device can return different output there than on its own device,
  and a key wrapped with it may not open on that device.
  A caller that knows a credential is a security key, whose output is the same
  on every device, can name it in `allowCrossPlatformCredentialIds`; output
  cached from a `cross-platform` ceremony with it then wraps too. Output cached
  without its attachment never wraps. It returns the new wrapped key with its
  `removalVerifierHex`.
- `evaluateCredential` runs an assertion ceremony against the given credential
  IDs and returns the matched ID with raw PRF output, for migrations and
  interoperability. Like the other ceremonies, it caches the result when
  storage is configured.
- `createAndWrapKey`, `recoverKey`, and `evaluateCredential` report
  `authenticatorAttachment`: `platform` for an authenticator built into this
  device, `cross-platform` (`crossPlatform` in Swift) for a security key or a
  phone used across devices, or `null` (`nil`) when the platform does not say.
  `recoverKeyFromCache` reports the attachment recorded with the cached output,
  or `null` when none was recorded.
- `createAndWrapKey`, `recoverKey`, and `recoverKeyFromCache` report
  `removalVerifierHex`, the verifier of the wrapped key's removal secret (see
  Removal proof), so a host can store it without handling PRF output. The
  JavaScript `createAndWrapKey` also reports `aaguid`, the authenticator's
  AAGUID as a lowercase UUID when the registration discloses one and it is not
  all zeros, otherwise `null`; it names the password manager, unverified, for
  display only. It also reports `transports`, the registration's
  `getTransports()`, or an empty list where the browser does not report them:
  with the attachment, they tell a passkey on this device or a security key
  from one created on a phone over the cross-device flow.
- `wrapKeyWithPRFResult` and `unwrapKeyWithPRFResult` wrap or unwrap with that
  output, and the standalone `wrapKey` and `unwrapKey` functions do the same
  with an explicit profile and no manager. These never start a ceremony, occupy
  the ceremony slot, or access storage. Applications should prefer
  `createAndWrapKey` and `recoverKey`.

For every wrap and unwrap operation, a profile mismatch or malformed input
(key or PRF output not 32 bytes, invalid credential ID, malformed wrapped key)
is `invalid_input`, and authenticated-decryption failure is `operation_failed`.
Raw PRF output is secret key material: do not log, transmit, or retain it
longer than necessary.

`recoverKey` and `evaluateCredential` accept `interaction`, which defaults to
`interactive`:

| Platform | `interactive` | `immediatelyAvailable` |
| --- | --- | --- |
| Apple | Supported | Supported |
| Browser | Supported | Fails with `unsupported` |

## Rotation

JavaScript only. A rotating ceremony also asks the passkey for PRF output at a
fresh salt and wraps the key under it, so output that leaked for an earlier
salt does not open the replacement. It does not protect against a compromised
passkey, whose holder can evaluate any salt.

- `rotateKey` is `recoverKey` that also requests rotation, and
  `rotateOnRecover: true` in the manager config makes every `recoverKey`
  request it. Both report what `recoverKey` reports, with `rotated` only when
  the ceremony rotated: the replacement `wrappedKey`, its `removalVerifierHex`,
  and `replacedRemovalSecretHex`, the removal secret of the wrapped key that
  opened.
- `rotated` is absent when the authenticator returns no usable second output,
  when the matched credential was listed at two salts, or when the ceremony's
  attachment is not `platform` and the credential is not named in `rotateKey`'s
  `allowCrossPlatformCredentialIds`, for the reason `rewrapKeyFromCache` gives.
- `rotateKey` wraps `nextKey` in place of the recovered key when given one, for
  a host that replaces the key and re-encrypts its data in the same step.
- The host replaces the opened record with `rotated.wrappedKey` in one
  compare-and-swap, and discards `rotated` if the swap loses. The opened record
  stays valid until then, so an interrupted rotation loses nothing.
- A rotated record's `prfSalt` is the profile's followed by 32 random bytes.
  The JavaScript library takes such a record as the profile's, in a manager
  and in the standalone functions. Swift managers and Kotlin callers that pass
  a fixed profile refuse it as a profile mismatch.
- A ceremony evaluates a credential at two salts at most: those of its first
  two listed wrapped keys with distinct salts, or its one salt and the fresh
  one. Each wrapped key is opened with the output of its own salt, a wrapped
  key at a third salt is not tried, and a credential listed at two salts does
  not rotate. The manager caches the output of the salt it rotated to, or
  otherwise of the wrapped key that opened.

## Capability

`capability({ operation })` returns `supported`, `unsupported`, or `unknown`.
It is advisory, not proof that an authenticator will return PRF output.
`supported` permits an attempt, `unsupported` means the platform definitively
rejects the operation, and `unknown` means it cannot tell without a ceremony,
so callers should attempt and handle the result. `enroll` requires a
PRF-capable platform authenticator unless the JavaScript manager sets
`enrollmentAttachment: "any"`, which also allows security keys and hybrid
devices; `recover` does not require platform attachment. See the [support matrix](support-matrix.md) for platform behavior.

## Removal proof

A server that keeps wrapped keys for several devices can delete one only when
the caller proves it knows the PRF output of that wrapped key's passkey, as a
ceremony with the passkey or a cache of its output gives. Only a holder of that
passkey can then remove the wrapped key; a synced passkey is held by every
device it syncs to.

- `deriveRemovalSecret(profile, prfOutput, wrappedKey)` returns 32 secret
  bytes: HKDF-SHA-256 of the PRF output, with the wrapped key's IV as salt and
  the info `tinfoil-passkey-kit-removal-v1`. The distinct info keeps it
  independent of the key-encryption key, and the salt gives each wrapped key
  its own secret, so a secret seen once removes only its own wrapped key. It
  first opens the wrapped key with the PRF output, and refuses output that does
  not open it with `operation_failed`. A server that takes the first verifier
  sent for a wrapped key would otherwise let that output's holder remove a
  wrapped key its passkey does not open.
- `removalSecretHex(removalSecret)` returns the secret as the lowercase hex a
  server takes.
- `removalVerifierHex(removalSecret)` returns the lowercase hex SHA-256 of the
  secret. The server stores it with the wrapped key and deletes the wrapped key
  only for a secret whose SHA-256 matches.

The verifier is not secret. The removal secret is: send it only to remove its
wrapped key. A wrapped key of another profile or PRF output that is not 32
bytes is `invalid_input`. JavaScript returns a `Uint8Array` and Swift `Data`;
Kotlin returns a `RemovalSecret`.

## Errors and lifecycle

Every failure maps to exactly one category, exposed as `category` on
`PasskeyKeyError` in JavaScript, as `PasskeyKeyError` cases in Swift, and as
`category` on `PasskeyKeyException` in Kotlin.
Messages and underlying platform errors are diagnostic only; branch on the
category.

- `unsupported`: a definitive check shows a required platform or PRF feature is unavailable.
- `cancelled`: user, caller, or task cancellation, including WebAuthn `NotAllowed`.
- `timeout`: the platform request or the kit's hard deadline expired.
- `operation_in_progress`: the manager already has an active ceremony.
- `invalid_input`: the profile, credential metadata, wrapped fields, or key is invalid.
- `operation_failed`: authorization, random generation, derivation, or authenticated decryption failed.
- `already_registered`: the authenticator already holds a credential that creation excluded. Only
  JavaScript and Swift creation raise it; Kotlin has no ceremony.

WebAuthn `NotAllowed` maps to `cancelled` because it can mean either a
dismissed prompt or no eligible credential.

A manager permits one active create or assertion ceremony. A concurrent request
fails with `operation_in_progress` and does not replace the first. JavaScript
cancels with `AbortSignal`, Swift with task cancellation, and both with
`cancelActiveCeremony`. Cancellation and timeout settle the operation once,
release the active slot, and never return a partial wrapped or recovered key.

## Storage

Persistence is disabled unless the host passes a storage implementation. The
interface is synchronous and stores only the cached PRF result and the local
credential ID:

```ts
interface CachedPRFResult {
  profile: PasskeyKeyProfile;
  credentialId: string;
  prfOutput: Uint8Array;
  authenticatorAttachment: PasskeyAttachment | null;
}

interface PasskeyKeyStorage {
  loadCachedPRFResult(): CachedPRFResult | null;
  saveCachedPRFResult(result: CachedPRFResult): void;
  loadLocalCredentialId(): string | null;
  saveLocalCredentialId(credentialId: string): void;
  clear(): void;
}
```

Every successful ceremony replaces the cached PRF result, with its attachment,
but only a `platform` credential becomes the local credential ID. Storage must
keep the attachment; a result whose attachment is `null` or missing counts as
unknown and never rewraps.

No method takes a profile. Each cached result carries a full profile snapshot,
and the manager rejects it unless the snapshot exactly matches its profile; a
JavaScript manager also takes one with a rotated salt.
Swift storage calls run synchronously on the manager's main actor, so Keychain
access can block it.

The kit ships these adapters; none is enabled by default:

- `createMemoryPasskeyKeyStorage()`, for tests.
- `createInsecureBrowserLocalStoragePasskeyKeyStorage(namespace)`, which stores
  raw PRF output unencrypted where same-origin scripts can read it.
- Swift `KeychainPasskeyKeyStorage`, which uses
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: device-bound and unavailable
  while locked, but readable without another passkey prompt once unlocked. Its
  optional `decodeCachedRecord` hook decodes a pre-kit cache payload that is not
  a canonical `CachedPRFResult` and must throw for payloads it cannot decode.
  Writes always use the canonical encoding, and the manager still rejects a
  decoded result whose profile does not match.
