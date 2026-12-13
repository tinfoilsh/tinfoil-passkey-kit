# Tinfoil Passkey Kit

JavaScript, Swift, and Kotlin libraries for wrapping 32-byte keys with passkeys
and the WebAuthn PRF extension. All three use the same profile-driven wire
format and can recover records produced by the others. The Kotlin library
wraps and unwraps keys only; the app runs the passkey ceremony.

This kit performs local key wrapping. It does not log users in, authenticate a
session to a server, or provide hosted storage.

## JavaScript quickstart

```sh
npm install @tinfoilsh/passkey-kit
```

```ts
import {
  createPasskeyKeyManager,
  decodeWrappedKeyRecord,
  encodeWrappedKeyRecord,
} from "@tinfoilsh/passkey-kit";

const encoder = new TextEncoder();
// Keep every profile field stable for existing records.
const manager = createPasskeyKeyManager({
  profile: {
    version: 1,
    relyingPartyId: "example.com",
    prfSalt: encoder.encode("example-key-wrapping"),
    hkdfInfo: encoder.encode("example-wrapping-key-v1"),
  },
  relyingPartyName: "Example App",
});

const created = await manager.createAndWrapKey({
  user: { id: crypto.getRandomValues(new Uint8Array(32)), name: "person@example.com" },
  key: crypto.getRandomValues(new Uint8Array(32)),
});
// Persist the encoded records in your application's storage.
const records = [encodeWrappedKeyRecord(created.wrappedKey)];

const recovered = await manager.recoverKey({ wrappedKeys: records.map(decodeWrappedKeyRecord) });
```

Record persistence is application-owned; see the
[repository interface](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/docs/wrapped-key-repository.md)
and the runnable [web example](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/Examples/Web/README.md).
Failures throw `PasskeyKeyError`; branch on its `category`, not its message.
PRF caching is off unless you pass a `PasskeyKeyStorage`. Cached PRF output is
raw secret key material, and `createInsecureBrowserLocalStoragePasskeyKeyStorage`
stores it where same-origin scripts can read it.

## Swift quickstart

Add this repository as a Swift Package Manager dependency and link the
`TinfoilPasskeyKit` product. The package requires iOS 18 or macOS 15, and the
app needs the `webcredentials` associated-domain entitlement for its
relying-party domain.

```swift
import Foundation
import TinfoilPasskeyKit

// The provider returns the window that presents passkey UI.
@MainActor
func protectAndRecover(
    key: Data,
    userHandle: Data,
    presentationAnchorProvider: any PasskeyPresentationAnchorProviding
) async throws -> Data {
    let manager = try PasskeyKeyManager(
        profile: PasskeyKeyProfile(
            version: 1,
            relyingPartyId: "example.com",
            prfSalt: Data("example-key-wrapping".utf8),
            hkdfInfo: Data("example-wrapping-key-v1".utf8)
        ),
        relyingPartyName: "Example App",
        presentationAnchorProvider: presentationAnchorProvider
    )

    let created = try await manager.createAndWrapKey(
        user: PasskeyUser(id: userHandle, name: "person@example.com"),
        key: key
    )
    // Persist the encoded records in your application's storage.
    let records = [try encodeWrappedKeyRecord(created.wrappedKey)]

    let recovered = try await manager.recoverKey(wrappedKeys: records.map(decodeWrappedKeyRecord))
    return recovered.key
}
```

`KeychainPasskeyKeyStorage` is an optional device-bound PRF cache; choose
storage based on your threat model. See the compilable
[Apple example](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/Examples/Apple/README.md).

## Kotlin quickstart

The Kotlin library runs on the JVM and Android. JitPack builds it from each
release tag:

```kotlin
repositories { maven("https://jitpack.io") }
dependencies { implementation("com.github.tinfoilsh:tinfoil-passkey-kit:v<version>") }
```

It takes PRF output from a ceremony the app runs, such as one through Android's
Credential Manager with the profile's PRF salt:

```kotlin
import sh.tinfoil.passkeykit.KeyMaterial
import sh.tinfoil.passkeykit.PasskeyKeyProfile
import sh.tinfoil.passkeykit.PrfOutput
import sh.tinfoil.passkeykit.decodeWrappedKeyRecord
import sh.tinfoil.passkeykit.encodeWrappedKeyRecord
import sh.tinfoil.passkeykit.unwrapKey
import sh.tinfoil.passkeykit.wrapKey

fun protectAndRecover(credentialId: String, prfBytes: ByteArray, keyBytes: ByteArray): KeyMaterial {
    // Keep every profile field stable for existing records.
    val profile = PasskeyKeyProfile(
        version = 1,
        relyingPartyId = "example.com",
        prfSalt = "example-key-wrapping".encodeToByteArray(),
        hkdfInfo = "example-wrapping-key-v1".encodeToByteArray(),
    )
    val prfOutput = PrfOutput(prfBytes)
    val key = KeyMaterial(keyBytes)
    try {
        // Persist the encoded record in your application's storage.
        val record = encodeWrappedKeyRecord(wrapKey(profile, credentialId, prfOutput, key))
        return unwrapKey(profile, prfOutput, decodeWrappedKeyRecord(record))
    } finally {
        prfOutput.erase()
        key.erase()
    }
}
```

Failures throw `PasskeyKeyException`; branch on its `category`. `PrfOutput` and
`KeyMaterial` never print their bytes.

## Documentation

- [API contract](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/docs/api-contract.md)
- [Support matrix](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/docs/support-matrix.md)
- [Security boundary](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/docs/security-boundary.md)
- [Scope](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/docs/scope.md)
- [Contributing](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/CONTRIBUTING.md)
- [Security policy](https://github.com/tinfoilsh/tinfoil-passkey-kit/blob/main/SECURITY.md)

## Development

```sh
npm ci
npm test
npm run typecheck
npm run build
swift test
(cd kotlin && ./gradlew check)
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
