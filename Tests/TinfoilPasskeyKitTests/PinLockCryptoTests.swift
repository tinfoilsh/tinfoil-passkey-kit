import Foundation
import XCTest
@testable import TinfoilPasskeyKit

private struct PinLockInteropFixture: Decodable {
    struct Recovery: Decodable {
        let ivHex: String
        let wrappedPrivateKeyHex: String
    }

    struct BundleValue: Decodable {
        let version: Int
        let kdfIterations: Int
        let saltHex: String
        let publicKeyHex: String
        let ivHex: String
        let wrappedPrivateKeyHex: String
        let recovery: Recovery?

        func value() -> PinLockBundle {
            PinLockBundle(
                version: version,
                kdfIterations: kdfIterations,
                saltHex: saltHex,
                publicKeyHex: publicKeyHex,
                ivHex: ivHex,
                wrappedPrivateKeyHex: wrappedPrivateKeyHex,
                recovery: recovery.map {
                    PinLockRecoveryBundle(
                        ivHex: $0.ivHex,
                        wrappedPrivateKeyHex: $0.wrappedPrivateKeyHex
                    )
                }
            )
        }
    }

    struct SealedValue: Decodable {
        let version: Int
        let ephemeralPublicKeyHex: String
        let ivHex: String
        let ciphertextBase64Url: String

        func value() -> SealedPinLockPayload {
            SealedPinLockPayload(
                version: version,
                ephemeralPublicKeyHex: ephemeralPublicKeyHex,
                ivHex: ivHex,
                ciphertextBase64Url: ciphertextBase64Url
            )
        }
    }

    let pin: String
    let wrongPin: String
    let recoveryKeyHex: String
    let plaintext: String
    let bundle: BundleValue
    let canonicalBundle: String
    let sealed: SealedValue
    let canonicalSealed: String
    let emptySealed: SealedValue

    static func load() throws -> PinLockInteropFixture {
        let testFile = URL(fileURLWithPath: #filePath)
        let repositoryRoot = testFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let data = try Data(
            contentsOf: repositoryRoot.appendingPathComponent("Fixtures/pin-lock-interop.json")
        )
        return try JSONDecoder().decode(PinLockInteropFixture.self, from: data)
    }
}

final class PinLockCryptoTests: XCTestCase {
    func testOpensJavaScriptInteropVectorWithPinAndRecoveryKey() throws {
        let fixture = try PinLockInteropFixture.load()
        let decodedBundle = try decodePinLockBundle(Data(fixture.canonicalBundle.utf8))
        let decodedSealed = try decodeSealedPinLockPayload(Data(fixture.canonicalSealed.utf8))

        XCTAssertEqual(decodedBundle, fixture.bundle.value())
        XCTAssertEqual(decodedSealed, fixture.sealed.value())
        XCTAssertEqual(
            String(data: try encodePinLockBundle(decodedBundle), encoding: .utf8),
            fixture.canonicalBundle
        )
        XCTAssertEqual(
            String(data: try encodeSealedPinLockPayload(decodedSealed), encoding: .utf8),
            fixture.canonicalSealed
        )

        XCTAssertTrue(try verifyPinLock(bundle: decodedBundle, pin: fixture.pin))
        XCTAssertFalse(try verifyPinLock(bundle: decodedBundle, pin: fixture.wrongPin))

        let openedWithPin = try openPinLockPayload(
            bundle: decodedBundle,
            sealed: decodedSealed,
            pin: fixture.pin
        )
        XCTAssertEqual(String(data: openedWithPin, encoding: .utf8), fixture.plaintext)

        let recoveryKey = try ByteCodec.hexDecode(fixture.recoveryKeyHex)
        let openedWithRecovery = try openPinLockPayload(
            bundle: decodedBundle,
            sealed: decodedSealed,
            recoveryKey: recoveryKey
        )
        XCTAssertEqual(String(data: openedWithRecovery, encoding: .utf8), fixture.plaintext)

        let openedEmpty = try openPinLockPayload(
            bundle: decodedBundle,
            sealed: fixture.emptySealed.value(),
            pin: fixture.pin
        )
        XCTAssertTrue(openedEmpty.isEmpty)
    }

    func testRoundTripsAndRejectsWrongSecretsAndTampering() throws {
        let recoveryKey = Data((0..<32).map { UInt8($0) })
        let bundle = try createPinLockBundle(
            pin: "7391",
            recoveryKey: recoveryKey,
            kdfIterations: pinLockMinKDFIterations
        )
        let plaintext = Data("swift-sealed-local-chat".utf8)
        let sealed = try sealForPinLock(publicKeyHex: bundle.publicKeyHex, plaintext: plaintext)

        let privateKey = try unwrapPinLockPrivateKey(bundle: bundle, pin: "7391")
        XCTAssertEqual(
            try openPinLockPayload(
                privateKey: privateKey,
                publicKeyHex: bundle.publicKeyHex,
                sealed: sealed
            ),
            plaintext
        )
        XCTAssertEqual(
            try openPinLockPayload(bundle: bundle, sealed: sealed, recoveryKey: recoveryKey),
            plaintext
        )

        XCTAssertThrowsError(try unwrapPinLockPrivateKey(bundle: bundle, pin: "0000")) { error in
            guard case PasskeyKeyError.operationFailed = error else {
                XCTFail("Expected operationFailed, got \(error)")
                return
            }
        }

        let wrongRecovery = Data((32..<64).map { UInt8($0) })
        XCTAssertThrowsError(
            try unwrapPinLockPrivateKey(bundle: bundle, recoveryKey: wrongRecovery)
        ) { error in
            guard case PasskeyKeyError.operationFailed = error else {
                XCTFail("Expected operationFailed, got \(error)")
                return
            }
        }

        let flippedFirst = sealed.ciphertextBase64Url.first == "A" ? "B" : "A"
        let tamperedSealed = SealedPinLockPayload(
            version: sealed.version,
            ephemeralPublicKeyHex: sealed.ephemeralPublicKeyHex,
            ivHex: sealed.ivHex,
            ciphertextBase64Url: flippedFirst + String(sealed.ciphertextBase64Url.dropFirst())
        )
        XCTAssertThrowsError(
            try openPinLockPayload(bundle: bundle, sealed: tamperedSealed, pin: "7391")
        ) { error in
            guard case PasskeyKeyError.operationFailed = error else {
                XCTFail("Expected operationFailed, got \(error)")
                return
            }
        }
    }
}
