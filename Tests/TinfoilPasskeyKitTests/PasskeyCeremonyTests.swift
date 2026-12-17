import AuthenticationServices
import Foundation
import XCTest
@testable import TinfoilPasskeyKit

final class PasskeyCeremonyTests: XCTestCase {
    func testRegistrationExcludesTheGivenCredentials() throws {
        let profile = try PasskeyKeyProfile(
            version: 1,
            relyingPartyId: "example.com",
            prfSalt: Data("test-prf".utf8),
            hkdfInfo: Data("test-kek".utf8)
        )

        let request = try registrationRequest(
            profile: profile,
            user: PasskeyUser(id: Data([9, 8, 7]), name: "person@example.com"),
            excludeCredentialIds: ["AQID", "BAUG"],
            challenge: Data(repeating: 0, count: 32)
        )

        XCTAssertEqual(request.excludedCredentials?.map(\.credentialID), [Data([1, 2, 3]), Data([4, 5, 6])])
    }

    func testAMatchedExcludedCredentialIsAlreadyRegistered() {
        let matched = passkeyKeyError(
            fromAuthorizationError: ASAuthorizationError(.matchedExcludedCredential),
            createdCredentialId: nil
        )
        let failed = passkeyKeyError(
            fromAuthorizationError: ASAuthorizationError(.failed),
            createdCredentialId: nil
        )

        guard case .alreadyRegistered = matched else { return XCTFail("Unexpected error: \(matched)") }
        guard case .operationFailed = failed else { return XCTFail("Unexpected error: \(failed)") }
    }
}
