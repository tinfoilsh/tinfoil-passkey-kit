import Foundation

enum ByteCodec {
    private static let base64QuantumCharacterCount = 4
    private static let hexCharacterCountPerByte = 2
    private static let hexRadix = 16
    // WebAuthn's limit on a credential ID's length.
    private static let maxCredentialIDByteCount = 1023
    private static let lowercaseHexDigits = Set("0123456789abcdef")

    static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func base64URLDecode(
        _ string: String,
        field: String = "credential ID"
    ) throws -> Data {
        guard !string.isEmpty,
              string.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil,
              string.count % base64QuantumCharacterCount != 1 else {
            throw PasskeyKeyError.invalidInput(diagnostic: "\(field) must be unpadded base64url")
        }
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % base64QuantumCharacterCount
        if remainder > 0 {
            base64 += String(repeating: "=", count: base64QuantumCharacterCount - remainder)
        }
        guard let data = Data(base64Encoded: base64),
              !data.isEmpty,
              base64URLEncode(data) == string else {
            throw PasskeyKeyError.invalidInput(diagnostic: "\(field) must be unpadded base64url")
        }
        return data
    }

    /// A WebAuthn credential ID, which is canonical unpadded base64url of at
    /// most 1023 bytes.
    static func credentialIDDecode(_ credentialId: String) throws -> Data {
        let decoded = try base64URLDecode(credentialId)
        guard decoded.count <= maxCredentialIDByteCount else {
            throw PasskeyKeyError.invalidInput(diagnostic: "credential ID must be at most 1023 bytes")
        }
        return decoded
    }

    static func hexEncode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    static func hexDecode(_ string: String) throws -> Data {
        guard string.count.isMultiple(of: hexCharacterCountPerByte) else {
            throw PasskeyKeyError.invalidInput(diagnostic: "value must be even-length lowercase hexadecimal")
        }
        var data = Data()
        data.reserveCapacity(string.count / hexCharacterCountPerByte)
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: hexCharacterCountPerByte)
            let pair = string[index..<next]
            // UInt8(_:radix:) also takes a sign, as in "+f".
            guard pair.allSatisfy({ lowercaseHexDigits.contains($0) }), let byte = UInt8(pair, radix: hexRadix) else {
                throw PasskeyKeyError.invalidInput(diagnostic: "value must be lowercase hexadecimal")
            }
            data.append(byte)
            index = next
        }
        return data
    }
}
