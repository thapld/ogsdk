import CryptoKit
import Foundation

public struct OGSAppleSignInCredential: Sendable, Equatable {
    public let identityToken: String
    public let nonce: String?
    public let displayName: String?

    public init(identityToken: String, nonce: String? = nil, displayName: String? = nil) {
        self.identityToken = identityToken
        self.nonce = nonce
        self.displayName = displayName
    }
}

public protocol OGSAppleSignInAdapter: Sendable {
    func signIn() async throws -> OGSAppleSignInCredential
}

public enum OGSAppleSignInNonce {
    /// Generates a cryptographically secure random URL-safe nonce string and its SHA-256 hex digest
    /// for Sign in with Apple OIDC replay protection.
    public static func generate(length: Int = 32) throws -> (rawNonce: String, sha256Hex: String) {
        let clamped = max(16, min(128, length))
        let charset = Array("0123456789ABCDEFGHIJKLMNOPQRSTUVXYZabcdefghijklmnopqrstuvwxyz-._".utf8)
        var randomBytes = [UInt8](repeating: 0, count: clamped)
        #if canImport(Security)
        let status = SecRandomCopyBytes(kSecRandomDefault, clamped, &randomBytes)
        guard status == errSecSuccess else {
            throw OGSSdkError.validation("Unable to generate secure Sign in with Apple nonce (status=\(status)).")
        }
        #else
        var rng = SystemRandomNumberGenerator()
        for i in 0..<clamped {
            randomBytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        #endif
        var result = ""
        result.reserveCapacity(clamped)
        for byte in randomBytes {
            result.append(Character(UnicodeScalar(charset[Int(byte) % charset.count])))
        }
        let digest = SHA256.hash(data: Data(result.utf8)).map { String(format: "%02x", $0) }.joined()
        return (result, digest)
    }
}

#if canImport(AuthenticationServices)
import AuthenticationServices
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

@available(iOS 15.0, macOS 13.0, *)
@MainActor
public final class OGSNativeSignInWithAppleAdapter: NSObject, OGSAppleSignInAdapter {
    private var continuation: CheckedContinuation<OGSAppleSignInCredential, Error>?
    private var pendingRawNonce: String?
    private weak var presentationAnchorWindow: ASPresentationAnchor?

    public init(presentationAnchor: ASPresentationAnchor? = nil) {
        self.presentationAnchorWindow = presentationAnchor
        super.init()
    }

    public func signIn() async throws -> OGSAppleSignInCredential {
        let (rawNonce, hashedNonce) = try OGSAppleSignInNonce.generate()
        return try await withCheckedThrowingContinuation { cont in
            self.continuation = cont
            self.pendingRawNonce = rawNonce
            let provider = ASAuthorizationAppleIDProvider()
            let request = provider.createRequest()
            request.requestedScopes = [.fullName, .email]
            request.nonce = hashedNonce

            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }
}

@available(iOS 15.0, macOS 13.0, *)
extension OGSNativeSignInWithAppleAdapter: ASAuthorizationControllerDelegate {
    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let cont = continuation else { return }
        continuation = nil
        let rawNonce = pendingRawNonce
        pendingRawNonce = nil

        guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential,
              let tokenData = credential.identityToken,
              let tokenString = String(data: tokenData, encoding: .utf8),
              !tokenString.isEmpty else {
            cont.resume(throwing: OGSSdkError.validation("Sign in with Apple returned missing identity token."))
            return
        }

        let nameParts = [credential.fullName?.givenName, credential.fullName?.familyName]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let displayName = nameParts.isEmpty ? nil : nameParts.joined(separator: " ")

        cont.resume(
            returning: OGSAppleSignInCredential(
                identityToken: tokenString,
                nonce: rawNonce,
                displayName: displayName
            )
        )
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        guard let cont = continuation else { return }
        continuation = nil
        pendingRawNonce = nil
        cont.resume(throwing: OGSSdkError.validation("Sign in with Apple failed: \(error.localizedDescription)"))
    }
}

@available(iOS 15.0, macOS 13.0, *)
extension OGSNativeSignInWithAppleAdapter: ASAuthorizationControllerPresentationContextProviding {
    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        if let anchor = presentationAnchorWindow {
            return anchor
        }
        #if canImport(UIKit)
        if let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
           let window = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first {
            return window
        }
        return UIWindow()
        #elseif canImport(AppKit)
        if let window = NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first {
            return window
        }
        return NSWindow()
        #endif
    }
}

extension OGSAuthClient {
    /// Signs in with Apple using an `OGSAppleSignInAdapter` (such as `OGSNativeSignInWithAppleAdapter`)
    /// and exchanges the Apple identity token + raw nonce for an OGS EdDSA session.
    public func loginWithApple(adapter: OGSAppleSignInAdapter) async throws -> OGSSession {
        let cred = try await adapter.signIn()
        return try await loginWithApple(
            idToken: cred.identityToken,
            nonce: cred.nonce,
            displayName: cred.displayName
        )
    }
}
#endif
