import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(CryptoKit)
import CryptoKit
#endif

// アプリ向けのトークンのクライアント（規格書 第18章「アプリ側のクライアント」）。src/oauth-client.ts の createAppTokenClient と同じ動きにする。
// OAuth 2.0 の認可コード＋PKCE（S256）。公開クライアント（client_secret なし）。認可の画面はシステムのブラウザで開く（HubAuthorizationBrowser）。
// リフレッシュは同時に 1 本だけ・新しい値を先に保存してから使う・invalid_grant なら保存を消してログインからやり直す。
// トークン・verifier・state の値は、ログにも例外の文にも入れない。

/// 保存するトークン。有効期限（expiresAt）は時刻
public struct HubStoredTokens: Sendable, Equatable, Codable {
    public var accessToken: String
    public var refreshToken: String
    public var expiresAt: Date
    public init(accessToken: String, refreshToken: String, expiresAt: Date) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
    }
}

/// トークンの置き場所（iPhone・Mac は Keychain）。set が終わるまで、新しい値は使わない
public protocol HubTokenStorage: Sendable {
    func get() async throws -> HubStoredTokens?
    func set(_ tokens: HubStoredTokens) async throws
    func clear() async throws
}

/// メモリだけの置き場所（試験・短い作業用。再起動で消える）
public actor HubMemoryTokenStorage: HubTokenStorage {
    private var value: HubStoredTokens?
    public init() {}
    public func get() async throws -> HubStoredTokens? { value }
    public func set(_ tokens: HubStoredTokens) async throws { value = tokens }
    public func clear() async throws { value = nil }
}

/// 認可の画面を開く（差し替えられる。iPhone・Mac は ASWebAuthenticationSession、試験では偽物）。戻り先の URL を返す
public protocol HubAuthorizationBrowser: Sendable {
    func open(_ url: URL, callbackScheme: String) async throws -> URL
}

public enum HubOAuthError: Error, Equatable {
    /// 保存したトークンが使えない（取り直しが invalid_grant・保存が無い）。ログインからやり直す
    case reauthRequired
    /// 認可の応答が正しくない（state・iss の不一致、エラーの付いた戻りなど）。原因の名前だけを持つ
    case authorization(reason: String)
    /// 出す側に届かない・一時的な失敗。保存したトークンは消さない。再試行してよい
    case temporary
}

/// 認可の開始。url をシステムのブラウザで開き、戻り先の URL を finishAuthorization に渡す。verifier・state は戻るまで持つ
public struct HubPendingAuthorization: Sendable, Equatable {
    public let url: URL
    public let state: String
    public let verifier: String
}

private struct TokenReply: Decodable {
    var access_token: String?
    var refresh_token: String?
    var expires_in: Double?
    var token_type: String?
    var error: String?
}

public actor HubOAuthClient {
    private let issuer: URL
    private let clientId: String
    private let redirectUri: String
    private let storage: HubTokenStorage
    private let transport: HubTransport
    private let now: @Sendable () -> Date
    private let skew: TimeInterval
    private var inflight: Task<HubStoredTokens, Error>?

    /// issuer は https のアドレスだけ（手元の開発の localhost だけ http 可）
    public init(
        issuer: URL, clientId: String, redirectUri: String, storage: HubTokenStorage,
        transport: HubTransport = URLSessionTransport(), now: @escaping @Sendable () -> Date = { Date() }, skew: TimeInterval = 60
    ) throws {
        guard let c = URLComponents(url: issuer, resolvingAgainstBaseURL: false), let host = c.host,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil, c.path.isEmpty || c.path == "/"
        else { throw HubOAuthError.authorization(reason: "invalid_issuer") }
        let local = host == "localhost" || host == "127.0.0.1" || host == "::1"
        guard c.scheme == "https" || (c.scheme == "http" && local) else { throw HubOAuthError.authorization(reason: "invalid_issuer") }
        var base = c
        base.path = ""
        self.issuer = base.url ?? issuer
        self.clientId = clientId
        self.redirectUri = redirectUri
        self.storage = storage
        self.transport = transport
        self.now = now
        self.skew = skew
    }

    private var issuerString: String { issuer.absoluteString }

    // ---- 認可 ----

    /// 乱数の state・code_verifier（43 字）と、認可の URL を作る
    public func startAuthorization(forceLogin: Bool = false) throws -> HubPendingAuthorization {
        let verifier = Self.random(32)
        let state = Self.random(16)
        var c = URLComponents(url: issuer.appendingPathComponent("app/authorize"), resolvingAgainstBaseURL: false)!
        var items = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: clientId),
            URLQueryItem(name: "redirect_uri", value: redirectUri),
            URLQueryItem(name: "code_challenge", value: try Self.challenge(of: verifier)),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "state", value: state),
        ]
        if forceLogin { items.append(URLQueryItem(name: "prompt", value: "login")) }
        c.queryItems = items
        return HubPendingAuthorization(url: c.url!, state: state, verifier: verifier)
    }

    /// 戻り先で受けた URL を渡す。state・iss を確かめてからコードを交換し、トークンを保存する
    public func finishAuthorization(_ pending: HubPendingAuthorization, callbackUrl: URL) async throws {
        guard let q = URLComponents(url: callbackUrl, resolvingAgainstBaseURL: false)?.queryItems else { throw HubOAuthError.authorization(reason: "invalid_callback") }
        func value(_ k: String) -> String? { q.first { $0.name == k }?.value }
        // 取り違えの攻撃を防ぐ：state と iss の両方が合うときだけ進む
        guard value("state") == pending.state else { throw HubOAuthError.authorization(reason: "state_mismatch") }
        guard value("iss") == issuerString else { throw HubOAuthError.authorization(reason: "iss_mismatch") }
        if let e = value("error") {
            let ok = e.count <= 40 && e.allSatisfy { $0 == "_" || ($0.isASCII && $0.isLowercase) }
            throw HubOAuthError.authorization(reason: ok ? e : "error")
        }
        guard let code = value("code") else { throw HubOAuthError.authorization(reason: "no_code") }
        let r = try await post("app/token", [
            ("grant_type", "authorization_code"), ("client_id", clientId), ("code", code),
            ("redirect_uri", redirectUri), ("code_verifier", pending.verifier),
        ])
        guard r.status == 200 else {
            if r.status == 400, let e = r.reply.error { throw HubOAuthError.authorization(reason: e) }
            throw HubOAuthError.temporary
        }
        _ = try await save(r.reply)
    }

    /// 認可の開始 → ブラウザ → 交換までを続けて行う
    public func signIn(browser: HubAuthorizationBrowser, forceLogin: Bool = false) async throws {
        let pending = try startAuthorization(forceLogin: forceLogin)
        guard let scheme = URL(string: redirectUri)?.scheme else { throw HubOAuthError.authorization(reason: "invalid_callback") }
        let back = try await browser.open(pending.url, callbackScheme: scheme)
        try await finishAuthorization(pending, callbackUrl: back)
    }

    // ---- トークン ----

    /// 使えるアクセストークンを返す（期限の 60 秒前から取り直す）。無ければ reauthRequired
    public func accessToken() async throws -> String {
        guard let cur = try await storage.get() else { throw HubOAuthError.reauthRequired }
        if cur.expiresAt.addingTimeInterval(-skew) > now() { return cur.accessToken }
        return try await refreshOnce(cur.refreshToken).accessToken
    }

    /// 失効を呼んでから、保存したトークンを消す。呼べなくても、手元のトークンは必ず消す
    public func signOut() async {
        if let cur = try? await storage.get() {
            _ = try? await post("app/revoke", [("client_id", clientId), ("token", cur.refreshToken)])
        }
        try? await storage.clear()
    }

    // リフレッシュは同時に 1 本だけ（並べて送ると、自分の再利用を検知して接続が失効する）
    private func refreshOnce(_ refreshToken: String) async throws -> HubStoredTokens {
        if let t = inflight { return try await t.value }
        let task = Task { [self] () throws -> HubStoredTokens in
            let r = try await post("app/token", [("grant_type", "refresh_token"), ("client_id", clientId), ("refresh_token", refreshToken)])
            if r.status == 200 { return try await save(r.reply) }
            if r.status == 400 && r.reply.error == "invalid_grant" {
                try await storage.clear()
                throw HubOAuthError.reauthRequired
            }
            throw HubOAuthError.temporary
        }
        inflight = task
        defer { inflight = nil }
        return try await task.value
    }

    /// 応答の形を確かめてから、保存する。新しいリフレッシュトークンは、保存が終わってから使う
    private func save(_ r: TokenReply) async throws -> HubStoredTokens {
        guard let at = r.access_token, let rt = r.refresh_token, let exp = r.expires_in, exp > 0, r.token_type == "Bearer" else { throw HubOAuthError.temporary }
        let tokens = HubStoredTokens(accessToken: at, refreshToken: rt, expiresAt: now().addingTimeInterval(exp))
        try await storage.set(tokens)
        return tokens
    }

    private func post(_ path: String, _ form: [(String, String)]) async throws -> (status: Int, reply: TokenReply) {
        var req = URLRequest(url: issuer.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "content-type")
        req.setValue("application/json", forHTTPHeaderField: "accept")
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        req.httpBody = Data(form.map { "\($0.0)=\($0.1.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")" }.joined(separator: "&").utf8)
        do {
            let (data, res) = try await transport.post(req)
            let reply = (try? JSONDecoder().decode(TokenReply.self, from: data)) ?? TokenReply()
            return (res.statusCode, reply)
        } catch {
            throw HubOAuthError.temporary
        }
    }

    // ---- PKCE ----

    static func random(_ n: Int) -> String {
        var g = SystemRandomNumberGenerator()
        return base64Url(Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &g) }))
    }

    static func base64Url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// code_verifier から S256 の code_challenge を作る（出す側と同じ規則）
    public static func challenge(of verifier: String) throws -> String {
        #if canImport(CryptoKit)
        return base64Url(Data(SHA256.hash(data: Data(verifier.utf8))))
        #else
        throw HubOAuthError.authorization(reason: "no_sha256")
        #endif
    }
}

#if canImport(Security)
import Security

/// Keychain の置き場所（iPhone・Mac）。端末の中だけ・初回のロック解除のあとから読める（kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly）。バックアップ・別の端末には移らない
public struct HubKeychainTokenStorage: HubTokenStorage {
    private let service: String
    private let account: String
    public init(service: String, account: String = "lch-app-token") {
        self.service = service
        self.account = account
    }
    private var base: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }
    public func get() async throws -> HubStoredTokens? {
        var q = base
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return nil }
        guard s == errSecSuccess, let data = out as? Data else { throw HubOAuthError.temporary }
        return try? JSONDecoder().decode(HubStoredTokens.self, from: data)
    }
    public func set(_ tokens: HubStoredTokens) async throws {
        let data = try JSONEncoder().encode(tokens)
        let upd = SecItemUpdate(base as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if upd == errSecSuccess { return }
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { throw HubOAuthError.temporary }
    }
    public func clear() async throws {
        let s = SecItemDelete(base as CFDictionary)
        guard s == errSecSuccess || s == errSecItemNotFound else { throw HubOAuthError.temporary }
    }
}
#endif

#if canImport(AuthenticationServices) && !os(watchOS) && !os(tvOS)
import AuthenticationServices

/// ASWebAuthenticationSession でシステムのブラウザの認可の画面を開く（RFC 8252）。swift test では動かさない
@MainActor
public final class HubWebAuthenticationBrowser: NSObject, HubAuthorizationBrowser, ASWebAuthenticationPresentationContextProviding {
    private let anchor: () -> ASPresentationAnchor
    private var session: ASWebAuthenticationSession?
    /// anchor は、画面の窓を返す関数
    public init(anchor: @escaping () -> ASPresentationAnchor) { self.anchor = anchor }

    public nonisolated func open(_ url: URL, callbackScheme: String) async throws -> URL {
        try await withCheckedThrowingContinuation { cont in
            Task { @MainActor in
                let s = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { back, error in
                    if let back { cont.resume(returning: back) }
                    else if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin { cont.resume(throwing: HubOAuthError.authorization(reason: "access_denied")) }
                    else { cont.resume(throwing: HubOAuthError.temporary) }
                }
                s.presentationContextProvider = self
                s.prefersEphemeralWebBrowserSession = false
                self.session = s
                if !s.start() { cont.resume(throwing: HubOAuthError.temporary) }
            }
        }
    }

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { anchor() }
}
#endif
