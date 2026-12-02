import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import LoveConnectHub

/// 通信の偽物。呼ばれた道筋と本文を覚え、決めた応答を返す
final class ScriptedTransport: HubTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var calls: [(path: String, body: String)] = []
    private let handler: @Sendable (String, String) async throws -> (Int, String)
    init(_ handler: @escaping @Sendable (String, String) async throws -> (Int, String)) { self.handler = handler }
    var log: [(path: String, body: String)] { lock.lock(); defer { lock.unlock() }; return calls }
    private func record(_ path: String, _ body: String) { lock.lock(); calls.append((path, body)); lock.unlock() }
    func post(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let path = request.url!.path
        let body = String(data: request.httpBody ?? Data(), encoding: .utf8) ?? ""
        record(path, body)
        let (status, text) = try await handler(path, body)
        return (Data(text.utf8), HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }
}

/// 時計（動かせる）
final class OAuthTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var t = Date(timeIntervalSince1970: 1_800_000_000)
    var now: Date { lock.lock(); defer { lock.unlock() }; return t }
    func advance(_ s: TimeInterval) { lock.lock(); t = t.addingTimeInterval(s); lock.unlock() }
}

/// 保存の偽物（set を失敗させられる）
actor FlakyStorage: HubTokenStorage {
    private var value: HubStoredTokens?
    var failSet = false
    func setFail(_ v: Bool) { failSet = v }
    func get() async throws -> HubStoredTokens? { value }
    func set(_ tokens: HubStoredTokens) async throws {
        if failSet { throw NSError(domain: "storage", code: 1) }
        value = tokens
    }
    func clear() async throws { value = nil }
}

private let issuer = URL(string: "https://account.example")!
private let redirect = "com.example.heavyworker:/cb"

private func tokenJson(_ at: String = "AT", _ rt: String = "RT", exp: Int = 3600) -> String {
    #"{"access_token":"\#(at)","token_type":"Bearer","expires_in":\#(exp),"refresh_token":"\#(rt)"}"#
}

final class OAuthClientTests: XCTestCase {
    private func make(_ transport: ScriptedTransport, storage: HubTokenStorage = HubMemoryTokenStorage(), clock: OAuthTestClock = OAuthTestClock()) throws -> HubOAuthClient {
        try HubOAuthClient(issuer: issuer, clientId: "heavyworker-ios", redirectUri: redirect, storage: storage, transport: transport, now: { clock.now })
    }

    private func callback(_ pending: HubPendingAuthorization, _ over: [String: String?] = [:]) -> URL {
        var q: [String: String?] = ["code": "CODE", "state": pending.state, "iss": issuer.absoluteString]
        for (k, v) in over { q[k] = v }
        var c = URLComponents(string: redirect)!
        c.queryItems = q.compactMap { k, v in v.map { URLQueryItem(name: k, value: $0) } }
        return c.url!
    }

    func testPkceChallengeMatchesRfc7636Example() throws {
        #if canImport(CryptoKit)
        XCTAssertEqual(try HubOAuthClient.challenge(of: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        #endif
    }

    func testStartAuthorizationBuildsS256UrlWithFreshVerifierAndState() async throws {
        let c = try make(ScriptedTransport { _, _ in (500, "") })
        let p = try await c.startAuthorization()
        let q = Dictionary(uniqueKeysWithValues: URLComponents(url: p.url, resolvingAgainstBaseURL: false)!.queryItems!.map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(p.url.path, "/app/authorize")
        XCTAssertEqual(q["response_type"], "code")
        XCTAssertEqual(q["code_challenge_method"], "S256")
        XCTAssertEqual(q["client_id"], "heavyworker-ios")
        XCTAssertEqual(q["redirect_uri"], redirect)
        XCTAssertEqual(q["state"], p.state)
        XCTAssertEqual(p.verifier.count, 43)
        XCTAssertFalse(p.url.absoluteString.contains(p.verifier), "verifier は URL に入れない")
        #if canImport(CryptoKit)
        XCTAssertEqual(q["code_challenge"], try HubOAuthClient.challenge(of: p.verifier))
        #endif
        let p2 = try await c.startAuthorization(forceLogin: true)
        XCTAssertNotEqual(p.verifier, p2.verifier)
        XCTAssertNotEqual(p.state, p2.state)
        XCTAssertTrue(p2.url.absoluteString.contains("prompt=login"))
    }

    func testFinishAuthorizationExchangesCodeAndSaves() async throws {
        let storage = HubMemoryTokenStorage()
        let t = ScriptedTransport { path, _ in path == "/app/token" ? (200, tokenJson()) : (404, "") }
        let clock = OAuthTestClock()
        let c = try make(t, storage: storage, clock: clock)
        let p = try await c.startAuthorization()
        try await c.finishAuthorization(p, callbackUrl: callback(p))
        let saved = try await storage.get()
        XCTAssertEqual(saved, HubStoredTokens(accessToken: "AT", refreshToken: "RT", expiresAt: clock.now.addingTimeInterval(3600)))
        let body = t.log[0].body
        XCTAssertTrue(body.contains("grant_type=authorization_code") && body.contains("code=CODE") && body.contains("code_verifier=\(p.verifier)"))
        XCTAssertTrue(body.contains("redirect_uri=com.example.heavyworker%3A%2Fcb"))
        let at = try await c.accessToken()
        XCTAssertEqual(at, "AT")
    }

    func testMismatchedOrBrokenCallbackNeverReachesNetwork() async throws {
        let t = ScriptedTransport { _, _ in (200, tokenJson()) }
        let storage = HubMemoryTokenStorage()
        let c = try make(t, storage: storage)
        let p = try await c.startAuthorization()
        func reason(_ url: URL) async -> String {
            do { try await c.finishAuthorization(p, callbackUrl: url); return "ok" }
            catch HubOAuthError.authorization(let r) { return r }
            catch { return "other" }
        }
        let r1 = await reason(callback(p, ["state": "other"]))
        let r2 = await reason(callback(p, ["state": nil]))
        let r3 = await reason(callback(p, ["iss": "https://evil.example"]))
        let r4 = await reason(callback(p, ["iss": nil]))
        let r5 = await reason(callback(p, ["code": nil]))
        let r6 = await reason(callback(p, ["code": nil, "error": "access_denied"]))
        let r7 = await reason(URL(string: "com.example.heavyworker:/cb")!)
        XCTAssertEqual([r1, r2, r3, r4, r5, r6, r7], ["state_mismatch", "state_mismatch", "iss_mismatch", "iss_mismatch", "no_code", "access_denied", "invalid_callback"])
        XCTAssertEqual(t.log.count, 0)
        let stored = try await storage.get()
        XCTAssertNil(stored)
    }

    private func signedIn(_ t: ScriptedTransport, storage: HubTokenStorage, clock: OAuthTestClock) async throws -> HubOAuthClient {
        let c = try make(t, storage: storage, clock: clock)
        let p = try await c.startAuthorization()
        try await c.finishAuthorization(p, callbackUrl: callback(p))
        return c
    }

    func testRefreshesFromSixtySecondsBeforeExpiryAndSavesRotatedValue() async throws {
        let n = Counter()
        let t = ScriptedTransport { _, body in
            let i = await n.next()
            return (200, tokenJson("AT\(i)", "RT\(i)"))
        }
        let storage = HubMemoryTokenStorage()
        let clock = OAuthTestClock()
        let c = try await signedIn(t, storage: storage, clock: clock)
        clock.advance(3600 - 61)
        let a = try await c.accessToken()
        XCTAssertEqual(a, "AT1", "まだ 60 秒より前")
        XCTAssertEqual(t.log.count, 1)
        clock.advance(2)
        let b = try await c.accessToken()
        XCTAssertEqual(b, "AT2")
        let saved = try await storage.get()
        XCTAssertEqual(saved?.refreshToken, "RT2")
        XCTAssertTrue(t.log[1].body.contains("grant_type=refresh_token") && t.log[1].body.contains("refresh_token=RT1"))
    }

    func testConcurrentRefreshSendsOnlyOneRequest() async throws {
        let n = Counter()
        let t = ScriptedTransport { _, _ in
            let i = await n.next()
            if i > 1 { try await Task.sleep(nanoseconds: 50_000_000) }
            return (200, tokenJson("AT\(i)", "RT\(i)"))
        }
        let clock = OAuthTestClock()
        let c = try await signedIn(t, storage: HubMemoryTokenStorage(), clock: clock)
        clock.advance(3600)
        let all = try await withThrowingTaskGroup(of: String.self) { g -> [String] in
            for _ in 0..<8 { g.addTask { try await c.accessToken() } }
            var out: [String] = []
            for try await v in g { out.append(v) }
            return out
        }
        XCTAssertEqual(t.log.count, 2, "交換 1 回 ＋ 更新 1 回")
        XCTAssertEqual(Set(all).count, 1)
    }

    func testNewTokenIsSavedBeforeUse() async throws {
        let n = Counter()
        let t = ScriptedTransport { _, _ in let i = await n.next(); return (200, tokenJson("AT\(i)", "RT\(i)")) }
        let storage = FlakyStorage()
        let clock = OAuthTestClock()
        let c = try await signedIn(t, storage: storage, clock: clock)
        let before = try await storage.get()
        clock.advance(3600)
        await storage.setFail(true)
        do { _ = try await c.accessToken(); XCTFail("保存に失敗したのにアクセストークンを返した") } catch {}
        let after = try await storage.get()
        XCTAssertEqual(after, before, "保存が失敗した間、古い値はそのまま")
    }

    func testInvalidGrantClearsStorageAndRequiresReauth() async throws {
        let n = Counter()
        let t = ScriptedTransport { _, _ in
            let i = await n.next()
            return i == 1 ? (200, tokenJson()) : (400, #"{"error":"invalid_grant"}"#)
        }
        let storage = HubMemoryTokenStorage()
        let clock = OAuthTestClock()
        let c = try await signedIn(t, storage: storage, clock: clock)
        clock.advance(3600)
        do { _ = try await c.accessToken(); XCTFail() } catch { XCTAssertEqual(error as? HubOAuthError, .reauthRequired) }
        let s = try await storage.get()
        XCTAssertNil(s)
        do { _ = try await c.accessToken(); XCTFail() } catch { XCTAssertEqual(error as? HubOAuthError, .reauthRequired) }
    }

    func testNetworkFailuresKeepStoredTokens() async throws {
        let n = Counter()
        let modes = ModeBox()
        let t = ScriptedTransport { _, _ in
            let i = await n.next()
            if i == 1 { return (200, tokenJson()) }
            switch await modes.value {
            case 0: throw URLError(.notConnectedToInternet)
            case 1: return (503, "{}")
            case 2: return (502, "<html>")
            default: return (200, #"{"access_token":"x"}"#)
            }
        }
        let storage = HubMemoryTokenStorage()
        let clock = OAuthTestClock()
        let c = try await signedIn(t, storage: storage, clock: clock)
        let kept = try await storage.get()
        clock.advance(3600)
        for m in 0..<4 {
            await modes.set(m)
            do { _ = try await c.accessToken(); XCTFail("mode \(m)") } catch { XCTAssertEqual(error as? HubOAuthError, .temporary, "mode \(m)") }
            let now = try await storage.get()
            XCTAssertEqual(now, kept, "消えていない（mode \(m)）")
        }
    }

    func testSignOutRevokesThenClears_evenWhenOffline() async throws {
        let n = Counter()
        let t = ScriptedTransport { path, _ in
            let i = await n.next()
            if path == "/app/revoke" { return (200, "{}") }
            return (200, tokenJson("AT\(i)", "RT\(i)"))
        }
        let storage = HubMemoryTokenStorage()
        let c = try await signedIn(t, storage: storage, clock: OAuthTestClock())
        await c.signOut()
        XCTAssertEqual(t.log.last?.path, "/app/revoke")
        XCTAssertTrue(t.log.last!.body.contains("token=RT1") && t.log.last!.body.contains("client_id=heavyworker-ios"))
        let s = try await storage.get()
        XCTAssertNil(s)
        // 呼べないとき
        let off = ScriptedTransport { path, _ in if path == "/app/token" { return (200, tokenJson()) }; throw URLError(.notConnectedToInternet) }
        let st2 = HubMemoryTokenStorage()
        let c2 = try await signedIn(off, storage: st2, clock: OAuthTestClock())
        await c2.signOut()
        let s2 = try await st2.get()
        XCTAssertNil(s2, "手元のトークンは必ず消す")
    }

    func testNoStoredTokensMeansReauth() async throws {
        let c = try make(ScriptedTransport { _, _ in (500, "") })
        do { _ = try await c.accessToken(); XCTFail() } catch { XCTAssertEqual(error as? HubOAuthError, .reauthRequired) }
    }

    func testIssuerMustBeHttpsExceptLocalhost() throws {
        func mk(_ s: String) throws { _ = try HubOAuthClient(issuer: URL(string: s)!, clientId: "c", redirectUri: redirect, storage: HubMemoryTokenStorage()) }
        XCTAssertNoThrow(try mk("https://account.example"))
        XCTAssertNoThrow(try mk("http://localhost:8787"))
        XCTAssertNoThrow(try mk("http://127.0.0.1:8787"))
        for bad in ["http://account.example", "https://account.example/path", "ftp://x.example", "https://u:p@account.example", "https://account.example?x=1"] {
            XCTAssertThrowsError(try mk(bad), bad)
        }
    }

    func testTokenValuesAreNotInErrors() async throws {
        let n = Counter()
        let t = ScriptedTransport { _, _ in let i = await n.next(); return i == 1 ? (200, tokenJson("SECRET_AT", "SECRET_RT")) : (400, #"{"error":"invalid_grant"}"#) }
        let clock = OAuthTestClock()
        let c = try await signedIn(t, storage: HubMemoryTokenStorage(), clock: clock)
        clock.advance(3600)
        do { _ = try await c.accessToken() } catch {
            let s = "\(error) \(String(reflecting: error))"
            XCTAssertFalse(s.contains("SECRET"))
        }
    }
}

actor Counter {
    private var i = 0
    func next() -> Int { i += 1; return i }
}
actor ModeBox {
    var value = 0
    func set(_ v: Int) { value = v }
}

/// 相互の確認：本物の出す側（TypeScript の createAppTokenServer。swift/Interop/oauth-server.ts）と話す。LCH_OAUTH_INTEROP_URL があるときだけ動く
final class OAuthInteropTests: XCTestCase {
    /// 認可の画面（システムのブラウザの代わり）：出す側に直接 GET して、戻り先への転送を読む
    private struct DirectBrowser: HubAuthorizationBrowser {
        func open(_ url: URL, callbackScheme: String) async throws -> URL {
            final class NoFollow: NSObject, URLSessionTaskDelegate {
                func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
            }
            let session = URLSession(configuration: .ephemeral, delegate: NoFollow(), delegateQueue: nil)
            let (_, res) = try await session.data(from: url)
            guard let http = res as? HTTPURLResponse, let loc = http.value(forHTTPHeaderField: "location"), let back = URL(string: loc) else { throw HubOAuthError.temporary }
            return back
        }
    }

    func testTalksToTypeScriptAppTokenServer() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let u = env["LCH_OAUTH_INTEROP_URL"], let issuer = URL(string: u) else { throw XCTSkip("相互の確認の出す側がありません") }
        let storage = HubMemoryTokenStorage()
        let clock = OAuthTestClock()
        let real = Date()
        // 出す側は本物の時計で動いているので、クライアントも本物の時計に合わせる（期限の取り直しは時計を進めて確かめる）
        let c = try HubOAuthClient(issuer: issuer, clientId: "swift-app", redirectUri: "com.example.swiftapp:/cb", storage: storage, now: { real.addingTimeInterval(clock.now.timeIntervalSince(Date(timeIntervalSince1970: 1_800_000_000))) })
        try await c.signIn(browser: DirectBrowser())
        let first = try await storage.get()!
        XCTAssertEqual(first.accessToken.split(separator: ".").count, 3, "アクセストークンは JWT")
        XCTAssertEqual(first.refreshToken.count, 43)
        let again = try await c.accessToken()
        XCTAssertEqual(again, first.accessToken)
        // 期限の近くまで進めると、本物の出す側で入れ替わる
        clock.advance(3600)
        let second = try await c.accessToken()
        XCTAssertNotEqual(second, first.accessToken)
        let saved = try await storage.get()!
        XCTAssertNotEqual(saved.refreshToken, first.refreshToken)
        // 古いリフレッシュを直接使うと再利用として失効する → 新しいものもログインからやり直し
        var req = URLRequest(url: issuer.appendingPathComponent("app/token"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "content-type")
        req.httpBody = Data("grant_type=refresh_token&client_id=swift-app&refresh_token=\(first.refreshToken)".utf8)
        let (_, reuse) = try await URLSessionTransport().post(req)
        XCTAssertEqual(reuse.statusCode, 400)
        clock.advance(3600)
        do { _ = try await c.accessToken(); XCTFail("失効したのに取り直せた") } catch { XCTAssertEqual(error as? HubOAuthError, .reauthRequired) }
        let cleared = try await storage.get()
        XCTAssertNil(cleared)
        // 2 回目のログイン → signOut で失効
        try await c.signIn(browser: DirectBrowser())
        let t2 = try await storage.get()!
        await c.signOut()
        var rq = req
        rq.httpBody = Data("grant_type=refresh_token&client_id=swift-app&refresh_token=\(t2.refreshToken)".utf8)
        let (_, after) = try await URLSessionTransport().post(rq)
        XCTAssertEqual(after.statusCode, 400, "signOut で出す側も失効している")
    }
}
