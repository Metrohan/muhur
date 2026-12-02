import Foundation

/// Async HTTP client for the Rust `parola-sync` server on evnode (over NetBird).
public enum SyncClientError: Error, LocalizedError {
    case invalidURL
    case unauthorized
    case httpStatus(Int)
    case rollbackDetected(expected: Int64, received: Int64)

    public var errorDescription: String? {
        switch self {
        case .invalidURL: return "Sunucu adresi geçersiz."
        case .unauthorized: return "Yetkisiz erişim (401). Cihaz eşleştirmesini kontrol et."
        case .httpStatus(let code): return "Sunucu hatası (HTTP \(code))."
        case .rollbackDetected(let exp, let got):
            return "Sunucu geri sarma uyarısı (beklenen #\(exp), gelen #\(got))."
        }
    }
}

public final class EvnodeSyncClient: Sendable {
    public let baseURL: String
    public let token: String?

    public init(baseURL: String, token: String? = nil) {
        self.baseURL = baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.token = token
    }

    public func health() async -> Bool {
        guard let url = URL(string: "\(baseURL)/health") else { return false }
        var req = URLRequest(url: url, timeoutInterval: 4)
        req.httpMethod = "GET"
        do {
            let (_, resp) = try await URLSession.shared.data(for: req)
            return (resp as? HTTPURLResponse)?.statusCode == 204
        } catch {
            return false
        }
    }

    public func join(code: String) async throws -> String {
        struct JoinReq: Encodable { let code: String }
        struct JoinResp: Decodable { let token: String }
        let resp: JoinResp = try await post(path: "/v1/join", body: JoinReq(code: code.trimmingCharacters(in: .whitespacesAndNewlines)), auth: false)
        return resp.token
    }

    public func append(record: String, revision: String, envelopeBase64: String) async throws -> Int64 {
        struct AppendReq: Encodable {
            let record: String
            let revision: String
            let envelope: String
        }
        struct AppendResp: Decodable { let seq: Int64 }
        let resp: AppendResp = try await post(
            path: "/v1/append",
            body: AppendReq(record: record, revision: revision, envelope: envelopeBase64),
            auth: true
        )
        return resp.seq
    }

    public func pullAll(into state: inout CachedVaultState) async throws -> Int {
        struct PullReq: Encodable { let after: Int64 }
        var cursor: Int64 = 0
        var totalPulled = 0
        var freshEnvelopes: [String: CachedEnvelope] = [:]

        while true {
            let batch: [CachedEnvelope] = try await post(path: "/v1/pull", body: PullReq(after: cursor), auth: true)
            if batch.isEmpty { break }
            for item in batch {
                cursor = max(cursor, item.seq)
                freshEnvelopes[item.record] = item
                totalPulled += 1
            }
            if batch.count < 16 { break }
        }

        if state.lastSeq > 0 && cursor < state.lastSeq {
            throw SyncClientError.rollbackDetected(expected: state.lastSeq, received: cursor)
        }
        state.lastSeq = max(state.lastSeq, cursor)
        state.envelopes = freshEnvelopes
        return totalPulled
    }

    private func post<Req: Encodable, Resp: Decodable>(path: String, body: Req, auth: Bool) async throws -> Resp {
        guard let url = URL(string: "\(baseURL)\(path)") else { throw SyncClientError.invalidURL }
        var req = URLRequest(url: url, timeoutInterval: 8)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if auth {
            guard let token else { throw SyncClientError.unauthorized }
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try JSONEncoder().encode(body)

        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        if status == 401 { throw SyncClientError.unauthorized }
        guard (200..<300).contains(status) else { throw SyncClientError.httpStatus(status) }
        return try JSONDecoder().decode(Resp.self, from: data)
    }
}
