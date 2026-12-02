import SwiftUI
import UIKit
import UniformTypeIdentifiers

@main
struct ParolaKasasiApp: App {
    @StateObject private var model = VaultViewModel()

    var body: some Scene {
        WindowGroup {
            RootView(model: model)
                .preferredColorScheme(.dark)
                .tint(Color(red: 0.063, green: 0.725, blue: 0.506)) // #10b981 emerald
        }
    }
}

@MainActor
final class VaultViewModel: ObservableObject {
    @Published var isUnlocked = false
    @Published var entries: [VaultEntry] = []
    @Published var cache: CachedVaultState = VaultCache.load()
    @Published var statusMessage: String = ""
    @Published var isSyncing = false

    private var activeKeyData: Data?

    var isPaired: Bool {
        KeychainStore.loadDeviceToken() != nil && !cache.vaultId.isEmpty
    }

    func unlockWithFaceID() {
        statusMessage = ""
        do {
            let key = try KeychainStore.loadBiometricVaultKey(prompt: "Mühür kilidini Face ID ile aç")
            activeKeyData = key
            cache = VaultCache.load()
            entries = VaultCache.decryptEntries(state: cache, keyData: key)
            isUnlocked = true
            Task { await syncNow() }
        } catch {
            statusMessage = error.localizedDescription
        }
    }

    func lock() {
        activeKeyData = nil
        entries = []
        isUnlocked = false
    }

    func syncNow() async {
        guard let token = KeychainStore.loadDeviceToken(), !cache.vaultId.isEmpty else { return }
        isSyncing = true
        defer { isSyncing = false }
        let client = EvnodeSyncClient(baseURL: cache.serverURL, token: token)
        do {
            var updated = cache
            let pulled = try await client.pullAll(into: &updated)
            try VaultCache.save(updated)
            cache = updated
            if let key = activeKeyData {
                entries = VaultCache.decryptEntries(state: updated, keyData: key)
            }
            statusMessage = "evnode senkron · \(pulled) revizyon (seq #\(updated.lastSeq))"
        } catch {
            statusMessage = error.localizedDescription
        }
    }

    func pairAndSetup(serverURL: String, pairingCode: String, vaultId: String, syncKeyHex: String) async throws {
        guard let keyData = Data(hexString: syncKeyHex), keyData.count == 32 else {
            throw RecordV1Error.invalidKeyLength
        }
        let client = EvnodeSyncClient(baseURL: serverURL)
        let deviceToken = try await client.join(code: pairingCode)
        try KeychainStore.saveDeviceToken(deviceToken)
        try KeychainStore.saveBiometricVaultKey(keyData)

        var state = CachedVaultState(
            serverURL: serverURL.trimmingCharacters(in: .whitespacesAndNewlines),
            vaultId: vaultId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            lastSeq: 0,
            envelopes: [:]
        )
        let authed = EvnodeSyncClient(baseURL: state.serverURL, token: deviceToken)
        _ = try await authed.pullAll(into: &state)
        try VaultCache.save(state)
        cache = state
        activeKeyData = keyData
        entries = VaultCache.decryptEntries(state: state, keyData: keyData)
        isUnlocked = true
    }

    func copySecret(_ value: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: value]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(20),
            ]
        )
        statusMessage = "Kopyalandı · 20 sn sonra temizlenecek"
    }

    func addAndPushEntry(title: String, username: String, url: String, password: String, notes: String) async throws {
        guard let key = activeKeyData else {
            throw KeychainError.notFound
        }
        guard let token = KeychainStore.loadDeviceToken(), !cache.vaultId.isEmpty else {
            throw SyncClientError.unauthorized
        }
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTitle.isEmpty, !password.isEmpty else {
            throw RecordV1Error.invalidIdentity
        }
        let newUUID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let entry = VaultEntry(
            title: cleanTitle,
            group: "Passwords",
            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
            url: url.trimmingCharacters(in: .whitespacesAndNewlines),
            password: password,
            notes: notes.trimmingCharacters(in: .whitespacesAndNewlines),
            uuid: newUUID
        )
        let payload = try RecordV1.encodeEntry(entry)
        let recId = RecordV1.recordId(for: entry)
        let revId = RecordV1.sha256Hex32(payload)
        let sealed = try RecordV1.seal(
            keyData: key,
            payload: payload,
            vaultId: cache.vaultId,
            recordId: recId,
            revisionId: revId
        )
        let b64 = sealed.base64EncodedString()
        let client = EvnodeSyncClient(baseURL: cache.serverURL, token: token)
        let seq = try await client.append(record: recId, revision: revId, envelopeBase64: b64)

        var updated = cache
        updated.lastSeq = max(updated.lastSeq, seq)
        updated.envelopes[recId] = CachedEnvelope(seq: seq, record: recId, revision: revId, envelope: b64)
        try VaultCache.save(updated)
        cache = updated
        entries = VaultCache.decryptEntries(state: updated, keyData: key)
        statusMessage = "“\(cleanTitle)” evnode'a şifreli gönderildi (seq #\(seq))"
    }

    func importCSV(from fileURL: URL) async {
        guard let key = activeKeyData else {
            statusMessage = "Önce Face ID ile kasayı aç."
            return
        }
        guard let token = KeychainStore.loadDeviceToken(), !cache.vaultId.isEmpty else {
            statusMessage = "evnode eşleştirmesi bulunamadı."
            return
        }

        let accessed = fileURL.startAccessingSecurityScopedResource()
        defer {
            if accessed { fileURL.stopAccessingSecurityScopedResource() }
        }

        isSyncing = true
        defer { isSyncing = false }

        do {
            let data = try Data(contentsOf: fileURL)
            guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
                statusMessage = "CSV dosyası UTF-8 olarak okunamadı."
                return
            }
            let parsed = try CSVImporter.parse(text: text)

            var existingKeys = Set<String>()
            for e in entries {
                let hostKey = CSVImporter.normalizedHostKey(url: e.url, fallbackTitle: e.title)
                existingKeys.insert("\(hostKey)\u{0}\(e.username.lowercased())\u{0}\(e.password)")
            }

            let client = EvnodeSyncClient(baseURL: cache.serverURL, token: token)
            var updated = cache
            var imported = 0
            var skippedDups = 0

            for row in parsed.rows {
                let hostKey = CSVImporter.normalizedHostKey(url: row.url, fallbackTitle: row.title)
                let credKey = "\(hostKey)\u{0}\(row.username.lowercased())\u{0}\(row.password)"
                if existingKeys.contains(credKey) {
                    skippedDups += 1
                    continue
                }
                existingKeys.insert(credKey)

                let newUUID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
                let entry = VaultEntry(
                    title: row.title,
                    group: "Passwords",
                    username: row.username,
                    url: row.url,
                    password: row.password,
                    notes: row.notes,
                    uuid: newUUID
                )
                let payload = try RecordV1.encodeEntry(entry)
                let recId = RecordV1.recordId(for: entry)
                let revId = RecordV1.sha256Hex32(payload)
                let sealed = try RecordV1.seal(
                    keyData: key,
                    payload: payload,
                    vaultId: updated.vaultId,
                    recordId: recId,
                    revisionId: revId
                )
                let b64 = sealed.base64EncodedString()
                let seq = try await client.append(record: recId, revision: revId, envelopeBase64: b64)
                updated.lastSeq = max(updated.lastSeq, seq)
                updated.envelopes[recId] = CachedEnvelope(seq: seq, record: recId, revision: revId, envelope: b64)
                imported += 1
            }

            try VaultCache.save(updated)
            cache = updated
            entries = VaultCache.decryptEntries(state: updated, keyData: key)
            statusMessage = "\(parsed.sourceFormat): \(imported) eklendi, \(skippedDups) mükerrer atlandı. CSV'yi Dosyalar'dan silmeyi unutma."
        } catch {
            statusMessage = "İçe aktarma hatası: \(error.localizedDescription)"
        }
    }
}

struct RootView: View {
    @ObservedObject var model: VaultViewModel
    @State private var showPairing = false

    var body: some View {
        Group {
            if model.isUnlocked {
                VaultListView(model: model, showPairing: $showPairing)
            } else {
                LockScreenView(model: model, showPairing: $showPairing)
            }
        }
        .sheet(isPresented: $showPairing) {
            PairingSetupView(model: model)
        }
    }
}

struct LockScreenView: View {
    @ObservedObject var model: VaultViewModel
    @Binding var showPairing: Bool

    var body: some View {
        ZStack {
            Color(red: 0.078, green: 0.090, blue: 0.102).ignoresSafeArea()
            VStack(spacing: 18) {
                Image(systemName: model.isPaired ? "faceid" : "lock.shield")
                    .font(.system(size: 52, weight: .light))
                    .foregroundStyle(Color(red: 0.204, green: 0.827, blue: 0.600))

                Text("Mühür")
                    .font(.title.bold())

                Text(model.isPaired ? "Face ID ile kasanı aç" : "evnode cihaz eşleştirmesi yap")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                if model.isPaired {
                    Button("Face ID ile aç") {
                        model.unlockWithFaceID()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }

                Button(model.isPaired ? "Cihazı yeniden eşleştir" : "evnode ile eşleştir") {
                    showPairing = true
                }
                .buttonStyle(.borderless)
                .font(.footnote)

                if !model.statusMessage.isEmpty {
                    Text(model.statusMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
            }
            .padding(32)
        }
        .onAppear {
            if model.isPaired {
                model.unlockWithFaceID()
            }
        }
    }
}

struct VaultListView: View {
    @ObservedObject var model: VaultViewModel
    @Binding var showPairing: Bool
    @State private var query = ""
    @State private var showAdd = false
    @State private var showImporter = false

    private var filtered: [VaultEntry] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return model.entries }
        return model.entries.filter {
            $0.title.lowercased().contains(q)
                || $0.username.lowercased().contains(q)
                || $0.url.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            List(filtered) { entry in
                NavigationLink {
                    EntryDetailView(entry: entry, onCopy: model.copySecret)
                } label: {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(entry.title).font(.headline)
                        Text(entry.username.isEmpty ? entry.url : entry.username)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .searchable(text: $query, prompt: "Başlık, kullanıcı, site ara…")
            .refreshable { await model.syncNow() }
            .navigationTitle("Mühür")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Button {
                            showImporter = true
                        } label: {
                            Label("Apple Passwords / CSV İçe Aktar", systemImage: "square.and.arrow.down")
                        }
                        Button {
                            showPairing = true
                        } label: {
                            Label("evnode Eşleştir", systemImage: "link")
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        showAdd = true
                    } label: {
                        Label("Yeni kayıt", systemImage: "plus")
                    }
                    Button {
                        model.lock()
                    } label: {
                        Label("Kilitle", systemImage: "lock.fill")
                    }
                }
            }
            .safeAreaInset(edge: .bottom) {
                if !model.statusMessage.isEmpty {
                    Text(model.statusMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .frame(maxWidth: .infinity)
                        .background(.ultraThinMaterial)
                }
            }
            .sheet(isPresented: $showAdd) {
                AddEntryView(model: model)
            }
            .fileImporter(
                isPresented: $showImporter,
                allowedContentTypes: [.commaSeparatedText, .plainText],
                allowsMultipleSelection: false
            ) { result in
                if case let .success(urls) = result, let url = urls.first {
                    Task { await model.importCSV(from: url) }
                }
            }
        }
    }
}

struct AddEntryView: View {
    @ObservedObject var model: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var title = ""
    @State private var username = ""
    @State private var url = "https://"
    @State private var password = ""
    @State private var notes = ""
    @State private var errorMsg = ""
    @State private var busy = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Kayıt bilgileri") {
                    TextField("Başlık (ör. GitHub)", text: $title)
                    TextField("Kullanıcı adı / e-posta", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Site adresi (https://…)", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    HStack {
                        SecureField("Parola", text: $password)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button {
                            password = RecordV1.generatePassword(length: 20)
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .accessibilityLabel("Güçlü parola üret")
                    }
                    TextField("Notlar (isteğe bağlı)", text: $notes)
                }

                if !errorMsg.isEmpty {
                    Section {
                        Text(errorMsg).foregroundStyle(.red).font(.caption)
                    }
                }

                Section {
                    Button(busy ? "Şifrelenip gönderiliyor…" : "Kaydet ve evnode'a gönder") {
                        busy = true
                        errorMsg = ""
                        Task {
                            do {
                                try await model.addAndPushEntry(
                                    title: title,
                                    username: username,
                                    url: url == "https://" ? "" : url,
                                    password: password,
                                    notes: notes
                                )
                                dismiss()
                            } catch {
                                errorMsg = error.localizedDescription
                            }
                            busy = false
                        }
                    }
                    .disabled(busy || title.trimmingCharacters(in: .whitespaces).isEmpty || password.isEmpty)
                }
            }
            .navigationTitle("Yeni kayıt")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Vazgeç") { dismiss() }
                }
            }
        }
    }
}

struct EntryDetailView: View {
    let entry: VaultEntry
    let onCopy: (String) -> Void
    @State private var reveal = false

    var body: some View {
        Form {
            Section("Giriş bilgileri") {
                LabeledContent("Kullanıcı adı", value: entry.username.isEmpty ? "—" : entry.username)
                    .onTapGesture { if !entry.username.isEmpty { onCopy(entry.username) } }
                HStack {
                    Text("Parola")
                    Spacer()
                    Text(reveal ? entry.password : String(repeating: "•", count: 12))
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Button {
                        reveal.toggle()
                    } label: {
                        Image(systemName: reveal ? "eye.slash" : "eye")
                    }
                }
                LabeledContent("Site", value: entry.url.isEmpty ? "—" : entry.url)
            }

            Section {
                Button {
                    onCopy(entry.password)
                } label: {
                    Label("Parolayı kopyala (20 sn)", systemImage: "doc.on.doc")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }

            if !entry.notes.isEmpty {
                Section("Notlar") {
                    Text(entry.notes)
                }
            }
        }
        .navigationTitle(entry.title)
    }
}

struct PairingSetupView: View {
    @ObservedObject var model: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var serverURL = "http://100.68.244.159:8732"
    @State private var pairingCode = ""
    @State private var vaultId = ""
    @State private var syncKeyHex = ""
    @State private var errorMsg = ""
    @State private var busy = false

    var body: some View {
        NavigationStack {
            Form {
                Section("evnode Sunucusu (NetBird açık olmalı)") {
                    TextField("Sunucu adresi", text: $serverURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("43 karakter eşleştirme kodu", text: $pairingCode)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section("Kasa Şifreleme Bilgileri") {
                    TextField("vault_id (32 hex)", text: $vaultId)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("32 bayt senkron anahtarı (64 hex)", text: $syncKeyHex)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                if !errorMsg.isEmpty {
                    Section {
                        Text(errorMsg).foregroundStyle(.red).font(.caption)
                    }
                }
                Section {
                    Button(busy ? "Eşleştiriliyor…" : "Eşleştir ve Face ID ile kilitle") {
                        busy = true
                        errorMsg = ""
                        Task {
                            do {
                                try await model.pairAndSetup(
                                    serverURL: serverURL,
                                    pairingCode: pairingCode,
                                    vaultId: vaultId,
                                    syncKeyHex: syncKeyHex
                                )
                                dismiss()
                            } catch {
                                errorMsg = error.localizedDescription
                            }
                            busy = false
                        }
                    }
                    .disabled(busy || pairingCode.isEmpty || vaultId.isEmpty || syncKeyHex.isEmpty)
                }
            }
            .navigationTitle("evnode Eşleştirme")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Kapat") { dismiss() }
                }
            }
        }
    }
}

private extension Data {
    init?(hexString: String) {
        let clean = hexString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count % 2 == 0 else { return nil }
        var data = Data(capacity: clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            guard let byte = UInt8(clean[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        self = data
    }
}
