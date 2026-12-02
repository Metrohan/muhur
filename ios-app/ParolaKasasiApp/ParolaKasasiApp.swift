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

    func updateAndPushEntry(
        original: VaultEntry,
        title: String,
        username: String,
        url: String,
        password: String,
        notes: String
    ) async throws {
        guard let key = activeKeyData else { throw KeychainError.notFound }
        guard let token = KeychainStore.loadDeviceToken(), !cache.vaultId.isEmpty else {
            throw SyncClientError.unauthorized
        }
        let cleanTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanTitle.isEmpty, !password.isEmpty else {
            throw RecordV1Error.invalidIdentity
        }
        let recId = original.recordId ?? RecordV1.recordId(for: original)
        let updatedEntry = VaultEntry(
            title: cleanTitle,
            group: original.group,
            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
            url: url.trimmingCharacters(in: .whitespacesAndNewlines),
            password: password,
            notes: notes.trimmingCharacters(in: .whitespacesAndNewlines),
            uuid: original.uuid,
            recordId: recId
        )
        let payload = try RecordV1.encodeEntry(updatedEntry)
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
        statusMessage = "“\(cleanTitle)” güncellendi (seq #\(seq))"
    }

    func deleteAndPushEntry(_ entry: VaultEntry) async throws {
        guard let key = activeKeyData else { throw KeychainError.notFound }
        guard let token = KeychainStore.loadDeviceToken(), !cache.vaultId.isEmpty else {
            throw SyncClientError.unauthorized
        }
        let recId = entry.recordId ?? RecordV1.recordId(for: entry)
        let tombstone = VaultEntry(
            title: "",
            group: "",
            username: "",
            url: "",
            password: "",
            notes: "",
            uuid: entry.uuid,
            deleted: true,
            recordId: recId
        )
        let payload = try RecordV1.encodeEntry(tombstone)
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
        statusMessage = "“\(entry.title)” silindi ve evnode'a işlendi (seq #\(seq))"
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
                    EntryDetailView(entry: entry, model: model)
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
    @State private var totpInput = ""
    @State private var notes = ""
    @State private var errorMsg = ""
    @State private var busy = false
    @State private var showTotpScanner = false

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

                Section("2FA (TOTP Doğrulama Kodu)") {
                    HStack {
                        TextField("Gizli anahtar veya otpauth://", text: $totpInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button {
                            showTotpScanner = true
                        } label: {
                            Image(systemName: "qrcode.viewfinder")
                        }
                        .accessibilityLabel("2FA QR Kod Tara")
                    }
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
                                guard let mergedNotes = TOTPGenerator.mergeIntoNotes(
                                    notes,
                                    totpRaw: totpInput,
                                    title: title,
                                    username: username
                                ) else {
                                    errorMsg = "Geçersiz 2FA gizli anahtarı (Base32 veya otpauth://totp/... olmalı)."
                                    busy = false
                                    return
                                }
                                try await model.addAndPushEntry(
                                    title: title,
                                    username: username,
                                    url: url == "https://" ? "" : url,
                                    password: password,
                                    notes: mergedNotes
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
            .sheet(isPresented: $showTotpScanner) {
                QRScannerSheet(
                    expectedPrefix: "otpauth://totp/",
                    hintText: "Sitenin 2FA QR kodunu çerçeveye tut"
                ) { uri in
                    totpInput = uri
                }
            }
        }
    }
}

struct EntryDetailView: View {
    let entry: VaultEntry
    @ObservedObject var model: VaultViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var reveal = false
    @State private var showEdit = false
    @State private var showDeleteConfirm = false
    @State private var deleting = false

    private var liveEntry: VaultEntry {
        model.entries.first(where: { $0.id == entry.id }) ?? entry
    }

    var body: some View {
        let current = liveEntry
        Form {
            Section("Giriş bilgileri") {
                LabeledContent("Kullanıcı adı", value: current.username.isEmpty ? "—" : current.username)
                    .onTapGesture { if !current.username.isEmpty { model.copySecret(current.username) } }
                HStack {
                    Text("Parola")
                    Spacer()
                    Text(reveal ? current.password : String(repeating: "•", count: 12))
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Button {
                        reveal.toggle()
                    } label: {
                        Image(systemName: reveal ? "eye.slash" : "eye")
                    }
                }
                LabeledContent("Site", value: current.url.isEmpty ? "—" : current.url)
            }

            if TOTPGenerator.extractURI(from: current.notes) != nil {
                Section("Doğrulama kodu (2FA)") {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        if let totp = TOTPGenerator.codeForNotes(current.notes, date: context.date) {
                            HStack {
                                Text(totp.formatted)
                                    .font(.system(.title2, design: .monospaced).bold())
                                    .foregroundStyle(Color(red: 0.204, green: 0.827, blue: 0.600))
                                Spacer()
                                Text("\(totp.remaining) sn")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(totp.remaining <= 5 ? .orange : .secondary)
                                Button {
                                    model.copySecret(totp.code)
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                            }
                            .contentShape(Rectangle())
                            .onTapGesture { model.copySecret(totp.code) }
                        }
                    }
                }
            }

            Section {
                Button {
                    model.copySecret(current.password)
                } label: {
                    Label("Parolayı kopyala (20 sn)", systemImage: "doc.on.doc")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }

            if !current.notes.isEmpty {
                Section("Notlar") {
                    Text(current.notes)
                }
            }

            Section {
                Button(role: .destructive) {
                    showDeleteConfirm = true
                } label: {
                    Label(deleting ? "Siliniyor…" : "Kaydı sil", systemImage: "trash")
                        .frame(maxWidth: .infinity)
                }
                .disabled(deleting)
            }
        }
        .navigationTitle(current.title)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Düzenle") { showEdit = true }
            }
        }
        .sheet(isPresented: $showEdit) {
            EditEntryView(entry: current, model: model)
        }
        .confirmationDialog(
            "“\(current.title)” silinsin mi?",
            isPresented: $showDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button("Sil ve evnode'a işle", role: .destructive) {
                deleting = true
                Task {
                    do {
                        try await model.deleteAndPushEntry(current)
                        dismiss()
                    } catch {
                        model.statusMessage = error.localizedDescription
                    }
                    deleting = false
                }
            }
            Button("Vazgeç", role: .cancel) {}
        }
    }
}

struct EditEntryView: View {
    let entry: VaultEntry
    @ObservedObject var model: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var title: String
    @State private var username: String
    @State private var url: String
    @State private var password: String
    @State private var totpInput: String
    @State private var notes: String
    @State private var errorMsg = ""
    @State private var busy = false
    @State private var showTotpScanner = false

    init(entry: VaultEntry, model: VaultViewModel) {
        self.entry = entry
        self.model = model
        _title = State(initialValue: entry.title)
        _username = State(initialValue: entry.username)
        _url = State(initialValue: entry.url)
        _password = State(initialValue: entry.password)
        _totpInput = State(initialValue: TOTPGenerator.extractURI(from: entry.notes) ?? "")
        _notes = State(initialValue: TOTPGenerator.stripFromNotes(entry.notes))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Kaydı düzenle") {
                    TextField("Başlık", text: $title)
                    TextField("Kullanıcı adı", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Site adresi", text: $url)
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
                    }
                    TextField("Notlar", text: $notes, axis: .vertical)
                        .lineLimit(2...5)
                }

                Section("2FA (TOTP Doğrulama Kodu)") {
                    HStack {
                        TextField("Gizli anahtar veya otpauth://", text: $totpInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button {
                            showTotpScanner = true
                        } label: {
                            Image(systemName: "qrcode.viewfinder")
                        }
                        .accessibilityLabel("2FA QR Kod Tara")
                    }
                }

                if !errorMsg.isEmpty {
                    Section {
                        Text(errorMsg).foregroundStyle(.red).font(.caption)
                    }
                }

                Section {
                    Button(busy ? "Güncelleniyor…" : "Değişiklikleri kaydet") {
                        busy = true
                        errorMsg = ""
                        Task {
                            do {
                                guard let mergedNotes = TOTPGenerator.mergeIntoNotes(
                                    notes,
                                    totpRaw: totpInput,
                                    title: title,
                                    username: username
                                ) else {
                                    errorMsg = "Geçersiz 2FA gizli anahtarı (Base32 veya otpauth://totp/... olmalı)."
                                    busy = false
                                    return
                                }
                                try await model.updateAndPushEntry(
                                    original: entry,
                                    title: title,
                                    username: username,
                                    url: url,
                                    password: password,
                                    notes: mergedNotes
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
            .navigationTitle("Düzenle")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Vazgeç") { dismiss() }
                }
            }
            .sheet(isPresented: $showTotpScanner) {
                QRScannerSheet(
                    expectedPrefix: "otpauth://totp/",
                    hintText: "Sitenin 2FA QR kodunu çerçeveye tut"
                ) { uri in
                    totpInput = uri
                }
            }
        }
    }
}

struct PairingSetupView: View {
    @ObservedObject var model: VaultViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var serverURL = "https://muhur-sync.example.workers.dev"
    @State private var pairingCode = ""
    @State private var vaultId = ""
    @State private var syncKeyHex = ""
    @State private var errorMsg = ""
    @State private var busy = false
    @State private var showScanner = false

    private func applyPairingURI(_ raw: String) {
        guard let comps = URLComponents(string: raw),
              comps.scheme == "muhur",
              comps.host == "pair",
              let items = comps.queryItems
        else {
            errorMsg = "Geçersiz Mühür QR kodu."
            return
        }
        let dict = Dictionary(uniqueKeysWithValues: items.compactMap { item in
            item.value.map { (item.name, $0) }
        })
        if let u = dict["url"], !u.isEmpty { serverURL = u }
        if let c = dict["code"], !c.isEmpty { pairingCode = c }
        if let v = dict["vid"], !v.isEmpty { vaultId = v }
        if let k = dict["key"], !k.isEmpty { syncKeyHex = k }
        errorMsg = ""
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button {
                        showScanner = true
                    } label: {
                        Label("Masaüstünden QR Kod Tara", systemImage: "qrcode.viewfinder")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                }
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
            .sheet(isPresented: $showScanner) {
                QRScannerSheet { uri in
                    applyPairingURI(uri)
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
