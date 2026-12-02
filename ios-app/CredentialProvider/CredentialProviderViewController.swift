import AuthenticationServices
import SwiftUI

/// System-wide iOS AutoFill provider (Safari + native iOS apps) protected by Face ID.
/// Runs completely offline from the App Group encrypted cache using CryptoKit AES-256-GCM.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var hostingController: UIHostingController<AutoFillPickerView>?

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = serviceIdentifiers.compactMap { ident -> String? in
            if ident.type == .domain { return ident.identifier }
            return VaultEntry.extractHost(from: ident.identifier)
        }
        presentUnlockAndPick(for: domains)
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        let domain = credentialIdentity.serviceIdentifier.identifier
        presentUnlockAndPick(for: [domain])
    }

    private func presentUnlockAndPick(for domains: [String]) {
        let picker = AutoFillPickerView(
            requestedDomains: domains,
            onSelect: { [weak self] entry in
                let credential = ASPasswordCredential(user: entry.username, password: entry.password)
                self?.extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            },
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
            }
        )
        let host = UIHostingController(rootView: picker)
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
        hostingController = host
    }
}

struct AutoFillPickerView: View {
    let requestedDomains: [String]
    let onSelect: (VaultEntry) -> Void
    let onCancel: () -> Void

    @State private var entries: [VaultEntry] = []
    @State private var unlocked = false
    @State private var errorMsg = ""
    @State private var query = ""

    private var displayed: [VaultEntry] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = entries.filter { entry in
            if !q.isEmpty {
                return entry.title.lowercased().contains(q)
                    || entry.username.lowercased().contains(q)
                    || entry.url.lowercased().contains(q)
            }
            if requestedDomains.isEmpty { return true }
            return requestedDomains.contains { entry.matchesDomain($0) }
        }
        return base
    }

    var body: some View {
        NavigationStack {
            Group {
                if !unlocked {
                    VStack(spacing: 16) {
                        Image(systemName: "faceid")
                            .font(.system(size: 46))
                            .foregroundStyle(Color(red: 0.204, green: 0.827, blue: 0.600))
                        Text("Face ID ile doğrula").font(.headline)
                        if !errorMsg.isEmpty {
                            Text(errorMsg).font(.caption).foregroundStyle(.red).multilineTextAlignment(.center)
                        }
                        Button("Face ID ile aç") { unlock() }
                            .buttonStyle(.borderedProminent)
                    }
                    .padding()
                } else if displayed.isEmpty {
                    ContentUnavailableView(
                        "Eşleşen hesap yok",
                        systemImage: "key.slash",
                        description: Text("Tüm kasada aramak için üstteki arama çubuğunu kullan.")
                    )
                } else {
                    List(displayed) { entry in
                        Button {
                            onSelect(entry)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.title).font(.headline).foregroundStyle(.primary)
                                Text(entry.username.isEmpty ? entry.url : entry.username)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .searchable(text: $query, prompt: "Kasada ara…")
            .navigationTitle("Mühür")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Vazgeç", action: onCancel)
                }
            }
        }
        .preferredColorScheme(.dark)
        .onAppear { unlock() }
    }

    private func unlock() {
        errorMsg = ""
        do {
            let key = try KeychainStore.loadBiometricVaultKey(prompt: "Otomatik doldurma için Face ID")
            let state = VaultCache.load()
            entries = VaultCache.decryptEntries(state: state, keyData: key)
            unlocked = true
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}
