import SwiftUI

@main
struct NR7101App: App {
    var body: some Scene {
        WindowGroup { HauptView() }
    }
}

struct HauptView: View {
    @StateObject private var ablauf = Ablauf()
    @State private var zugang = Speicher.laden()
    @State private var einstellungen = false
    @State private var nachfrage = false
    @Environment(\.scenePhase) private var szene

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                VStack(spacing: 0) {
                    zeile("Router", ablauf.routerDa, "Erreichbar", "Nicht erreichbar")
                    Divider().padding(.leading, 16)
                    zeile("Internet", ablauf.netzDa, "Verbunden", "Getrennt")
                }
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))

                Spacer()
                meldung
                Spacer()

                Button {
                    nachfrage = true
                } label: {
                    Text("Neu starten").font(.title3.bold()).frame(maxWidth: .infinity).padding(.vertical, 12)
                }
                .buttonStyle(.borderedProminent)
                .disabled(ablauf.laeuft || zugang == nil)
                .confirmationDialog("Das Internet ist danach einige Minuten weg.",
                                    isPresented: $nachfrage, titleVisibility: .visible) {
                    Button("Router neu starten", role: .destructive) {
                        guard let zugang else { return }
                        Task { await ablauf.neustarten(zugang) }
                    }
                    Button("Abbrechen", role: .cancel) {}
                }
            }
            .padding(20)
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(.systemGroupedBackground))
            .navigationTitle("NR7101")
            .toolbar {
                Button("Zugang", systemImage: "gearshape") { einstellungen = true }
                    .disabled(ablauf.laeuft)
            }
        }
        .sheet(isPresented: $einstellungen) {
            ZugangView(zugang: zugang ?? Zugang()) { zugang = $0 }
                .interactiveDismissDisabled(zugang == nil)
        }
        .onAppear { if zugang == nil { einstellungen = true } }
        // Bildschirm anlassen, solange der Neustart beobachtet wird
        .onChange(of: ablauf.laeuft) { _, an in UIApplication.shared.isIdleTimerDisabled = an }
        .task(id: Beobachtung(aktiv: szene == .active, zugang: zugang)) {
            while szene == .active, let zugang, !Task.isCancelled {
                await ablauf.statusHolen(zugang)
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }

    private struct Beobachtung: Equatable {
        let aktiv: Bool
        let zugang: Zugang?
    }

    @ViewBuilder private var meldung: some View {
        switch ablauf.phase {
        case .bereit: EmptyView()
        case .fertig(let t): Text(t).font(.title3).foregroundStyle(.green).multilineTextAlignment(.center)
        case .fehler(let t): Text(t).font(.title3).foregroundStyle(.red).multilineTextAlignment(.center)
        case .anmelden: fortschritt("Anmelden am Router")
        case .wartenAus: fortschritt("Router fährt herunter")
        case .wartenAn: fortschritt("Router startet")
        case .wartenInternet: fortschritt("Warten auf Internet")
        }
    }

    private func fortschritt(_ text: String) -> some View {
        VStack(spacing: 8) {
            Text(ablauf.beginn, style: .timer)
                .font(.system(size: 52, weight: .semibold)).monospacedDigit()
                .multilineTextAlignment(.center)
            Text(text).font(.title3).foregroundStyle(.secondary)
        }
    }

    private func zeile(_ name: String, _ ok: Bool?, _ ja: String, _ nein: String) -> some View {
        HStack {
            Text(name)
            Spacer()
            Text(ok.map { $0 ? ja : nein } ?? "–")
                .fontWeight(.semibold)
                .foregroundStyle(ok.map { $0 ? Color.green : Color.red } ?? Color.secondary)
        }
        .padding(16)
    }
}

struct ZugangView: View {
    @State var zugang: Zugang
    let gesichert: (Zugang) -> Void
    @State private var fehler = ""
    @State private var testet = false
    @Environment(\.dismiss) private var schliessen

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Adresse", text: $zugang.adresse).keyboardType(.URL)
                    TextField("Benutzer", text: $zugang.benutzer)
                    SecureField("Passwort", text: $zugang.passwort)
                } footer: {
                    Text("Die Daten bleiben auf diesem Gerät. Beim Sichern wird die Anmeldung geprüft, ohne den Router neu zu starten.")
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                if !fehler.isEmpty {
                    Section {
                        Text(fehler).foregroundStyle(.red)
                    } footer: {
                        Text("Das iPhone muss im WLAN hinter dem Router sein, und der Zugriff aufs lokale Netzwerk muss erlaubt sein.")
                    }
                }
            }
            .disabled(testet)
            .navigationTitle("Zugang")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    if testet {
                        ProgressView()
                    } else {
                        Button("Sichern") { Task { await pruefen() } }
                            .disabled(zugang.passwort.isEmpty || zugang.benutzer.isEmpty)
                    }
                }
            }
        }
    }

    private func pruefen() async {
        testet = true
        fehler = ""
        defer { testet = false }
        do {
            let c = try RouterClient(zugang)
            defer { c.schliessen() }
            try await c.anmelden()
            await c.abmelden()
            try Speicher.sichern(zugang)
            gesichert(zugang)
            schliessen()
        } catch {
            fehler = error.localizedDescription
        }
    }
}
