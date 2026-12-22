import Foundation
import Network
import SwiftUI

/// Prüft, ob eine TCP-Verbindung zustande kommt.
func erreichbar(_ host: String, _ port: UInt16, ohneMobilfunk: Bool = false) async -> Bool {
    let p = NWParameters.tcp
    // Sonst meldet das iPhone "Internet da", obwohl es nur über seine eigene SIM geht.
    if ohneMobilfunk { p.prohibitedInterfaceTypes = [.cellular] }
    guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
    let v = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: p)
    let schlange = DispatchQueue(label: "erreichbar")
    return await withCheckedContinuation { weiter in
        var erledigt = false                    // nur auf `schlange` benutzt
        func fertig(_ ok: Bool) {
            guard !erledigt else { return }
            erledigt = true
            v.cancel()
            weiter.resume(returning: ok)
        }
        v.stateUpdateHandler = { zustand in
            switch zustand {
            case .ready: fertig(true)
            case .failed, .cancelled: fertig(false)
            default: break
            }
        }
        v.start(queue: schlange)
        schlange.asyncAfter(deadline: .now() + 2) { fertig(false) }
    }
}

func internetDa() async -> Bool {
    if await erreichbar("1.1.1.1", 443, ohneMobilfunk: true) { return true }
    return await erreichbar("9.9.9.9", 443, ohneMobilfunk: true)
}

@MainActor
final class Ablauf: ObservableObject {
    enum Phase: Equatable {
        case bereit, anmelden, wartenAus, wartenAn, wartenInternet
        case fertig(String), fehler(String)
    }

    @Published private(set) var phase = Phase.bereit
    @Published private(set) var routerDa: Bool?
    @Published private(set) var netzDa: Bool?
    @Published private(set) var beginn = Date()

    var laeuft: Bool {
        switch phase {
        case .anmelden, .wartenAus, .wartenAn, .wartenInternet: return true
        default: return false
        }
    }

    func statusHolen(_ z: Zugang) async {
        guard !laeuft, let (host, port) = ziel(z) else { return }
        async let r = erreichbar(host, port)
        async let n = internetDa()
        let (router, netz) = await (r, n)
        guard !laeuft else { return }
        (routerDa, netzDa) = (router, netz)
    }

    func neustarten(_ z: Zugang) async {
        guard !laeuft else { return }
        beginn = Date()
        phase = .anmelden
        do {
            guard let (host, port) = ziel(z) else { throw RouterFehler("Die Router-Adresse ist ungültig") }
            let client = try RouterClient(z)
            defer { client.schliessen() }
            try await client.neustarten()

            phase = .wartenAus
            switch await warte(120, { await !erreichbar(host, port) }) {
            case .ja: break
            case .nein: throw RouterFehler("Befehl angenommen, aber der Router ist nie offline gegangen")
            case .pausiert:
                // Die App war im Hintergrund und kann das Herunterfahren verpasst haben.
                break
            }
            routerDa = false
            netzDa = nil
            phase = .wartenAn
            guard await warte(600, { await erreichbar(host, port) }) == .ja else {
                throw RouterFehler("Der Router ist nach 10 Minuten noch nicht zurück")
            }
            routerDa = true
            phase = .wartenInternet
            let netz = await warte(180, { await internetDa() }) == .ja
            netzDa = netz
            guard netz else { throw RouterFehler("Der Router ist wieder da, aber noch kein Internet") }
            let s = Int(Date().timeIntervalSince(beginn))
            phase = .fertig(String(format: "Wieder online nach %d:%02d Minuten", s / 60, s % 60))
        } catch {
            phase = .fehler(error.localizedDescription)
        }
    }

    private enum Ergebnis { case ja, nein, pausiert }

    /// Zählt nur die Zeit, in der die App wirklich lief.
    private func warte(_ sekunden: Double, _ bedingung: () async -> Bool) async -> Ergebnis {
        var gelaufen = 0.0
        while gelaufen < sekunden {
            let start = Date()
            if await bedingung() { return .ja }
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            let dauer = Date().timeIntervalSince(start)
            if dauer > 10, phase == .wartenAus { return .pausiert }
            gelaufen += min(dauer, 10)
        }
        return .nein
    }

    private func ziel(_ z: Zugang) -> (String, UInt16)? {
        guard let u = z.url, let h = u.host else { return nil }
        return (h, UInt16(exactly: u.port ?? (u.scheme == "http" ? 80 : 443)) ?? 443)
    }
}
