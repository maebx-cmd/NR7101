// Prüft RouterClient gegen die Router-Attrappe: falsches Passwort, dann Neustart.
import Foundation

let z = Zugang(adresse: "https://127.0.0.1:9443", benutzer: "admin", passwort: "test-passwort")
var falsch = z
falsch.passwort = "falsch"
do {
    try await RouterClient(falsch).anmelden()
    print("FEHLER: falsches Passwort wurde angenommen"); exit(1)
} catch { print("falsches Passwort ->", error.localizedDescription) }
do {
    try await RouterClient(z).neustarten()
    print("Neustart ausgelöst")
} catch { print("FEHLER:", error.localizedDescription); exit(1) }
