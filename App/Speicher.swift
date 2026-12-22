import Foundation
import Security

/// Zugangsdaten im Schlüsselbund. In LiveContainer kann der Schlüsselbund
/// gesperrt sein; dann in einer verschlüsselten Datei der App.
enum Speicher {
    private static let suche: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: "com.noahluyten.nr7101",
        kSecAttrAccount: "zugang",
    ]
    private static var datei: URL {
        URL.applicationSupportDirectory.appendingPathComponent("zugang.json")
    }

    static func laden() -> Zugang? {
        var s = suche
        s[kSecReturnData] = true
        var treffer: CFTypeRef?
        var daten: Data?
        if SecItemCopyMatching(s as CFDictionary, &treffer) == errSecSuccess { daten = treffer as? Data }
        if daten == nil { daten = try? Data(contentsOf: datei) }
        return daten.flatMap { try? JSONDecoder().decode(Zugang.self, from: $0) }
    }

    static func sichern(_ z: Zugang) throws {
        let daten = try JSONEncoder().encode(z)
        SecItemDelete(suche as CFDictionary)
        var neu = suche
        neu[kSecValueData] = daten
        neu[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        if SecItemAdd(neu as CFDictionary, nil) == errSecSuccess {
            try? FileManager.default.removeItem(at: datei)
            return
        }
        try FileManager.default.createDirectory(at: datei.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        try daten.write(to: datei, options: [.atomic, .completeFileProtection])
    }
}
