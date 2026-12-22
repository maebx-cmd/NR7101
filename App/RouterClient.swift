import CommonCrypto
import Foundation
import Security

struct RouterFehler: LocalizedError {
    let text: String
    init(_ text: String) { self.text = text }
    var errorDescription: String? { text }
}

struct Zugang: Codable, Equatable {
    var adresse = "https://192.168.1.1"
    var benutzer = "admin"
    var passwort = ""

    /// Ergänzt ein fehlendes https:// und entfernt Schrägstriche am Ende.
    var url: URL? {
        var a = adresse.trimmingCharacters(in: .whitespaces)
        if !a.contains("://") { a = "https://" + a }
        while a.hasSuffix("/") { a.removeLast() }
        guard let u = URL(string: a), let host = u.host, !host.isEmpty,
              u.scheme == "https" || u.scheme == "http" else { return nil }
        return u
    }
}

/// Spricht mit der Weboberfläche des NR7101.
/// Ablauf nach github.com/zulufoxtrot/nr7101 und ha-zyxel.
final class RouterClient: NSObject, URLSessionDelegate {
    private var basis: String
    private let routerHost: String
    private let zugang: Zugang
    private var aesSchluessel: Data?       // nur bei neuer Firmware gesetzt
    private var sitzung = ""
    private var http: URLSession!

    init(_ zugang: Zugang) throws {
        guard let url = zugang.url, let host = url.host else {
            throw RouterFehler("Die Router-Adresse ist ungültig")
        }
        self.zugang = zugang
        basis = url.absoluteString
        routerHost = host
        super.init()
        let k = URLSessionConfiguration.ephemeral
        k.timeoutIntervalForRequest = 15
        k.tlsMinimumSupportedProtocolVersion = .TLSv10   // ältere Firmware
        k.connectionProxyDictionary = [:]
        http = URLSession(configuration: k, delegate: self, delegateQueue: nil)
    }

    /// Muss nach Gebrauch aufgerufen werden, sonst bleibt die Session im Speicher.
    func schliessen() { http.finishTasksAndInvalidate() }

    // Der Router hat ein selbst signiertes Zertifikat. Nur für ihn wird es angenommen.
    func urlSession(_ session: URLSession, didReceive c: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if c.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           c.protectionSpace.host == routerHost, let trust = c.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    // MARK: Ablauf

    func anmelden() async throws {
        do {
            // 1. Sitzung öffnen (Cookie); folgt dabei einer Umleitung http -> https
            let (_, info) = try await ruf("/GetInfoNoLogin")
            if let u = info.url, let s = u.scheme, let h = u.host, h == routerHost {
                basis = "\(s)://\(h)" + (u.port.map { ":\($0)" } ?? "")
            }
            // 2. Neue Firmware liefert einen RSA-Schlüssel, alte nicht
            let (d, r) = try await ruf("/getRSAPublickKey")
            var rsa: String?
            if r.statusCode == 200,
               let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
               let k = j["RSAPublicKey"] as? String, !k.isEmpty, k != "None" {
                rsa = k
            }
            // 3. Anmelden
            var login: [String: Any] = [
                "Input_Account": zugang.benutzer,
                "Input_Passwd": Data(zugang.passwort.utf8).base64EncodedString(),
                "currLang": "en",
                "RememberPassword": 0,
            ]
            if let rsa {
                login = try verschluesseln(login, rsaPEM: rsa)
            } else {
                login["SHA512_password"] = false
            }
            let (a, antwort) = try await ruf("/UserLogin", post: JSONSerialization.data(withJSONObject: login))
            switch antwort.statusCode {
            case 200: break
            case 401, 403: throw RouterFehler("Benutzer oder Passwort falsch")
            default: throw RouterFehler("Anmeldung fehlgeschlagen (HTTP \(antwort.statusCode))")
            }
            let inhalt = try lesen(a)
            if let s = inhalt["sessionkey"] as? String {
                sitzung = s
            } else if let n = inhalt["sessionkey"] as? NSNumber {
                sitzung = n.stringValue
            } else {
                let grund = inhalt["result"] as? String ?? "unbekannte Antwort"
                throw RouterFehler("Anmeldung abgelehnt (\(grund))")
            }
        } catch let e as URLError {
            throw RouterFehler("Router nicht erreichbar: \(e.localizedDescription)")
        }
    }

    func abmelden() async {
        _ = try? await ruf("/cgi-bin/UserLogout?sessionkey=\(sitzung)", kopf: ["CSRFToken": sitzung])
    }

    func neustarten() async throws {
        try await anmelden()
        // Neue Firmware will den Sitzungsschlüssel im Header, alte in der URL.
        let wege: [(String, [String: String])] = [
            ("/cgi-bin/Reboot", ["CSRFToken": sitzung]),
            ("/cgi-bin/Reboot?sessionkey=\(sitzung)", [:]),
        ]
        var fehler = ""
        for (pfad, kopf) in wege {
            do {
                let (d, r) = try await ruf(pfad, post: Data(), kopf: kopf)
                guard r.statusCode == 200 else { fehler = "HTTP \(r.statusCode)"; continue }
                // HTTP 200 ohne lesbaren Inhalt gilt als angenommen
                let ergebnis = (try? lesen(d))?["result"] as? String ?? "ZCFG_SUCCESS"
                if ergebnis == "ZCFG_SUCCESS" { return }
                fehler = ergebnis
            } catch let e as URLError where e.code == .networkConnectionLost || e.code == .timedOut {
                return      // Verbindung weg: der Router startet bereits neu
            } catch let e as URLError {
                throw RouterFehler("Verbindung abgebrochen: \(e.localizedDescription)")
            }
        }
        await abmelden()
        throw RouterFehler("Der Router hat den Neustart abgelehnt (\(fehler))")
    }

    private func ruf(_ pfad: String, post: Data? = nil,
                     kopf: [String: String] = [:]) async throws -> (Data, HTTPURLResponse) {
        guard let url = URL(string: basis + pfad) else { throw RouterFehler("Die Router-Adresse ist ungültig") }
        var r = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        r.setValue("application/json, text/javascript, */*; q=0.01", forHTTPHeaderField: "Accept")
        r.setValue("XMLHttpRequest", forHTTPHeaderField: "X-Requested-With")
        r.setValue("Thu, 01 Jun 1970 00:00:00 GMT", forHTTPHeaderField: "If-Modified-Since")
        r.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
        r.setValue(basis, forHTTPHeaderField: "Origin")
        r.setValue(basis + "/login", forHTTPHeaderField: "Referer")
        if let post {
            r.httpMethod = "POST"
            r.httpBody = post
            r.setValue("application/x-www-form-urlencoded; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        }
        for (k, v) in kopf { r.setValue(v, forHTTPHeaderField: k) }
        let (d, antwort) = try await http.data(for: r)
        guard let h = antwort as? HTTPURLResponse else { throw RouterFehler("Antwort des Routers nicht lesbar") }
        return (d, h)
    }

    // MARK: Verschlüsselung (AES-256-CBC, Schlüssel per RSA)

    private func verschluesseln(_ inhalt: [String: Any], rsaPEM: String) throws -> [String: Any] {
        let schluessel = try zufall(32)
        let iv = try zufall(32)            // der Router erwartet 32 Byte, nutzt 16
        aesSchluessel = schluessel
        let klar = try JSONSerialization.data(withJSONObject: inhalt)
        let geheim = try aes(CCOperation(kCCEncrypt), klar, schluessel, iv, CCOptions(kCCOptionPKCS7Padding))

        guard let der = Self.pkcs1(ausPEM: rsaPEM),
              let pub = SecKeyCreateWithData(der as CFData, [
                  kSecAttrKeyType: kSecAttrKeyTypeRSA,
                  kSecAttrKeyClass: kSecAttrKeyClassPublic,
              ] as CFDictionary, nil),
              let k = SecKeyCreateEncryptedData(pub, .rsaEncryptionPKCS1,
                                                schluessel.base64EncodedData() as CFData, nil) as Data?
        else { throw RouterFehler("Der Schlüssel des Routers ist unbrauchbar") }
        return ["content": geheim.base64EncodedString(),
                "key": k.base64EncodedString(),
                "iv": iv.base64EncodedString()]
    }

    private func lesen(_ roh: Data) throws -> [String: Any] {
        guard var j = try? JSONSerialization.jsonObject(with: roh) as? [String: Any] else {
            throw RouterFehler("Antwort des Routers nicht lesbar")
        }
        if let schluessel = aesSchluessel, let c = j["content"] as? String, let i = j["iv"] as? String,
           let inhalt = Data(base64Encoded: c), let iv = Data(base64Encoded: i), iv.count >= 16 {
            let klar = try aes(CCOperation(kCCDecrypt), inhalt, schluessel, iv, 0)
            // JSON endet mit "}", dahinter steht nur Auffüllung
            guard let ende = klar.lastIndex(of: UInt8(ascii: "}")),
                  let k = try? JSONSerialization.jsonObject(with: Data(klar[...ende])) as? [String: Any]
            else { throw RouterFehler("Antwort des Routers nicht lesbar") }
            j = k
        }
        return j
    }

    private func zufall(_ n: Int) throws -> Data {
        var b = [UInt8](repeating: 0, count: n)
        guard SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess else {
            throw RouterFehler("Zufallszahlen nicht verfügbar")
        }
        return Data(b)
    }

    private func aes(_ op: CCOperation, _ ein: Data, _ schluessel: Data, _ iv: Data,
                     _ optionen: CCOptions) throws -> Data {
        let e = [UInt8](ein), s = [UInt8](schluessel), v = [UInt8](iv.prefix(16))
        var aus = [UInt8](repeating: 0, count: e.count + kCCBlockSizeAES128)
        let platz = aus.count
        var n = 0
        let status = CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), optionen,
                             s, s.count, v, e, e.count, &aus, platz, &n)
        guard status == CCCryptorStatus(kCCSuccess) else { throw RouterFehler("Verschlüsselung fehlgeschlagen") }
        return Data(aus.prefix(n))
    }

    /// iOS erwartet RSA-Schlüssel als PKCS#1; der Router liefert meist SPKI.
    static func pkcs1(ausPEM pem: String) -> Data? {
        let zeilen = pem.replacingOccurrences(of: "\\n", with: "\n")
            .components(separatedBy: .newlines).filter { !$0.hasPrefix("-----") }
        guard let d = Data(base64Encoded: zeilen.joined(), options: .ignoreUnknownCharacters) else { return nil }
        let b = [UInt8](d)

        // Liest ein DER-Element ab i: (Typ, Beginn des Inhalts, Ende)
        func element(_ i: Int) -> (UInt8, Int, Int)? {
            guard i + 1 < b.count else { return nil }
            var p = i + 2, laenge = Int(b[i + 1])
            if laenge & 0x80 != 0 {
                let n = laenge & 0x7f
                guard n >= 1, n <= 3, p + n <= b.count else { return nil }
                laenge = b[p..<p + n].reduce(0) { $0 << 8 | Int($1) }
                p += n
            }
            guard p + laenge <= b.count else { return nil }
            return (b[i], p, p + laenge)
        }
        guard let aussen = element(0), aussen.0 == 0x30, let erstes = element(aussen.1) else { return nil }
        if erstes.0 == 0x02 { return d }                    // schon PKCS#1
        guard erstes.0 == 0x30, let bits = element(erstes.2), bits.0 == 0x03, bits.1 < bits.2 else { return nil }
        return Data(b[(bits.1 + 1)..<bits.2])
    }
}
