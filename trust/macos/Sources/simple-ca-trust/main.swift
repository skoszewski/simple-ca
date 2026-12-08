// MIT License
//
// Copyright (c) 2026 Slawomir Koszewski
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// simple-ca-trust adds the root CA and the issuing CAs of a simple-ca CA to a macOS keychain,
// trusting the root CA, removes them, and lists them.

import CryptoKit
import Foundation
import Security

/// Failure is an error simple-ca-trust reports; with usage, a wrong command line.
struct Failure: Error {
    let message: String
    var usage = false
}

/// CA is a certificate of the file: the certificate, its subject summary, its SHA-256 fingerprint,
/// and whether it is the root CA.
struct CA {
    let certificate: SecCertificate
    let subject: String
    let fingerprint: String
    let root: Bool
}

/// AnyServer accepts the TLS certificate of every server, for --insecure.
final class AnyServer: NSObject, URLSessionDelegate, Sendable {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?)
    {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
            let trust = challenge.protectionSpace.serverTrust
        else {
            return (.performDefaultHandling, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }
}

let usageText = """
    Usage: simple-ca-trust add [--user | --machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure]] [--fingerprint SHA256]
           simple-ca-trust remove [--user | --machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure] | --fingerprint SHA256]
           simple-ca-trust list [--user | --machine]
           simple-ca-trust --version

    Commands:
      add     adds the root CA and the issuing CAs of the CA to a keychain, and trusts the root CA,
              once its fingerprint is confirmed
      remove  removes them and the trust, or with --fingerprint the CA it added with that fingerprint
      list    lists the CAs it added

    Trusting a root CA with --user asks for the user's password in a dialog, in a session logged in
    at the login window, not over SSH; --machine needs root, run it with sudo.

    Options:
      --user                the login keychain and the user's trust settings, the default
      --machine             the System keychain and the trust settings of all users; needs root
      --ca-dir DIR          the root or an issuing CA directory (default: SIMPLE_CA_DIR, else .)
      --file FILE           the root CA certificate or a CA bundle, PEM or DER
      --ca-url URL          the URL of simple-ca serve, whose ca_bundle.pem is downloaded
      --insecure            does not verify the TLS certificate of the server of --ca-url
      --fingerprint SHA256  add: the fingerprint the root CA must have, instead of the question;
                            remove: the CA to remove

    """

/// message returns the text of the Security framework result status.
func message(_ status: OSStatus) -> String {
    (SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)"
}

/// fingerprint returns the SHA-256 fingerprint of certificate as simple-ca ca show writes it, in
/// colon-separated upper-case hexadecimal.
func fingerprint(_ certificate: SecCertificate) -> String {
    SHA256.hash(data: SecCertificateCopyData(certificate) as Data).map { String(format: "%02X", $0) }.joined(separator: ":")
}

/// isCA reports whether the basic constraints of certificate make it a CA.
func isCA(_ certificate: SecCertificate) -> Bool {
    let values = SecCertificateCopyValues(certificate, [kSecOIDBasicConstraints] as CFArray, nil) as? [String: [String: Any]]
    let fields = values?[kSecOIDBasicConstraints as String]?[kSecPropertyKeyValue as String] as? [[String: Any]] ?? []
    return fields.contains {
        $0[kSecPropertyKeyLabel as String] as? String == "Certificate Authority" && $0[kSecPropertyKeyValue as String] as? String == "Yes"
    }
}

/// failure returns nil when certificate is valid with anchor as its only trusted root, else the
/// reason it is not.
func failure(_ certificate: SecCertificate, anchor: SecCertificate) -> String? {
    var trust: SecTrust?
    let status = SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust)
    guard status == errSecSuccess, let trust else {
        return message(status)
    }
    SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
    SecTrustSetAnchorCertificatesOnly(trust, true)
    var error: CFError?
    if SecTrustEvaluateWithError(trust, &error) {
        return nil
    }
    return error.map { CFErrorCopyDescription($0) as String } ?? "it is not trusted"
}

/// keyIdentifier returns the key identifier of the extension oid of certificate, its subject or
/// its authority key identifier, or nil when it has none.
func keyIdentifier(_ certificate: SecCertificate, _ oid: CFString) -> Data? {
    let values = SecCertificateCopyValues(certificate, [oid] as CFArray, nil) as? [String: [String: Any]]
    let fields = values?[oid as String]?[kSecPropertyKeyValue as String] as? [[String: Any]] ?? []
    let field = fields.first { $0[kSecPropertyKeyLabel as String] as? String == "Key Identifier" }
    return field?[kSecPropertyKeyValue as String] as? Data
}

/// isRoot reports whether certificate is a root CA: it has a subject key identifier, and its
/// authority key identifier is absent or the same.
func isRoot(_ certificate: SecCertificate) -> Bool {
    guard let subject = keyIdentifier(certificate, kSecOIDSubjectKeyIdentifier) else {
        return false
    }
    let authority = keyIdentifier(certificate, kSecOIDAuthorityKeyIdentifier)
    return authority == nil || authority == subject
}

/// certificates returns the certificates of the PEM file at path, or of the DER file holding one,
/// or nil when there is no such file.
func certificates(atPath path: String) throws -> [SecCertificate]? {
    guard FileManager.default.fileExists(atPath: path) else {
        return nil
    }
    guard let data = FileManager.default.contents(atPath: path) else {
        throw Failure(message: "\(path): cannot be read")
    }
    return try certificates(in: data, of: path)
}

/// certificates returns the certificates of the PEM data of path, or of data in DER holding one.
func certificates(in data: Data, of path: String) throws -> [SecCertificate] {
    var ders: [Data] = []
    if let text = String(data: data, encoding: .ascii), text.contains("-----BEGIN CERTIFICATE-----") {
        for block in text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst() {
            let body = block.components(separatedBy: "-----END CERTIFICATE-----")[0]
            guard let der = Data(base64Encoded: body, options: .ignoreUnknownCharacters) else {
                throw Failure(message: "\(path): a PEM certificate is not valid base64")
            }
            ders.append(der)
        }
    } else {
        ders.append(data)
    }
    var certificates: [SecCertificate] = []
    for der in ders {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw Failure(message: "\(path): no PEM or DER certificate")
        }
        certificates.append(certificate)
    }
    return certificates
}

/// loadCAs returns the CAs in the PEM or DER data of path, the root CA first. The data must hold
/// CA certificates alone, exactly one of them a root CA, which cannot be verified but by its
/// fingerprint. Every other certificate must be an issuing CA of the root CA: its authority key
/// identifier is the subject key identifier of the root CA, and it is verified with the root CA
/// as its only trust anchor.
func loadCAs(_ path: String, _ data: Data) throws -> [CA] {
    let certificates = try certificates(in: data, of: path)
    var root: SecCertificate?
    for certificate in certificates {
        let subject = SecCertificateCopySubjectSummary(certificate) as String? ?? "?"
        if !isCA(certificate) {
            throw Failure(message: "\(path): \(subject) is not a CA certificate")
        }
        if isRoot(certificate) {
            if let root {
                let other = SecCertificateCopySubjectSummary(root) as String? ?? "?"
                throw Failure(message: "\(path): more than one root CA: \(other) and \(subject)")
            }
            root = certificate
        }
    }
    guard let root else {
        throw Failure(message: "\(path): no root CA, a CA certificate whose authority key identifier is its own")
    }
    var cas = [CA(certificate: root, subject: SecCertificateCopySubjectSummary(root) as String? ?? "?",
                  fingerprint: fingerprint(root), root: true)]
    let rootKeyIdentifier = keyIdentifier(root, kSecOIDSubjectKeyIdentifier)
    for certificate in certificates where certificate != root {
        let subject = SecCertificateCopySubjectSummary(certificate) as String? ?? "?"
        if keyIdentifier(certificate, kSecOIDAuthorityKeyIdentifier) != rootKeyIdentifier {
            throw Failure(message: "\(path): \(subject) is not issued by the root CA \(cas[0].subject)")
        }
        if let reason = failure(certificate, anchor: root) {
            throw Failure(message: "\(path): \(subject) is not verified by the root CA \(cas[0].subject): \(reason)")
        }
        cas.append(CA(certificate: certificate, subject: subject, fingerprint: fingerprint(certificate), root: false))
    }
    return cas
}

/// keychain returns the keychain of the scope: the System keychain for machine, else the user's
/// default keychain.
@diagnose(DeprecatedDeclaration, as: ignored, reason: "SecKeychain is the only documented way to address the System keychain")
func keychain(machine: Bool) throws -> SecKeychain {
    var keychain: SecKeychain?
    let status = machine
        ? SecKeychainOpen("/Library/Keychains/System.keychain", &keychain)
        : SecKeychainCopyDomainDefault(.user, &keychain)
    guard status == errSecSuccess, let keychain else {
        throw Failure(message: "the keychain cannot be opened: \(message(status))")
    }
    return keychain
}

/// added returns the certificates simple-ca-trust added to keychain, by their label.
func added(to keychain: SecKeychain) throws -> [SecCertificate] {
    var result: CFTypeRef?
    let query: [String: Any] = [
        kSecClass as String: kSecClassCertificate,
        kSecMatchSearchList as String: [keychain],
        kSecMatchLimit as String: kSecMatchLimitAll,
        kSecReturnRef as String: true,
        kSecReturnAttributes as String: true,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound {
        return []
    }
    guard status == errSecSuccess, let items = result as? [[String: Any]] else {
        throw Failure(message: "the keychain cannot be searched: \(message(status))")
    }
    return items.compactMap { item in
        guard (item[kSecAttrLabel as String] as? String)?.hasPrefix("simple-ca: ") == true else {
            return nil
        }
        return item[kSecValueRef as String].map { $0 as! SecCertificate }
    }
}

func run(_ arguments: [String]) async throws {
    guard let command = arguments.first else {
        throw Failure(message: "", usage: true)
    }
    switch command {
    case "-h", "-help", "--help", "help":
        print(usageText, terminator: "")
        return
    case "-version", "--version":
        print("simple-ca-trust", version)
        return
    case "add", "remove", "list":
        break
    default:
        throw Failure(message: "simple-ca-trust: unknown command \"\(command)\"", usage: true)
    }

    var machine = false
    var caDir = ""
    var file = ""
    var caURL = ""
    var insecure = false
    var wanted = ""
    var rest = Array(arguments.dropFirst())
    while let option = rest.first, option.hasPrefix("-") {
        rest.removeFirst()
        switch option {
        case "--machine", "-machine":
            machine = true
        case "--user", "-user":
            machine = false
        case "--insecure", "-insecure":
            insecure = true
        case "--ca-dir", "-ca-dir", "--file", "-file", "--ca-url", "-ca-url", "--fingerprint", "-fingerprint":
            guard let value = rest.first else {
                throw Failure(message: "simple-ca-trust \(command): \(option) needs a value", usage: true)
            }
            if option.hasSuffix("ca-dir") {
                caDir = value
            } else if option.hasSuffix("ca-url") {
                caURL = value
            } else if option.hasSuffix("fingerprint") {
                wanted = value
            } else {
                file = value
            }
            rest.removeFirst()
        case let option where option.hasPrefix("--fingerprint=") || option.hasPrefix("-fingerprint="):
            wanted = String(option.drop(while: { $0 != "=" }).dropFirst())
        case let option where option.hasPrefix("--ca-dir=") || option.hasPrefix("-ca-dir="):
            caDir = String(option.drop(while: { $0 != "=" }).dropFirst())
        case let option where option.hasPrefix("--ca-url=") || option.hasPrefix("-ca-url="):
            caURL = String(option.drop(while: { $0 != "=" }).dropFirst())
        case let option where option.hasPrefix("--file=") || option.hasPrefix("-file="):
            file = String(option.drop(while: { $0 != "=" }).dropFirst())
        case "-h", "-help", "--help":
            print(usageText, terminator: "")
            return
        default:
            throw Failure(message: "simple-ca-trust \(command): unknown option \(option)", usage: true)
        }
    }
    if !rest.isEmpty {
        throw Failure(message: "simple-ca-trust \(command): wrong number of arguments", usage: true)
    }
    if command == "list" && (!wanted.isEmpty || !caDir.isEmpty || !file.isEmpty || !caURL.isEmpty || insecure) {
        throw Failure(message: "simple-ca-trust list: --ca-dir, --file, --ca-url, --insecure and --fingerprint are options of add and remove",
                      usage: true)
    }
    if !wanted.isEmpty && command == "remove" && (!caDir.isEmpty || !file.isEmpty || !caURL.isEmpty) {
        throw Failure(message: "simple-ca-trust remove: --fingerprint cannot be given with --ca-dir, --file or --ca-url", usage: true)
    }
    if [caDir, file, caURL].filter({ !$0.isEmpty }).count > 1 {
        throw Failure(message: "simple-ca-trust \(command): only one of --ca-dir, --file and --ca-url can be given", usage: true)
    }
    if insecure && caURL.isEmpty {
        throw Failure(message: "simple-ca-trust \(command): --insecure is an option of --ca-url", usage: true)
    }
    // The server of --ca-url: the URL of serve, or that of one of its issuing CAs, /NAME.
    var server: URL?
    if !caURL.isEmpty {
        guard var components = URLComponents(string: caURL), ["http", "https"].contains(components.scheme),
            components.host?.isEmpty == false, components.user == nil, components.query == nil, components.fragment == nil,
            !components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/")).contains("/")
        else {
            throw Failure(message: "simple-ca-trust \(command): --ca-url \(caURL) is not the URL of a server or of one of its issuing CAs, "
                + "such as https://pki.example.com or https://pki.example.com/NAME", usage: true)
        }
        components.path = "/ca_bundle.pem"
        server = components.url
    }
    let plain = { (value: String) in value.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: " ", with: "").uppercased() }
    if !wanted.isEmpty && command == "remove" && (plain(wanted).count != 64 || !plain(wanted).allSatisfy(\.isHexDigit)) {
        throw Failure(message: "simple-ca-trust remove: --fingerprint \(wanted) is not a SHA-256 fingerprint", usage: true)
    }
    let domain: SecTrustSettingsDomain = machine ? .admin : .user
    let store = try keychain(machine: machine)

    if command == "list" {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss 'UTC'"
        var rows = [["ROLE", "SUBJECT", "EXPIRES", "SHA-256"]]
        for certificate in try added(to: store) {
            var role = "issuing CA"
            if isRoot(certificate) {
                var settings: CFArray?
                role = SecTrustSettingsCopyTrustSettings(certificate, domain, &settings) == errSecSuccess
                    ? "root CA" : "root CA, not trusted"
            }
            let expires = (SecCertificateCopyNotValidAfterDate(certificate) as Date?).map { formatter.string(from: $0) } ?? "?"
            rows.append([role, SecCertificateCopySubjectSummary(certificate) as String? ?? "?", expires, fingerprint(certificate)])
        }
        let widths = (0..<3).map { column in rows.map { $0[column].count }.max()! }
        for row in rows {
            print((0..<3).map { row[$0].padding(toLength: widths[$0] + 2, withPad: " ", startingAt: 0) }.joined() + row[3])
        }
        return
    }

    // The CAs added or removed: those of the CA's bundle, or with remove --fingerprint the stored CA.
    let cas: [CA]
    if command == "remove" && !wanted.isEmpty {
        cas = try added(to: store).filter { plain(fingerprint($0)) == plain(wanted) }.map {
            CA(certificate: $0, subject: SecCertificateCopySubjectSummary($0) as String? ?? "?", fingerprint: fingerprint($0),
               root: isRoot($0))
        }
        if cas.isEmpty {
            throw Failure(message: "the keychain holds no CA with the fingerprint \(wanted) that simple-ca-trust added")
        }
    } else {
        var data: Data?
        if let server {
            file = server.absoluteString
            let configuration = URLSessionConfiguration.ephemeral
            configuration.timeoutIntervalForResource = 30
            let session = URLSession(configuration: configuration, delegate: insecure ? AnyServer() : nil, delegateQueue: nil)
            let body: Data
            let response: URLResponse
            do {
                (body, response) = try await session.data(from: server)
            } catch {
                throw Failure(message: "\(file): \(error.localizedDescription)")
            }
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard status == 200 else {
                throw Failure(message: "\(file): \(status) \(HTTPURLResponse.localizedString(forStatusCode: status))")
            }
            data = body
        } else if file.isEmpty {
            if caDir.isEmpty {
                caDir = ProcessInfo.processInfo.environment["SIMPLE_CA_DIR"] ?? ""
            }
            var dir = URL(fileURLWithPath: caDir.isEmpty ? FileManager.default.currentDirectoryPath : caDir).standardizedFileURL

            // The directory of an issuing CA is in that of its root CA.
            if let certificate = try certificates(atPath: dir.appendingPathComponent("ca_cert.pem").path)?.first,
                !isRoot(certificate)
            {
                dir = dir.deletingLastPathComponent()
            }
            file = dir.appendingPathComponent("ca_bundle.pem").path
        }
        if data == nil {
            guard FileManager.default.fileExists(atPath: file) else {
                throw Failure(message: "\(file): no such file")
            }
            guard let contents = FileManager.default.contents(atPath: file) else {
                throw Failure(message: "\(file): cannot be read")
            }
            data = contents
        }
        cas = try loadCAs(file, data!)
        if command == "add", let root = cas.first(where: { $0.root }) {
            print("root CA \(root.subject), SHA-256 fingerprint \(root.fingerprint)")
            if !wanted.isEmpty && plain(wanted) != plain(root.fingerprint) {
                throw Failure(message: "the root CA in \(file) does not have the fingerprint of --fingerprint; nothing was added")
            }
            // Without --fingerprint, the user compares the fingerprint with that of the CA.
            if wanted.isEmpty {
                FileHandle.standardError.write(Data("Add this root CA? [y/N] ".utf8))
                let answer = (readLine() ?? "").trimmingCharacters(in: .whitespaces).lowercased()
                if answer != "y" && answer != "yes" {
                    throw Failure(message: "the root CA was not confirmed; nothing was added")
                }
            }
        }
    }
    if machine && getuid() != 0 {
        throw Failure(message: "changing the System keychain and the trust settings of all users needs root; run it with sudo")
    }
    if command == "add" {
        for ca in cas {
            let role = ca.root ? "root CA" : "issuing CA"
            let query: [String: Any] = [
                kSecClass as String: kSecClassCertificate,
                kSecValueRef as String: ca.certificate,
                kSecUseKeychain as String: store,
            ]
            let status = SecItemAdd(query as CFDictionary, nil)
            switch status {
            case errSecSuccess:
                print("\(role) \(ca.subject) added to the keychain")
            case errSecDuplicateItem:
                print("\(role) \(ca.subject) is in the keychain already")
            default:
                throw Failure(message: "\(ca.subject) cannot be added to the keychain: \(message(status))")
            }

            // The keychain labels a certificate with its subject when it is added, so the label
            // marking it as simple-ca's is set afterwards.
            let match: [String: Any] = [
                kSecClass as String: kSecClassCertificate,
                kSecMatchSearchList as String: [store],
                kSecMatchItemList as String: [ca.certificate],
            ]
            let labelled = SecItemUpdate(match as CFDictionary, [kSecAttrLabel as String: "simple-ca: " + ca.subject] as CFDictionary)
            guard labelled == errSecSuccess else {
                throw Failure(message: "\(ca.subject) cannot be labelled in the keychain: \(message(labelled))")
            }
            if ca.root {
                let status = SecTrustSettingsSetTrustSettings(ca.certificate, domain, nil)
                guard status == errSecSuccess else {
                    throw Failure(message: "\(ca.subject) cannot be trusted: \(message(status))")
                }
                print("root CA \(ca.subject) trusted")
            }
        }
        return
    }

    let present = try added(to: store)
    for ca in cas {
        let role = ca.root ? "root CA" : "issuing CA"
        if ca.root {
            let status = SecTrustSettingsRemoveTrustSettings(ca.certificate, domain)
            if status != errSecSuccess && status != errSecItemNotFound {
                throw Failure(message: "the trust of \(ca.subject) cannot be removed: \(message(status))")
            }
        }
        guard let item = present.first(where: { fingerprint($0) == ca.fingerprint }) else {
            print("\(role) \(ca.subject) is not in the keychain")
            continue
        }
        let status = SecItemDelete([kSecClass as String: kSecClassCertificate, kSecMatchItemList as String: [item]] as CFDictionary)
        guard status == errSecSuccess else {
            throw Failure(message: "\(ca.subject) cannot be removed from the keychain: \(message(status))")
        }
        print("\(role) \(ca.subject) removed")
    }
}

do {
    try await run(Array(CommandLine.arguments.dropFirst()))
} catch let failure as Failure {
    if failure.usage {
        if !failure.message.isEmpty {
            FileHandle.standardError.write(Data((failure.message + "\n\n").utf8))
        }
        FileHandle.standardError.write(Data(usageText.utf8))
        exit(2)
    }
    FileHandle.standardError.write(Data("ERROR: \(failure.message)\n".utf8))
    exit(1)
}
