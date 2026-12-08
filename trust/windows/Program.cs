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

// simple-ca-trust adds the root CA and the issuing CAs of a simple-ca CA to the Windows
// certificate stores, removes them, and lists them.

using System.Net;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

[assembly: SupportedOSPlatform("windows")]

const string Usage = """
    Usage: simple-ca-trust add [--user | --machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure]] [--fingerprint SHA256]
           simple-ca-trust remove [--user | --machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure] | --fingerprint SHA256]
           simple-ca-trust list [--user | --machine]
           simple-ca-trust --version

    Commands:
      add     adds the root CA to Trusted Root Certification Authorities and the issuing CAs to
              Intermediate Certification Authorities, once the fingerprint of the root CA is
              confirmed
      remove  removes them, or with --fingerprint the CA it added with that fingerprint
      list    lists the CAs it added

    --machine needs an elevated prompt; run it as Administrator.

    Options:
      --user                the stores of the current user, the default
      --machine             the stores of the computer; needs an elevated prompt
      --ca-dir DIR          the root or an issuing CA directory (default: SIMPLE_CA_DIR, else .)
      --file FILE           the root CA certificate or a CA bundle, PEM or DER
      --ca-url URL          the URL of simple-ca serve, whose ca_bundle.pem is downloaded
      --insecure            does not verify the TLS certificate of the server of --ca-url
      --fingerprint SHA256  add: the fingerprint the root CA must have, instead of the question;
                            remove: the CA to remove

    """;
const string LabelPrefix = "simple-ca: ";

try
{
    return await Run(args);
}
catch (Failure failure) when (failure.Usage)
{
    if (failure.Message != "")
    {
        Console.Error.WriteLine(failure.Message + "\n");
    }
    Console.Error.Write(Usage);
    return 2;
}
catch (Exception error) when (error is Failure or CryptographicException or IOException or UnauthorizedAccessException
    or HttpRequestException or TaskCanceledException)
{
    Console.Error.WriteLine($"ERROR: {error.Message}");
    return 1;
}

static async Task<int> Run(string[] arguments)
{
    if (arguments.Length == 0)
    {
        throw new Failure("", usage: true);
    }
    var command = arguments[0];
    switch (command)
    {
        case "-h" or "-help" or "--help" or "help":
            Console.Write(Usage);
            return 0;
        case "-version" or "--version":
            var version = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>();
            Console.WriteLine($"simple-ca-trust {version?.InformationalVersion ?? "dev"}");
            return 0;
        case "add" or "remove" or "list":
            break;
        default:
            throw new Failure($"simple-ca-trust: unknown command \"{command}\"", usage: true);
    }

    var machine = false;
    var caDir = "";
    var file = "";
    var caUrl = "";
    var insecure = false;
    var wanted = "";
    var rest = arguments.Skip(1).ToList();
    while (rest.Count > 0 && rest[0].StartsWith('-'))
    {
        var option = rest[0];
        rest.RemoveAt(0);
        switch (option)
        {
            case "--machine" or "-machine":
                machine = true;
                break;
            case "--user" or "-user":
                machine = false;
                break;
            case "--insecure" or "-insecure":
                insecure = true;
                break;
            case "--ca-dir" or "-ca-dir" or "--file" or "-file" or "--ca-url" or "-ca-url" or "--fingerprint" or "-fingerprint":
                if (rest.Count == 0)
                {
                    throw new Failure($"simple-ca-trust {command}: {option} needs a value", usage: true);
                }
                if (option.EndsWith("ca-dir", StringComparison.Ordinal))
                {
                    caDir = rest[0];
                }
                else if (option.EndsWith("ca-url", StringComparison.Ordinal))
                {
                    caUrl = rest[0];
                }
                else if (option.EndsWith("fingerprint", StringComparison.Ordinal))
                {
                    wanted = rest[0];
                }
                else
                {
                    file = rest[0];
                }
                rest.RemoveAt(0);
                break;
            case var value when value.StartsWith("--fingerprint=", StringComparison.Ordinal) || value.StartsWith("-fingerprint=", StringComparison.Ordinal):
                wanted = value[(value.IndexOf('=') + 1)..];
                break;
            case var value when value.StartsWith("--ca-dir=", StringComparison.Ordinal) || value.StartsWith("-ca-dir=", StringComparison.Ordinal):
                caDir = value[(value.IndexOf('=') + 1)..];
                break;
            case var value when value.StartsWith("--file=", StringComparison.Ordinal) || value.StartsWith("-file=", StringComparison.Ordinal):
                file = value[(value.IndexOf('=') + 1)..];
                break;
            case var value when value.StartsWith("--ca-url=", StringComparison.Ordinal) || value.StartsWith("-ca-url=", StringComparison.Ordinal):
                caUrl = value[(value.IndexOf('=') + 1)..];
                break;
            case "-h" or "-help" or "--help":
                Console.Write(Usage);
                return 0;
            default:
                throw new Failure($"simple-ca-trust {command}: unknown option {option}", usage: true);
        }
    }
    if (rest.Count != 0)
    {
        throw new Failure($"simple-ca-trust {command}: wrong number of arguments", usage: true);
    }
    if (command == "list" && (wanted != "" || caDir != "" || file != "" || caUrl != "" || insecure))
    {
        throw new Failure("simple-ca-trust list: --ca-dir, --file, --ca-url, --insecure and --fingerprint are options of add and remove",
            usage: true);
    }
    if (wanted != "" && command == "remove" && (caDir != "" || file != "" || caUrl != ""))
    {
        throw new Failure("simple-ca-trust remove: --fingerprint cannot be given with --ca-dir, --file or --ca-url", usage: true);
    }
    if (new[] { caDir, file, caUrl }.Count(value => value != "") > 1)
    {
        throw new Failure($"simple-ca-trust {command}: only one of --ca-dir, --file and --ca-url can be given", usage: true);
    }
    if (insecure && caUrl == "")
    {
        throw new Failure($"simple-ca-trust {command}: --insecure is an option of --ca-url", usage: true);
    }
    // The server of --ca-url: the URL of serve, or that of one of its issuing CAs, /NAME.
    Uri? server = null;
    if (caUrl != "")
    {
        if (!Uri.TryCreate(caUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps
            || uri.Host == "" || uri.UserInfo != "" || uri.Query != "" || uri.Fragment != "" || uri.AbsolutePath.Trim('/').Contains('/'))
        {
            throw new Failure($"simple-ca-trust {command}: --ca-url {caUrl} is not the URL of a server or of one of its issuing CAs, "
                + "such as https://pki.example.com or https://pki.example.com/NAME", usage: true);
        }
        server = new Uri(uri, "/ca_bundle.pem");
    }
    static string Plain(string value) => value.Replace(":", "").Replace(" ", "").ToUpperInvariant();
    if (wanted != "" && command == "remove" && (Plain(wanted).Length != 64 || !Plain(wanted).All(char.IsAsciiHexDigit)))
    {
        throw new Failure($"simple-ca-trust remove: --fingerprint {wanted} is not a SHA-256 fingerprint", usage: true);
    }
    var location = machine ? StoreLocation.LocalMachine : StoreLocation.CurrentUser;
    var stores = new[] { (StoreName.Root, "root CA"), (StoreName.CertificateAuthority, "issuing CA") };

    if (command == "list")
    {
        var rows = new List<string[]> { new[] { "ROLE", "SUBJECT", "EXPIRES", "SHA-256" } };
        foreach (var (name, role) in stores)
        {
            using var store = new X509Store(name, location, OpenFlags.ReadOnly);
            foreach (var certificate in store.Certificates.Where(c => c.FriendlyName.StartsWith(LabelPrefix, StringComparison.Ordinal)))
            {
                rows.Add(new[] { role, certificate.Subject, certificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'"),
                    Fingerprint(certificate) });
            }
        }
        var widths = Enumerable.Range(0, 3).Select(column => rows.Max(row => row[column].Length)).ToArray();
        foreach (var row in rows)
        {
            Console.WriteLine(string.Concat(Enumerable.Range(0, 3).Select(column => row[column].PadRight(widths[column] + 2))) + row[3]);
        }
        return 0;
    }

    // The CAs added or removed, with their stores: those of the CA's bundle, or with remove
    // --fingerprint the stored CA.
    var cas = new List<(X509Certificate2 Certificate, StoreName Name, string Role)>();
    if (command == "remove" && wanted != "")
    {
        foreach (var (name, role) in stores)
        {
            using var store = new X509Store(name, location, OpenFlags.ReadOnly);
            cas.AddRange(store.Certificates
                .Where(c => c.FriendlyName.StartsWith(LabelPrefix, StringComparison.Ordinal) && Plain(Fingerprint(c)) == Plain(wanted))
                .Select(c => (c, name, role)));
        }
        if (cas.Count == 0)
        {
            throw new Failure($"the stores hold no CA with the fingerprint {wanted} that simple-ca-trust added");
        }
    }
    else
    {
        byte[]? data = null;
        if (server != null)
        {
            file = server.AbsoluteUri;
            using var handler = new HttpClientHandler();
            if (insecure)
            {
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
            using var response = await client.GetAsync(server);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new Failure($"{file}: {(int)response.StatusCode} {response.ReasonPhrase}");
            }
            data = await response.Content.ReadAsByteArrayAsync();
        }
        else if (file == "")
        {
            if (caDir == "")
            {
                caDir = Environment.GetEnvironmentVariable("SIMPLE_CA_DIR") ?? "";
            }
            var dir = Path.GetFullPath(caDir == "" ? Directory.GetCurrentDirectory() : caDir);

            // The directory of an issuing CA is in that of its root CA.
            var caCert = Path.Combine(dir, "ca_cert.pem");
            if (File.Exists(caCert) && !IsRoot(ReadCertificates(caCert, File.ReadAllBytes(caCert))[0]))
            {
                dir = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(dir)) ?? dir;
            }
            file = Path.Combine(dir, "ca_bundle.pem");
        }
        if (data == null)
        {
            if (!File.Exists(file))
            {
                throw new Failure($"{file}: no such file");
            }
            data = File.ReadAllBytes(file);
        }
        var (root, issuing) = LoadCAs(file, data);
        if (command == "add")
        {
            Console.WriteLine($"root CA {root.Subject}, SHA-256 fingerprint {Fingerprint(root)}");
            if (wanted != "" && Plain(wanted) != Plain(Fingerprint(root)))
            {
                throw new Failure($"the root CA in {file} does not have the fingerprint of --fingerprint; nothing was added");
            }
            // Without --fingerprint, the user compares the fingerprint with that of the CA.
            if (wanted == "")
            {
                Console.Error.Write("Add this root CA? [y/N] ");
                var answer = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
                if (answer != "y" && answer != "yes")
                {
                    throw new Failure("the root CA was not confirmed; nothing was added");
                }
            }
        }
        cas.Add((root, StoreName.Root, "root CA"));
        cas.AddRange(issuing.Select(c => (c, StoreName.CertificateAuthority, "issuing CA")));
    }
    if (machine && !Environment.IsPrivilegedProcess)
    {
        throw new Failure("changing the certificate stores of the computer needs an elevated prompt; run it as Administrator");
    }
    foreach (var (certificate, name, role) in cas)
    {
        using var store = new X509Store(name, location, OpenFlags.ReadWrite);
        var present = store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, false);
        if (command == "add")
        {
            if (present.Count > 0)
            {
                Console.WriteLine($"{role} {certificate.Subject} is in the store already");
                continue;
            }
            certificate.FriendlyName = LabelPrefix + certificate.GetNameInfo(X509NameType.SimpleName, false);
            store.Add(certificate);
            Console.WriteLine($"{role} {certificate.Subject} added");
        }
        else
        {
            if (present.Count == 0)
            {
                Console.WriteLine($"{role} {certificate.Subject} is not in the store");
                continue;
            }
            store.RemoveRange(present);
            Console.WriteLine($"{role} {certificate.Subject} removed");
        }
    }
    return 0;
}

// LoadCAs returns the root CA in the PEM or DER data of path and its issuing CAs. The data must
// hold CA certificates alone, exactly one of them a root CA, which cannot be verified but by its
// fingerprint. Every other certificate must be an issuing CA of the root CA: its authority key
// identifier is the subject key identifier of the root CA, and it is verified with the root CA as
// its only trust anchor.
static (X509Certificate2 Root, List<X509Certificate2> Issuing) LoadCAs(string path, byte[] data)
{
    var certificates = ReadCertificates(path, data);
    X509Certificate2? root = null;
    foreach (var certificate in certificates)
    {
        if (!certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
        {
            throw new Failure($"{path}: {certificate.Subject} is not a CA certificate");
        }
        if (IsRoot(certificate))
        {
            if (root != null)
            {
                throw new Failure($"{path}: more than one root CA: {root.Subject} and {certificate.Subject}");
            }
            root = certificate;
        }
    }
    if (root == null)
    {
        throw new Failure($"{path}: no root CA, a CA certificate whose authority key identifier is its own");
    }
    var issuing = new List<X509Certificate2>();
    foreach (var certificate in certificates.Where(c => c != root))
    {
        if (!AuthorityKeyIdentifier(certificate).Span.SequenceEqual(SubjectKeyIdentifier(root).Span))
        {
            throw new Failure($"{path}: {certificate.Subject} is not issued by the root CA {root.Subject}");
        }
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (!chain.Build(certificate) || !chain.ChainElements[^1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData))
        {
            var reason = string.Join("; ", chain.ChainStatus.Select(status => status.StatusInformation.Trim()).Where(text => text != ""));
            throw new Failure($"{path}: {certificate.Subject} is not verified by the root CA {root.Subject}: "
                + (reason == "" ? "its chain does not end at the root CA" : reason));
        }
        issuing.Add(certificate);
    }
    return (root, issuing);
}

// SubjectKeyIdentifier returns the subject key identifier of certificate, empty when it has none.
static ReadOnlyMemory<byte> SubjectKeyIdentifier(X509Certificate2 certificate) =>
    certificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()?.SubjectKeyIdentifierBytes ?? ReadOnlyMemory<byte>.Empty;

// AuthorityKeyIdentifier returns the key identifier of the authority key identifier of
// certificate, empty when it has none.
static ReadOnlyMemory<byte> AuthorityKeyIdentifier(X509Certificate2 certificate)
{
    var extension = certificate.Extensions.FirstOrDefault(e => e.Oid?.Value == "2.5.29.35");
    return extension == null ? ReadOnlyMemory<byte>.Empty
        : new X509AuthorityKeyIdentifierExtension(extension.RawData, extension.Critical).KeyIdentifier ?? ReadOnlyMemory<byte>.Empty;
}

// IsRoot reports whether certificate is a root CA: it has a subject key identifier, and its
// authority key identifier is absent or the same.
static bool IsRoot(X509Certificate2 certificate)
{
    var subject = SubjectKeyIdentifier(certificate);
    var authority = AuthorityKeyIdentifier(certificate);
    return !subject.IsEmpty && (authority.IsEmpty || authority.Span.SequenceEqual(subject.Span));
}

// ReadCertificates returns the certificates of the PEM data of path, or of data in DER holding one.
static List<X509Certificate2> ReadCertificates(string path, byte[] data)
{
    var text = Encoding.ASCII.GetString(data);
    var certificates = new List<X509Certificate2>();
    for (var rest = text.AsSpan(); PemEncoding.TryFind(rest, out var fields); rest = rest[fields.Location.End..])
    {
        if (rest[fields.Label].SequenceEqual("CERTIFICATE"))
        {
            certificates.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(rest[fields.Base64Data].ToString())));
        }
    }
    if (certificates.Count == 0)
    {
        try
        {
            certificates.Add(X509CertificateLoader.LoadCertificate(data));
        }
        catch (CryptographicException)
        {
            throw new Failure($"{path}: no PEM or DER certificate");
        }
    }
    return certificates;
}

// Fingerprint returns the SHA-256 fingerprint of certificate as simple-ca ca show writes it, in
// colon-separated upper-case hexadecimal.
static string Fingerprint(X509Certificate2 certificate) => string.Join(':', SHA256.HashData(certificate.RawData).Select(b => b.ToString("X2")));

// Failure is an error simple-ca-trust reports; with usage, a wrong command line.
sealed class Failure(string message, bool usage = false) : Exception(message)
{
    public bool Usage { get; } = usage;
}
