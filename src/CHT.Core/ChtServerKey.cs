using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CHT;

/// <summary>
/// The server's own key for TLS ports (CO2.1 v3.1.53), made on first start and kept in a .pfx file next to the
/// programs. The client has its pin (a hash of the public key) built in, so it can tell your server from anyone else.
/// </summary>
/// <remarks>
/// <para>
/// Why a pin and not a bought certificate: a game client has one server to trust, not the whole web. Pinning the key
/// means no certificate authority, no domain name and no yearly renewal, and nobody else's certificate is accepted,
/// whoever signed it. The key is ECDSA P-256, valid for 50 years.
/// </para>
/// <para>
/// That makes the .pfx two things at once: a secret (whoever has it can pose as your server, so never share it or put
/// it in a repository) and something you must not lose (updated clients accept no other key). Back it up.
/// </para>
/// </remarks>
public static class ChtServerKey
{
    /// <summary>The key file's default name (the same as CO2.1's).</summary>
    public const string DefaultFileName = "server_tls.pfx";

    /// <summary>The pin file's default name (the same as CO2.1's). The pin is not secret.</summary>
    public const string DefaultPinFileName = "server_tls_pin.txt";

    /// <summary>
    /// Loads the key from <paramref name="folder"/>, making it first when there is none, and writes the pin next to it.
    /// Two programs starting at once (a login and a game server sharing the file) are fine: one makes it, the other
    /// reads it. A file that can't be read is never replaced, because that would lock every updated client out.
    /// </summary>
    public static X509Certificate2 LoadOrCreate(string folder, string fileName = DefaultFileName, string pinFileName = DefaultPinFileName)
    {
        var path = Path.Combine(folder, fileName);
        if (!File.Exists(path))
            Create(path);
        var certificate = Load(File.ReadAllBytes(path));
        try { File.WriteAllText(Path.Combine(folder, pinFileName), Pin(certificate) + Environment.NewLine); }
        catch (IOException) { } // the other program is writing the same line
        return certificate;
    }

    /// <summary>base64 of SHA-256 over the key's SubjectPublicKeyInfo (44 characters): what the client compares.</summary>
    public static string Pin(X509Certificate2 certificate) =>
        Convert.ToBase64String(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));

    private static X509Certificate2 Load(byte[] pfx)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12(pfx, null);
#else
        return new X509Certificate2(pfx);
#endif
    }

    private static void Create(string path)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=cht-server", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(50));
        // written to a file of its own and moved into place, so nobody ever reads half a key
        var part = path + "." + Environment.ProcessId + ".new";
        File.WriteAllBytes(part, certificate.Export(X509ContentType.Pfx));
        try { File.Move(part, path); }
        catch (IOException) when (File.Exists(path)) { File.Delete(part); } // the other program made it just now
    }
}
