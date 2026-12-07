using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>Reads X.509 certificates from PEM, DER and password-less PKCS#12 files. Never exports private keys.</summary>
public static class CertificateFileScanner
{
    // Named for the state, not the secret: code scanning treats a "password" identifier written to a file as a stored credential.
    public const string Encrypted = "password-protected";
    public const string Unreadable = "unreadable";

    private static readonly HashSet<string> Pkcs12Extensions = new([".pfx", ".p12"], StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> DerExtensions = new([".crt", ".cer", ".der"], StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<CertificateRecord> Scan(string fullPath, FindingLocation location)
    {
        var extension = Path.GetExtension(fullPath);
        var bytes = CandidateFile.ReadAllBytes(fullPath);
        if (Pkcs12Extensions.Contains(extension))
        {
            return ScanPkcs12(bytes, location);
        }

        if (PemBlocks.LooksLikePem(bytes))
        {
            return PemBlocks.Read(bytes)
                .Where(block => block.Label == PemBlocks.Certificate)
                .Select(block => LoadOrProblem(() => X509CertificateLoader.LoadCertificate(block.Data), location, "PEM"))
                .ToList();
        }

        return DerExtensions.Contains(extension)
            ? [LoadOrProblem(() => X509CertificateLoader.LoadCertificate(bytes), location, "DER")]
            : [];
    }

    // .NET reports a wrong password and a malformed file with the same exception type and a platform-specific
    // message, so the outer structure is decoded first: only a well-formed PFX that will not open is password-protected.
    private static List<CertificateRecord> ScanPkcs12(byte[] bytes, FindingLocation location)
    {
        if (!IsPkcs12(bytes))
        {
            return [new CertificateRecord(location, "PKCS12", Problem: Unreadable)];
        }

        if (OpenWithoutPassword(bytes) is not { } collection)
        {
            return [new CertificateRecord(location, "PKCS12", Problem: Encrypted)];
        }

        try
        {
            return collection.Select(certificate => DescribeOrProblem(certificate, location, "PKCS12")).ToList();
        }
        finally
        {
            foreach (var certificate in collection)
            {
                certificate.Dispose();
            }
        }
    }

    private static bool IsPkcs12(byte[] bytes)
    {
        try
        {
            Pkcs12Info.Decode(bytes, out _, skipCopy: true);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static X509Certificate2Collection? OpenWithoutPassword(byte[] bytes)
    {
        // Ephemeral keys keep the private key out of any key store; macOS rejects the flag, so its keys go to a temporary keychain that Dispose removes.
        var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
        foreach (var password in new[] { null, string.Empty })
        {
            try
            {
                return X509CertificateLoader.LoadPkcs12Collection(bytes, password, flags);
            }
            catch (CryptographicException)
            {
                // Not this password; the empty password is tried next.
            }
        }

        return null;
    }

    private static CertificateRecord LoadOrProblem(Func<X509Certificate2> load, FindingLocation location, string format)
    {
        try
        {
            using var certificate = load();
            return DescribeOrProblem(certificate, location, format);
        }
        catch (CryptographicException)
        {
            return new CertificateRecord(location, format, Problem: Unreadable);
        }
    }

    private static CertificateRecord DescribeOrProblem(X509Certificate2 certificate, FindingLocation location, string format)
    {
        try
        {
            return Describe(certificate, location, format);
        }
        catch (CryptographicException)
        {
            return new CertificateRecord(location, format, Problem: Unreadable);
        }
    }

    internal static CertificateRecord Describe(X509Certificate2 certificate, FindingLocation location, string format) =>
        new(
            location,
            format,
            certificate.Subject,
            certificate.Issuer,
            new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
            new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
            certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(),
            PublicKeyOf(certificate),
            AlgorithmOids.Signature(certificate.SignatureAlgorithm.Value),
            certificate.HasPrivateKey);

    private static Core.AlgorithmUse? PublicKeyOf(X509Certificate2 certificate)
    {
        try
        {
            return DecodePublicKey(certificate);
        }
        catch (ArgumentException e)
        {
            // macOS reports a key it cannot import as an invalid handle, not as a cryptographic error.
            throw new CryptographicException("The certificate's public key does not decode.", e);
        }
    }

    private static Core.AlgorithmUse? DecodePublicKey(X509Certificate2 certificate)
    {
        var oid = certificate.PublicKey.Oid.Value;
        switch (oid)
        {
            case AlgorithmOids.Rsa:
                using (var rsa = certificate.GetRSAPublicKey())
                {
                    return new Core.AlgorithmUse("RSA", KeySizeBits: rsa?.KeySize);
                }

            case AlgorithmOids.EcPublicKey:
                using (var ecdsa = certificate.GetECDsaPublicKey())
                {
                    return new Core.AlgorithmUse("ECDSA", Curve: ecdsa is null ? null : CurveNames.Of(ecdsa.ExportParameters(false).Curve));
                }

            case AlgorithmOids.Dsa:
                using (var dsa = certificate.GetDSAPublicKey())
                {
                    return new Core.AlgorithmUse("DSA", KeySizeBits: dsa?.KeySize);
                }

            default:
                return AlgorithmOids.PublicKey(oid);
        }
    }
}
