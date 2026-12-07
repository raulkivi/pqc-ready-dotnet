using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>Reads X.509 certificates from PEM, DER and password-less PKCS#12 files. Never exports private keys.</summary>
public static class CertificateFileScanner
{
    public const string PasswordProtected = "password-protected";
    public const string Unreadable = "unreadable";

    private static readonly HashSet<string> Pkcs12Extensions = new([".pfx", ".p12"], StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> DerExtensions = new([".crt", ".cer", ".der"], StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<CertificateRecord> Scan(string fullPath, FindingLocation location)
    {
        var extension = Path.GetExtension(fullPath);
        if (Pkcs12Extensions.Contains(extension))
        {
            return ScanPkcs12(fullPath, location);
        }

        var bytes = File.ReadAllBytes(fullPath);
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

    private static List<CertificateRecord> ScanPkcs12(string fullPath, FindingLocation location)
    {
        // Ephemeral keys keep the private key out of any key store; macOS rejects the flag, so its keys go to a temporary keychain that Dispose removes.
        var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
        foreach (var password in new[] { null, string.Empty })
        {
            try
            {
                var collection = X509CertificateLoader.LoadPkcs12CollectionFromFile(fullPath, password, flags);
                try
                {
                    return collection.Select(certificate => Describe(certificate, location, "PKCS12")).ToList();
                }
                finally
                {
                    foreach (var certificate in collection)
                    {
                        certificate.Dispose();
                    }
                }
            }
            catch (CryptographicException)
            {
                // Wrong password or not PKCS#12; the empty password is tried next.
            }
        }

        return [new CertificateRecord(location, "PKCS12", Problem: PasswordProtected)];
    }

    private static CertificateRecord LoadOrProblem(Func<X509Certificate2> load, FindingLocation location, string format)
    {
        try
        {
            using var certificate = load();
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
