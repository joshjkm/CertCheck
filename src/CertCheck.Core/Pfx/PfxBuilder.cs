using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Pfx;

/// <summary>Encryption profile for PFX / PKCS#12 files.</summary>
public enum PfxCompatibility
{
    /// <summary>
    /// AES-256-CBC with PBKDF2 and an HMAC-SHA256 MAC. Windows 10 1709+/Server 2019+, OpenSSL 1.1+, Java 11+.
    /// </summary>
    Modern,

    /// <summary>
    /// 3DES (pbeWithSHAAnd3-KeyTripleDES-CBC) with an HMAC-SHA1 MAC. Windows Server 2012 R2/2016 and older systems.
    /// </summary>
    Legacy,
}

/// <summary>What to put in a PFX file, and how to protect it.</summary>
public sealed record PfxRequest
{
    /// <summary>Gets the private key.</summary>
    public required OsslPrivateKey PrivateKey { get; init; }
    /// <summary>Gets the certificate; it must match <see cref="PrivateKey"/>.</summary>
    public required OsslCertificate Certificate { get; init; }

    /// <summary>
    /// Gets the issuer certificates in order (nearest issuer first), optionally ending with the root.
    /// </summary>
    public IReadOnlyList<OsslCertificate> Chain { get; init; } = [];

    /// <summary>Gets the password that encrypts the PFX and protects its integrity MAC.</summary>
    public required string Password { get; init; }

    /// <summary>Gets the friendly name shown by the Windows certificate manager and IIS, or null for none.</summary>
    public string? FriendlyName { get; init; }

    /// <summary>Gets the encryption profile.</summary>
    public PfxCompatibility Compatibility { get; init; } = PfxCompatibility.Modern;
}

/// <summary>What a PFX file contains (read back with OpenSSL).</summary>
/// <param name="Certificate">The certificate that belongs to the key, or null when there is none.</param>
/// <param name="Key">The details of the private key, or null when there is none.</param>
/// <param name="CaCertificates">The other certificates (the chain).</param>
/// <param name="KeyMatchesCertificate">Whether the private key matches the certificate.</param>
public sealed record PfxContents(
    CertificateInfo? Certificate,
    KeyDetails? Key,
    IReadOnlyList<CertificateInfo> CaCertificates,
    bool KeyMatchesCertificate);

/// <summary>Creates and inspects PKCS#12 (PFX) files with OpenSSL.</summary>
public static unsafe class PfxBuilder
{
    /// <summary>
    /// Iteration count of <see cref="PfxCompatibility.Modern"/> for the encryption key derivations and the MAC. Higher
    /// slows down guessing the password of a stolen PFX, but importers limit it: .NET's X509CertificateLoader refuses
    /// more than 300,000 by default.
    /// </summary>
    internal const int ModernIterations = 100_000;

    /// <summary>
    /// Iteration count of <see cref="PfxCompatibility.Legacy"/> (OpenSSL's default): the systems it is for are old or
    /// slow, and 3DES with SHA-1 stays weak whatever the count.
    /// </summary>
    internal const int LegacyIterations = 2048;

    /// <summary>
    /// Builds a password-protected PFX from the key, certificate and chain, with a SHA-256 MAC for
    /// <see cref="PfxCompatibility.Modern"/> and a SHA-1 MAC for <see cref="PfxCompatibility.Legacy"/>.
    /// </summary>
    /// <param name="request">What to put in the PFX.</param>
    /// <returns>The DER-encoded PFX.</returns>
    /// <exception cref="InvalidOperationException">The private key does not match the certificate.</exception>
    /// <exception cref="OpenSslException">OpenSSL could not build or encode the PFX.</exception>
    public static byte[] Build(PfxRequest request)
    {
        OpenSsl.EnsureAvailable();
        ArgumentNullException.ThrowIfNull(request.Password);
        if (!request.Certificate.MatchesPrivateKey(request.PrivateKey))
        {
            throw new InvalidOperationException("The private key does not match the certificate; a PFX would not work.");
        }

        LibCrypto.ERR_clear_error();
        using var ca = BorrowedStack.Create();
        foreach (var certificate in request.Chain)
        {
            ca.Push(certificate.Handle);
        }

        var nid = request.Compatibility == PfxCompatibility.Modern
            ? LibCrypto.NID_aes_256_cbc
            : LibCrypto.NID_pbe_WithSHA1And3_Key_TripleDES_CBC;

        var iterations = request.Compatibility == PfxCompatibility.Modern ? ModernIterations : LegacyIterations;

        // mac_iter = -1 omits the MAC so it can be added explicitly with a known digest below.
        using var p12 = LibCrypto.PKCS12_create(request.Password, string.IsNullOrWhiteSpace(request.FriendlyName) ? null : request.FriendlyName,
            request.PrivateKey.Handle, request.Certificate.Handle, ca, nid, nid, iterations, -1, 0);
        if (p12.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to create the PFX");
        }

        var md = request.Compatibility == PfxCompatibility.Modern ? LibCrypto.EVP_sha256() : LibCrypto.EVP_sha1();
        if (LibCrypto.PKCS12_set_mac(p12, request.Password, -1, 0, 0, iterations, md) != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to add the PFX integrity MAC");
        }

        var length = LibCrypto.i2d_PKCS12(p12, null);
        if (length <= 0)
        {
            throw OpenSslException.FromErrorQueue("Unable to encode the PFX");
        }

        var buffer = new byte[length];
        fixed (byte* p = buffer)
        {
            var cursor = p;
            LibCrypto.i2d_PKCS12(p12, &cursor);
        }

        // The stack only borrowed the chain's certificate pointers: keep their owners alive until OpenSSL is done.
        GC.KeepAlive(request);
        return buffer;
    }

    /// <summary>Opens a PFX with OpenSSL and reports its contents.</summary>
    /// <param name="pfx">The DER-encoded PFX.</param>
    /// <param name="password">The PFX password.</param>
    /// <returns>The certificate, key details and other certificates in the PFX.</returns>
    /// <exception cref="PassphraseRequiredException">The password is wrong.</exception>
    /// <exception cref="OpenSslException">The data is not a PFX, or its contents could not be read.</exception>
    public static PfxContents Read(ReadOnlySpan<byte> pfx, string password)
    {
        OpenSsl.EnsureAvailable();
        LibCrypto.ERR_clear_error();
        Pkcs12Handle p12;
        fixed (byte* p = pfx)
        {
            var cursor = p;
            p12 = LibCrypto.d2i_PKCS12(0, &cursor, new CLong(pfx.Length));
        }

        using (p12)
        {
            if (p12.IsInvalid)
            {
                throw OpenSslException.FromErrorQueue("The file is not a valid PFX / PKCS#12 file");
            }

            if (LibCrypto.PKCS12_verify_mac(p12, password, -1) != 1)
            {
                LibCrypto.ERR_clear_error();
                throw new PassphraseRequiredException("The PFX password is incorrect.", true);
            }

            nint keyPtr = 0, certPtr = 0, caPtr = 0;
            if (LibCrypto.PKCS12_parse(p12, password, &keyPtr, &certPtr, &caPtr) != 1)
            {
                throw OpenSslException.FromErrorQueue("Unable to read the PFX contents");
            }

            using var key = keyPtr == 0 ? null : new EvpPkeyHandle(keyPtr, ownsHandle: true);
            using var certificate = certPtr == 0 ? null : OsslCertificate.TakeOwnership(certPtr);
            var caInfos = new List<CertificateInfo>();
            if (caPtr != 0)
            {
                var count = LibCrypto.OPENSSL_sk_num(caPtr);
                var next = 0;
                try
                {
                    while (next < count)
                    {
                        using var ca = OsslCertificate.TakeOwnership(LibCrypto.OPENSSL_sk_value(caPtr, next++));
                        caInfos.Add(ca.Info);
                    }
                }
                finally
                {
                    // If reading a certificate failed, free the ones not yet handed over, then the stack itself.
                    while (next < count)
                    {
                        LibCrypto.X509_free(LibCrypto.OPENSSL_sk_value(caPtr, next++));
                    }

                    LibCrypto.OPENSSL_sk_free(caPtr);
                }
            }

            KeyDetails? keyDetails = key is null ? null : KeyInspector.Describe(key);
            var matches = key is not null && certificate is not null && LibCrypto.X509_check_private_key(certificate.Handle, key) == 1;
            LibCrypto.ERR_clear_error();
            return new PfxContents(certificate?.Info, keyDetails, caInfos, matches);
        }
    }
}
