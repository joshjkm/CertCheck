using CertCheck.Core.Interop;

namespace CertCheck.Core;

/// <summary>Information about the OpenSSL library CertCheck is bound to.</summary>
public static class OpenSsl
{
    private static readonly Lazy<OpenSslStatus> LazyStatus = new(Probe, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// Gets whether OpenSSL is usable, and which version and files are loaded; OpenSSL is loaded once, on first access.
    /// </summary>
    public static OpenSslStatus Status => LazyStatus.Value;

    /// <summary>Throws a descriptive exception if OpenSSL is not usable.</summary>
    /// <exception cref="InvalidOperationException">
    /// OpenSSL could not be loaded or is older than 3.0; the message says why.
    /// </exception>
    public static void EnsureAvailable()
    {
        var status = Status;
        if (!status.IsAvailable)
        {
            throw new InvalidOperationException(status.Error);
        }
    }

    /// <summary>
    /// Loads OpenSSL and reads its version; every failure, including an exception, becomes an unavailable status.
    /// </summary>
    private static OpenSslStatus Probe()
    {
        if (!NativeLibraryResolver.TryEnsureLoaded(out var error))
        {
            return new OpenSslStatus(false, null, 0, null, null, error);
        }

        try
        {
            var number = (ulong)LibCrypto.OpenSSL_version_num().Value;
            var text = MemoryBio.PtrToString(LibCrypto.OpenSSL_version(LibCrypto.OPENSSL_VERSION)) ?? "OpenSSL";
            if (number < 0x30000000UL)
            {
                return new OpenSslStatus(false, text, number, NativeLibraryResolver.CryptoPath, NativeLibraryResolver.SslPath,
                    $"{text} is too old. CertCheck requires OpenSSL 3.0 or later.");
            }

            return new OpenSslStatus(true, text, number, NativeLibraryResolver.CryptoPath, NativeLibraryResolver.SslPath, null);
        }
        catch (Exception ex)
        {
            return new OpenSslStatus(false, null, 0, NativeLibraryResolver.CryptoPath, NativeLibraryResolver.SslPath, ex.Message);
        }
    }
}

/// <summary>Whether OpenSSL could be loaded, and which version and library files are in use.</summary>
/// <param name="IsAvailable">Whether OpenSSL 3+ was loaded successfully.</param>
/// <param name="VersionText">
/// The version text, e.g. "OpenSSL 3.5.5 27 Jan 2026"; null when it could not be read.
/// </param>
/// <param name="VersionNumber">The OPENSSL_VERSION_NUMBER (0xMNN00PP0L); 0 when it could not be read.</param>
/// <param name="CryptoLibraryPath">The path of the libcrypto that was loaded.</param>
/// <param name="SslLibraryPath">The path of the libssl that was loaded.</param>
/// <param name="Error">Why OpenSSL is unavailable, or null when it is available.</param>
public sealed record OpenSslStatus(
    bool IsAvailable,
    string? VersionText,
    ulong VersionNumber,
    string? CryptoLibraryPath,
    string? SslLibraryPath,
    string? Error)
{
    /// <summary>Gets the major version, from the top four bits of <see cref="VersionNumber"/>.</summary>
    public int MajorVersion => (int)((VersionNumber >> 28) & 0xF);
}
