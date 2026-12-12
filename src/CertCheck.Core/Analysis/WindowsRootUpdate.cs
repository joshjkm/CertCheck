using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Certificates;

namespace CertCheck.Core.Analysis;

/// <summary>Supplies trusted roots that the operating system can fetch on demand.</summary>
internal interface IOnDemandRootSource
{
    /// <summary>
    /// Asks the operating system for the trusted root it anchors <paramref name="certificate"/> to (the certificate
    /// itself when it is a trusted root). May use the network.
    /// </summary>
    /// <param name="certificate">The certificate to anchor.</param>
    /// <returns>The DER encoding of the root, or null when the operating system trusts none.</returns>
    byte[]? FindTrustedRoot(OsslCertificate certificate);
}

/// <summary>
/// Windows' automatic root certificates update. Windows keeps only part of Microsoft's Trusted Root Program on
/// disk and downloads a root from Windows Update the first time a chain needs it, so listing the certificate
/// store misses roots this computer hasn't used yet. Building a chain with the Windows chain engine (through
/// <see cref="X509Chain"/>) triggers that download.
/// </summary>
/// <remarks>
/// Downloads have to stay enabled: with <see cref="X509ChainPolicy.DisableCertificateDownloads"/> set, Windows
/// doesn't fetch roots either. So the chain engine may also follow the certificate's AIA "CA Issuers" URLs. Only
/// the root at the end of the chain is used; OpenSSL still does every check. Revocation checking is off, and the
/// "Turn off Automatic Root Certificates Update" policy is respected by Windows itself.
/// </remarks>
[SupportedOSPlatform("windows")]
internal sealed class WindowsRootUpdate : IOnDemandRootSource
{
    /// <summary>The time limit for each download, so an offline lookup doesn't hold up the analysis for long.</summary>
    private static readonly TimeSpan RetrievalTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The chain statuses that mean Windows doesn't anchor the chain at a trusted root.</summary>
    private const X509ChainStatusFlags NotAnchored = X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain |
                                                     X509ChainStatusFlags.ExplicitDistrust | X509ChainStatusFlags.Cyclic;

    /// <inheritdoc />
    public byte[]? FindTrustedRoot(OsslCertificate certificate)
    {
        using var target = X509CertificateLoader.LoadCertificate(certificate.ToDer());
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.UrlRetrievalTimeout = RetrievalTimeout;

        // The return value folds in problems that don't matter here (expiry, usage), so read the status instead.
        chain.Build(target);
        try
        {
            var status = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (all, s) => all | s.Status);
            var elements = chain.ChainElements;
            if ((status & NotAnchored) != 0 || elements.Count == 0)
            {
                return null;
            }

            return elements[elements.Count - 1].Certificate.RawData;
        }
        finally
        {
            foreach (var element in chain.ChainElements)
            {
                element.Certificate.Dispose();
            }
        }
    }
}
