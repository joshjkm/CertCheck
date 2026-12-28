using System.Collections.Concurrent;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;

namespace CertCheck.Core.Revocation;

/// <summary>
/// Checks whether the certificates of a chain have been revoked, the way clients do: a stapled OCSP response first (TLS
/// only), then the OCSP responder named in the certificate, then its CRL (plus delta CRL). Every response and CRL is
/// parsed and validated with OpenSSL; only the HTTP transfer is done by .NET.
/// </summary>
/// <param name="transport">The network access; when null, only a stapled OCSP response is evaluated.</param>
public sealed class RevocationChecker(IRevocationTransport? transport)
{
    /// <summary>Checks every certificate in <paramref name="chain"/> except self-signed trust anchors.</summary>
    /// <param name="chain">The chain, end-entity first, each certificate followed by its issuer (see
    /// <see cref="ChainAnalysis.ResolveChain"/>).</param>
    /// <param name="stapledOcspResponse">The stapled DER OCSP response for the end-entity certificate, if any.</param>
    /// <param name="cancellationToken">Cancels the network requests.</param>
    /// <returns>The revocation status of each certificate checked.</returns>
    public Task<RevocationReport> CheckAsync(IReadOnlyList<OsslCertificate> chain, byte[]? stapledOcspResponse = null,
        CancellationToken cancellationToken = default) =>
        CheckAsync([new CheckedChain(chain, false, false)], stapledOcspResponse, cancellationToken);

    /// <summary>
    /// Checks an analyzed chain and the cross-signed paths clients may use (see
    /// <see cref="ChainAnalysis.CrossSignedPaths"/>): the one that is sent or exported
    /// (<see cref="CrossSignedPath.IsIncluded"/>) and, for a chain a server sent, every usable one
    /// (<see cref="CrossSignedPath.IsUsable"/>: current and within path length limits).
    /// </summary>
    /// <remarks>
    /// A cross-signed copy is checked with the CA that cross-signed it, whose answer clients that build the chain
    /// through the copy rely on. Each certificate is checked once; trust anchors (self-signed roots, and the trusted
    /// certificate a chain ends at) are not checked.
    /// </remarks>
    /// <param name="analysis">The chain analysis.</param>
    /// <param name="supplied">The certificates that were analyzed (see
    /// <see cref="ChainAnalysis.ResolveChain"/>).</param>
    /// <param name="stapledOcspResponse">The stapled DER OCSP response for the end-entity certificate, if any.</param>
    /// <param name="cancellationToken">Cancels the network requests.</param>
    /// <returns>The revocation status of each certificate checked.</returns>
    public Task<RevocationReport> CheckAsync(ChainAnalysis analysis, IReadOnlyList<OsslCertificate> supplied, byte[]? stapledOcspResponse = null,
        CancellationToken cancellationToken = default)
    {
        var chain = analysis.ResolveChain(supplied);
        var chains = new List<CheckedChain>
        {
            new(chain, false, analysis.Chain.Count > 0 && chain.Count == analysis.Chain.Count && analysis.Chain[^1].IsTrustedRoot),
        };

        // Paths that are expired, not yet valid or beyond a path length limit are left out: clients cannot use them,
        // whatever the CA says.
        var used = analysis.CrossSignedPaths
            .Where(p => p.IsIncluded || (analysis.SourceKind == ChainSourceKind.ServerSent && p.IsUsable))
            .ToList();
        var resolved = analysis.ResolveCrossSignedPaths(supplied, used);
        for (var i = 0; i < used.Count; i++)
        {
            var complete = resolved[i].Count == analysis.CrossSignedPathCertificates(used[i]).Count;
            chains.Add(new CheckedChain(resolved[i], true, complete && used[i].RootTrusted));
        }

        return CheckAsync(chains, stapledOcspResponse, cancellationToken);
    }

    /// <summary>
    /// Checks each certificate of the chains once, in parallel, skipping trust anchors, and collects the results.
    /// </summary>
    /// <param name="chains">The chain (its first certificate is the end-entity), then any cross-signed paths.</param>
    /// <param name="stapledOcspResponse">The stapled DER OCSP response for the end-entity certificate, if any.</param>
    /// <param name="cancellationToken">Cancels the network requests.</param>
    private async Task<RevocationReport> CheckAsync(List<CheckedChain> chains, byte[]? stapledOcspResponse, CancellationToken cancellationToken)
    {
        OpenSsl.EnsureAvailable();
        var now = DateTimeOffset.UtcNow;
        var network = transport is null ? null : new SharedCrlTransport(transport);
        var checks = new List<Task<RevocationResult>>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var c = 0; c < chains.Count; c++)
        {
            var (chain, crossSigned, endsAtTrustAnchor) = chains[c];
            for (var i = 0; i < chain.Count; i++)
            {
                // Trust anchors are trusted directly; revocation does not apply to them.
                if (chain[i].Info.IsSelfSigned || (endsAtTrustAnchor && i == chain.Count - 1) || !seen.Add(chain[i].Sha256Fingerprint))
                {
                    continue;
                }

                var certificate = chain[i];
                var issuerChain = chain.Skip(i + 1).ToList();
                var isEndEntity = c == 0 && i == 0;
                var place = !crossSigned ? Place.Chain : i == 0 ? Place.CrossSignedCopy : Place.CrossSignedPath;
                var staple = isEndEntity ? stapledOcspResponse : null;
                checks.Add(Task.Run(() => CheckOneAsync(network, certificate, issuerChain, isEndEntity, place, staple, now, cancellationToken), cancellationToken));
            }
        }

        var results = await Task.WhenAll(checks).ConfigureAwait(false);
        return new RevocationReport(results, now);
    }

    /// <summary>
    /// Checks one certificate: the stapled OCSP response (end-entity only), then each OCSP responder, then each CRL,
    /// stopping at the first definitive answer.
    /// </summary>
    private static async Task<RevocationResult> CheckOneAsync(IRevocationTransport? network, OsslCertificate certificate, List<OsslCertificate> issuerChain,
        bool isEndEntity, Place place, byte[]? staple, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var info = certificate.Info;
        var attempts = new List<RevocationAttempt>();
        RevocationResult Result(RevocationStatus status, string? note = null) => new()
        {
            Fingerprint = info.Sha256Fingerprint,
            Name = info.DisplayName,
            IsEndEntity = isEndEntity,
            IsCrossSigned = place != Place.Chain,
            Status = status,
            Attempts = attempts,
            Note = note,
        };

        if (issuerChain.Count == 0)
        {
            return Result(RevocationStatus.NotChecked, place switch
            {
                Place.CrossSignedCopy =>
                    $"'{info.IssuerDisplayName}', the CA that signed this cross-signed certificate, is neither supplied nor a known root, so its revocation status cannot be checked.",
                Place.CrossSignedPath =>
                    $"'{info.IssuerDisplayName}', the CA that issued it in the cross-signed path, is neither supplied nor a known root, so its revocation status cannot be checked.",
                _ => "The certificate of the CA that issued it is missing, so its revocation status cannot be checked. Add or fetch the missing intermediate first.",
            });
        }

        var issuer = issuerChain[0];
        if (staple is not null)
        {
            var stapled = OcspClient.Evaluate(staple, certificate, issuerChain, RevocationMethod.StapledOcsp, "sent by the server", now);
            attempts.Add(stapled);
            if (stapled.IsDefinitive)
            {
                return Result(stapled.Status);
            }
        }

        if (network is null)
        {
            return Result(RevocationStatus.NotChecked);
        }

        if (info.OcspUrls.Count == 0 && info.CrlUrls.Count == 0)
        {
            return Result(attempts.Count > 0 ? RevocationStatus.Unknown : RevocationStatus.NoInformation);
        }

        foreach (var url in info.OcspUrls)
        {
            var attempt = await TryAsync(RevocationMethod.Ocsp, url, async uri =>
            {
                var request = OcspClient.CreateRequest(certificate, issuer);
                var response = await network.PostOcspAsync(uri, request, cancellationToken).ConfigureAwait(false);
                return OcspClient.Evaluate(response, certificate, issuerChain, RevocationMethod.Ocsp, url, now);
            }, cancellationToken).ConfigureAwait(false);
            attempts.Add(attempt);
            if (attempt.IsDefinitive)
            {
                return Result(attempt.Status);
            }
        }

        foreach (var url in info.CrlUrls)
        {
            var attempt = await TryAsync(RevocationMethod.Crl, url, async uri =>
            {
                var data = await network.GetCrlAsync(uri, cancellationToken).ConfigureAwait(false);
                return CrlEvaluator.Evaluate(data, certificate, issuer, RevocationMethod.Crl, url, now);
            }, cancellationToken).ConfigureAwait(false);
            attempts.Add(attempt);
            if (attempt.IsDefinitive)
            {
                // A delta CRL can only change "not revoked" or a certificate hold; any other revocation is permanent.
                var status = attempt is { Status: RevocationStatus.Good } or { Status: RevocationStatus.Revoked, ReasonCode: 6 }
                    ? await ApplyDeltaCrlAsync(network, attempt, certificate, issuer, attempts, now, cancellationToken).ConfigureAwait(false)
                    : attempt.Status;
                return Result(status);
            }
        }

        return Result(RevocationStatus.Unknown);
    }

    /// <summary>
    /// Consults the delta CRL after a complete CRL's answer that it can change: not revoked, or on hold. Its addresses are
    /// in the Freshest CRL extension of the certificate, of the complete CRL (as Active Directory Certificate Services
    /// publishes them), or of both.
    /// </summary>
    private static async Task<RevocationStatus> ApplyDeltaCrlAsync(IRevocationTransport network, RevocationAttempt baseCrl, OsslCertificate certificate,
        OsslCertificate issuer, List<RevocationAttempt> attempts, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var published = baseCrl.FreshestCrl.SelectMany(p => p.Names)
            .Where(n => n.StartsWith("URI:", StringComparison.Ordinal))
            .Select(n => n["URI:".Length..]);
        foreach (var url in certificate.Info.DeltaCrlUrls.Concat(published).Distinct(StringComparer.Ordinal))
        {
            var delta = await TryAsync(RevocationMethod.DeltaCrl, url, async uri =>
            {
                var data = await network.GetCrlAsync(uri, cancellationToken).ConfigureAwait(false);
                return CrlEvaluator.Evaluate(data, certificate, issuer, RevocationMethod.DeltaCrl, url, now, baseCrl);
            }, cancellationToken).ConfigureAwait(false);
            attempts.Add(delta);
            if (!delta.IsDefinitive)
            {
                continue;
            }

            if (delta.Status == RevocationStatus.Revoked)
            {
                return RevocationStatus.Revoked;
            }

            var holdReleased = baseCrl is { Status: RevocationStatus.Revoked, ReasonCode: 6 } && delta.ReasonCode == 8;
            return holdReleased ? RevocationStatus.Good : baseCrl.Status;
        }

        return baseCrl.Status;
    }

    /// <summary>
    /// Runs one attempt against an HTTP or HTTPS address. LDAP and other addresses are skipped, and any failure other
    /// than the caller's cancellation becomes an Unknown attempt.
    /// </summary>
    private static async Task<RevocationAttempt> TryAsync(RevocationMethod method, string url, Func<Uri, Task<RevocationAttempt>> action,
        CancellationToken cancellationToken)
    {
        if (url.StartsWith("ldap", StringComparison.OrdinalIgnoreCase))
        {
            return new RevocationAttempt(method, url, RevocationStatus.Unknown, "Skipped: LDAP addresses are not supported");
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return new RevocationAttempt(method, url, RevocationStatus.Unknown, "Skipped: not an HTTP address");
        }

        try
        {
            return await action(uri).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var verb = method == RevocationMethod.Ocsp ? "Request failed" : "Download failed";
            return new RevocationAttempt(method, url, RevocationStatus.Unknown, $"{verb}: {ex.Message.TrimEnd('.')}");
        }
    }

    /// <summary>A chain or cross-signed path to check.</summary>
    /// <param name="Chain">Each certificate followed by its issuer.</param>
    /// <param name="CrossSigned">True for a cross-signed path (its first certificate is the copy).</param>
    /// <param name="EndsAtTrustAnchor">True when the last certificate is one this computer trusts directly, which is
    /// not checked.</param>
    private sealed record CheckedChain(IReadOnlyList<OsslCertificate> Chain, bool CrossSigned, bool EndsAtTrustAnchor);

    /// <summary>
    /// Where a checked certificate is: in the chain, the cross-signed copy, or above it in its cross-signed path.
    /// </summary>
    private enum Place
    {
        /// <summary>A certificate of the chain itself.</summary>
        Chain,
        /// <summary>The cross-signed copy that starts a cross-signed path.</summary>
        CrossSignedCopy,
        /// <summary>A certificate above the copy in its cross-signed path.</summary>
        CrossSignedPath,
    }

    /// <summary>
    /// Shares CRL downloads between the certificates of one check (e.g. two copies cross-signed by the same CA). OCSP
    /// requests are passed straight through.
    /// </summary>
    /// <param name="inner">The transport that does the network requests.</param>
    private sealed class SharedCrlTransport(IRevocationTransport inner) : IRevocationTransport
    {
        /// <summary>The CRL downloads by URL, each started once and shared by all callers, failures included.</summary>
        private readonly ConcurrentDictionary<string, Lazy<Task<byte[]>>> _crls = new(StringComparer.Ordinal);

        /// <inheritdoc />
        public Task<byte[]> PostOcspAsync(Uri responder, byte[] request, CancellationToken cancellationToken) =>
            inner.PostOcspAsync(responder, request, cancellationToken);

        /// <inheritdoc />
        public Task<byte[]> GetCrlAsync(Uri location, CancellationToken cancellationToken) =>
            _crls.GetOrAdd(location.AbsoluteUri, _ => new Lazy<Task<byte[]>>(() => inner.GetCrlAsync(location, cancellationToken))).Value;
    }
}
