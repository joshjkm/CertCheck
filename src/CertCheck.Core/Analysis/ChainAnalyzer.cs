using System.Globalization;
using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>Options for <see cref="ChainAnalyzer.Analyze"/>.</summary>
public sealed record ChainAnalysisOptions
{
    /// <summary>
    /// Gets where the certificates came from, which decides how order and extra certificates are reported.
    /// </summary>
    public ChainSourceKind SourceKind { get; init; } = ChainSourceKind.UserSupplied;

    /// <summary>Gets the host names or IP addresses the end-entity certificate must be valid for.</summary>
    public IReadOnlyList<string> HostNames { get; init; } = [];

    /// <summary>Gets the evaluation time, or null for the current time.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>Gets the number of days before expiry from which a certificate is reported as expiring soon.</summary>
    public int ExpiringSoonDays { get; init; } = 30;
}

/// <summary>
/// Reconstructs and validates a certificate chain: finds the end-entity certificate (using the private key when
/// supplied), links each certificate to its issuer by name and signature, detects missing / wrong / extra / duplicate /
/// out-of-order certificates, and cross-checks the result with OpenSSL's verifier.
/// </summary>
/// <param name="trustStore">
/// The trusted roots that anchor chains; also supplies Mozilla's root list for cross-checks.
/// </param>
public sealed partial class ChainAnalyzer(ITrustStore trustStore)
{
    /// <summary>The most issuer steps followed up from a certificate.</summary>
    private const int MaxDepth = 12;

    /// <summary>
    /// The most certificates one analysis looks at while searching for the ways up from candidate issuers and
    /// cross-signed copies. Real chains need a few dozen at most.
    /// </summary>
    private const int MaxSearch = 2000;

    /// <summary>Gets the trusted roots that anchor chains.</summary>
    public ITrustStore TrustStore { get; } = trustStore;

    /// <summary>
    /// Analyzes <paramref name="certificates"/>: reconstructs the chain from the end-entity certificate up to a root,
    /// checks the order, the private key, each certificate and the host names, and cross-checks the result with
    /// OpenSSL's verifier.
    /// </summary>
    /// <param name="certificates">
    /// The certificates as supplied, or in the order the server sent them (end-entity first).
    /// </param>
    /// <param name="privateKey">The private key to match with the certificates, or null.</param>
    /// <param name="options">The analysis options, or null for the defaults.</param>
    /// <param name="cancellationToken">
    /// Stops the search for a chain, and waiting for the operating system's root lookup (see
    /// <see cref="ITrustStore.TryAddSystemRoot"/>).
    /// </param>
    /// <returns>The analysis.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public ChainAnalysis Analyze(IReadOnlyList<OsslCertificate> certificates, OsslPrivateKey? privateKey, ChainAnalysisOptions? options = null,
        CancellationToken cancellationToken = default) =>
        new AnalysisRun(this, privateKey, options ?? new ChainAnalysisOptions(), cancellationToken).Run(certificates);

    /// <summary>
    /// Builds the analysis of an input without certificates, which has only <paramref name="findings"/>.
    /// </summary>
    private static ChainAnalysis Empty(ChainSourceKind kind, List<Finding> findings, ITrustStore trustStore, PublicRootList? publicRoots) => new()
    {
        SourceKind = kind,
        SuppliedCertificates = [],
        Chain = [],
        UnusedCertificates = [],
        Findings = findings,
        IsComplete = false,
        IsTrusted = false,
        IsOutOfOrder = false,
        OpenSslVerifyResult = "not run",
        OpenSslVerified = false,
        TrustStore = trustStore,
        PublicRoots = publicRoots,
    };

    /// <summary>
    /// Picks the end-entity certificate without a key, or when the key is that of a CA certificate that issued another
    /// supplied one: the certificate that does not issue any other supplied certificate, preferring non-CA certificates
    /// and earlier positions.
    /// </summary>
    private static OsslCertificate GuessEndEntity(List<Supplied> unique, IssuerSearch search)
    {
        var bottom = unique.Where(s => !IssuesAnother(s.Certificate, unique, search)).ToList();
        return (bottom.FirstOrDefault(s => !s.Certificate.Info.IsCertificateAuthority)
                ?? bottom.FirstOrDefault()
                ?? unique[0]).Certificate;
    }

    /// <summary>
    /// Returns whether <paramref name="candidate"/> issued (and signed) another supplied certificate that is not
    /// self-signed.
    /// </summary>
    private static bool IssuesAnother(OsslCertificate candidate, List<Supplied> unique, IssuerSearch search) => unique.Any(other =>
        !ReferenceEquals(other.Certificate, candidate) &&
        other.Certificate.IssuerNameEquals(candidate) &&
        !other.Certificate.Info.IsSelfSigned &&
        search.Check(other.Certificate, candidate).SignatureValid);

    /// <summary>
    /// What the searches of one analysis share, so that many certificates that all issue each other can't make it slow:
    /// the issuer checks already made, and a limit on the certificates looked at.
    /// </summary>
    /// <param name="cancellationToken">Stops the searches.</param>
    private sealed class IssuerSearch(CancellationToken cancellationToken)
    {
        private readonly Dictionary<(OsslCertificate Certificate, OsslCertificate Issuer), IssuerCheck> _checks = [];
        private int _budget = MaxSearch;

        /// <summary>Checks whether <paramref name="issuer"/> issued <paramref name="certificate"/>, once for each pair.</summary>
        /// <exception cref="OperationCanceledException">The analysis was cancelled.</exception>
        public IssuerCheck Check(OsslCertificate certificate, OsslCertificate issuer)
        {
            if (!_checks.TryGetValue((certificate, issuer), out var check))
            {
                cancellationToken.ThrowIfCancellationRequested();
                _checks[(certificate, issuer)] = check = certificate.CheckIssuedBy(issuer);
            }

            return check;
        }

        /// <summary>Counts a certificate looked at; returns false when the analysis has reached its limit.</summary>
        /// <exception cref="OperationCanceledException">The analysis was cancelled.</exception>
        public bool TryStep()
        {
            cancellationToken.ThrowIfCancellationRequested();
            return --_budget >= 0;
        }
    }

    /// <summary>How far a candidate issuer leads (see <see cref="ChooseIssuer"/>), worst first.</summary>
    private enum Reach
    {
        /// <summary>
        /// Every way up exceeds a path length limit. Clients reject it, so it ranks below one that can't be resolved
        /// offline.
        /// </summary>
        BreaksLimit,
        /// <summary>
        /// No root is reached: an issuer can't be found without asking the operating system, or the search stops.
        /// </summary>
        Nowhere,
        /// <summary>A root that is neither trusted here nor in Mozilla's list.</summary>
        UntrustedRoot,
        /// <summary>A root in Mozilla's list.</summary>
        PublicRoot,
        /// <summary>A root this computer trusts.</summary>
        TrustedRoot,
    }

    /// <summary>A way up from a candidate issuer, compared by what clients make of it: the greater one is better.</summary>
    /// <param name="Reach">How far it leads.</param>
    /// <param name="IsCurrent">Whether every certificate on it is within its validity period.</param>
    /// <param name="IsDistrusted">Whether this computer explicitly distrusts a certificate on it.</param>
    /// <param name="NotAfter">When the first certificate on it expires.</param>
    /// <param name="Last">The certificate it ends at: a root, or the last one that could be followed.</param>
    private readonly record struct WayUp(Reach Reach, bool IsCurrent, bool IsDistrusted, DateTimeOffset NotAfter, OsslCertificate Last) : IComparable<WayUp>
    {
        /// <summary>
        /// Returns whether to follow this way up, through supplied certificates, although a root in Mozilla's list issued
        /// the same certificate directly: when it leads to a root this computer trusts, or clients can't use the direct
        /// root (expired, distrusted or beyond its path length limit) and this way up is better.
        /// </summary>
        /// <param name="direct">The way up that ends at that root.</param>
        public bool IsPreferredTo(WayUp direct) => Reach == Reach.TrustedRoot ||
            ((direct.Reach == Reach.BreaksLimit || !direct.IsCurrent || direct.IsDistrusted) && CompareTo(direct) > 0);

        /// <inheritdoc />
        public int CompareTo(WayUp other) =>
            (Reach, IsCurrent && !IsDistrusted, !IsDistrusted, NotAfter).CompareTo(
                (other.Reach, other.IsCurrent && !other.IsDistrusted, !other.IsDistrusted, other.NotAfter));
    }

    /// <summary>
    /// Picks the issuer to follow among supplied certificates that all issued the current one: one that leads (through
    /// the other supplied certificates, within their path length limits) to a root this computer trusts, else to a root
    /// in Mozilla's list, else to any root. Of those, one whose way up is current and not explicitly distrusted (e.g. the
    /// renewed version of an expired CA certificate), then the one valid longest, then the first in supplied order.
    /// Before passing over a self-signed
    /// candidate for a cross-signed copy the operating system is asked whether it trusts it, like the walk does when it
    /// reaches a root, so trusted-first still holds.
    /// </summary>
    /// <param name="candidates">
    /// The supplied certificates that issued the current one, with their checks, in supplied order.
    /// </param>
    /// <param name="unique">The supplied certificates, without duplicates.</param>
    /// <param name="used">The fingerprints of the certificates already in the chain.</param>
    /// <param name="publicRoots">Mozilla's root list, or null.</param>
    /// <param name="below">
    /// The number of intermediate CA certificates (not self-issued) between the candidates and the end-entity.
    /// </param>
    /// <param name="now">The evaluation time.</param>
    /// <param name="search">The issuer checks and search limit of the analysis.</param>
    /// <param name="cancellationToken">Stops waiting for the operating system's root lookup.</param>
    /// <returns>The candidate to follow, with its check.</returns>
    private (OsslCertificate, IssuerCheck) ChooseIssuer(List<(OsslCertificate Certificate, IssuerCheck Check)> candidates, List<Supplied> unique,
        HashSet<string> used, PublicRootList? publicRoots, int below, DateTimeOffset now, IssuerSearch search, CancellationToken cancellationToken)
    {
        var ranked = candidates.OrderByDescending(c => BestWayUp(c.Certificate, unique, used, publicRoots, below, now, search)).ToList();
        if (!ranked[0].Certificate.Info.IsSelfSigned)
        {
            foreach (var root in ranked.Skip(1).Where(c => c.Certificate.Info.IsSelfSigned && !TrustStore.IsDistrusted(c.Certificate)))
            {
                if (TrustStore.TryAddSystemRoot(root.Certificate, cancellationToken) && TrustStore.Contains(root.Certificate))
                {
                    return root;
                }
            }
        }

        return ranked[0];
    }

    /// <summary>
    /// Returns whether to follow the supplied cross-signed copy <paramref name="copy"/> although a root in Mozilla's list
    /// issued the same certificate directly (see <see cref="WayUp.IsPreferredTo"/>). Following a copy that leads nowhere
    /// would report an issuer as missing that no client needs. The operating system is asked about the root the copy
    /// leads to, because it can trust that one on demand without trusting the direct root.
    /// </summary>
    /// <param name="copy">The supplied issuer to follow, which is not self-signed.</param>
    /// <param name="direct">The root in Mozilla's list, or the supplied version of it.</param>
    /// <param name="unique">The supplied certificates, without duplicates.</param>
    /// <param name="used">The fingerprints of the certificates already in the chain.</param>
    /// <param name="publicRoots">Mozilla's root list.</param>
    /// <param name="below">
    /// The number of intermediate CA certificates (not self-issued) between the issuer and the end-entity.
    /// </param>
    /// <param name="now">The evaluation time.</param>
    /// <param name="search">The issuer checks and search limit of the analysis.</param>
    /// <param name="cancellationToken">Stops waiting for the operating system's root lookup.</param>
    private bool FollowsCopy(OsslCertificate copy, OsslCertificate direct, List<Supplied> unique, HashSet<string> used, PublicRootList? publicRoots,
        int below, DateTimeOffset now, IssuerSearch search, CancellationToken cancellationToken)
    {
        WayUp Way(OsslCertificate start) => BestWayUp(start, unique, used, publicRoots, below, now, search);
        var way = Way(copy);
        if (way.IsPreferredTo(Way(direct)))
        {
            return true;
        }

        return way.Reach != Reach.BreaksLimit && !way.IsDistrusted && TrustStore.TryAddSystemRoot(way.Last, cancellationToken) &&
               Way(copy).Reach == Reach.TrustedRoot;
    }

    /// <summary>
    /// Returns where following <paramref name="start"/> up through the supplied certificates ends, without asking the
    /// operating system. When several supplied certificates could be the issuer, each is tried and the best way up
    /// counts. A way up that exceeds a path length limit is the worst: clients reject it.
    /// </summary>
    /// <param name="start">The candidate issuer to start from.</param>
    /// <param name="unique">The supplied certificates, without duplicates.</param>
    /// <param name="used">
    /// The fingerprints of the certificates already in the chain, which the search doesn't use.
    /// </param>
    /// <param name="publicRoots">Mozilla's root list, or null.</param>
    /// <param name="below">
    /// The number of intermediate CA certificates (not self-issued) between <paramref name="start"/> and the
    /// end-entity.
    /// </param>
    /// <param name="now">The evaluation time.</param>
    /// <param name="search">The issuer checks and search limit of the analysis.</param>
    private WayUp BestWayUp(OsslCertificate start, List<Supplied> unique, HashSet<string> used, PublicRootList? publicRoots, int below,
        DateTimeOffset now, IssuerSearch search)
    {
        var visited = new HashSet<string>(used, StringComparer.Ordinal);
        return From(start, below, 0);

        // The way up that ends at a certificate.
        WayUp EndAt(Reach reach, OsslCertificate last) => Through(last, new WayUp(reach, true, false, DateTimeOffset.MaxValue, last));

        // A way up with the certificate below it added.
        WayUp Through(OsslCertificate certificate, WayUp above) => new(above.Reach,
            above.IsCurrent && certificate.Info.GetValidity(now) is not (ValidityState.Expired or ValidityState.NotYetValid),
            above.IsDistrusted || TrustStore.IsDistrusted(certificate),
            certificate.Info.NotAfter < above.NotAfter ? certificate.Info.NotAfter : above.NotAfter, above.Last);

        // The best way up from current, depth issuer steps above start.
        WayUp From(OsslCertificate current, int below, int depth)
        {
            if (depth >= MaxDepth || !search.TryStep())
            {
                return EndAt(Reach.Nowhere, current);
            }

            if (TooLong(LimitsOf(current, publicRoots).Certificate, below))
            {
                return EndAt(Reach.BreaksLimit, current);
            }

            if (current.Info.IsSelfSigned)
            {
                return EndAt(TrustStore.Contains(current) ? Reach.TrustedRoot
                    : publicRoots?.ContainsEquivalent(current) == true ? Reach.PublicRoot
                    : Reach.UntrustedRoot, current);
            }

            if (!current.Info.IsSelfIssued)
            {
                below++;
            }

            // Trusted-first, like the walk: a trusted root that issued it ends the way up.
            if (TrustStore.FindIssuer(current) is { } anchor)
            {
                return Through(current, EndAt(TooLong(anchor, below) ? Reach.BreaksLimit : Reach.TrustedRoot, anchor));
            }

            var issuers = unique.Where(s => !visited.Contains(s.Certificate.Sha256Fingerprint) &&
                                            current.IssuerNameEquals(s.Certificate) && search.Check(current, s.Certificate).SignatureValid).ToList();
            // A root in Mozilla's list that issued it, as supplied if it was.
            WayUp? direct = null;
            if (publicRoots?.FindIssuer(current) is { } publicRoot)
            {
                var root = issuers.FirstOrDefault(s => s.Certificate.Info.IsSelfSigned)?.Certificate ?? publicRoot;
                direct = EndAt(TooLong(LimitsOf(root, publicRoots).Certificate, below) ? Reach.BreaksLimit : Reach.PublicRoot, root);
            }

            if (issuers.Count == 0)
            {
                return direct is { } only ? Through(current, only) : EndAt(Reach.Nowhere, current);
            }

            visited.Add(current.Sha256Fingerprint);
            var best = issuers.Select(issuer => From(issuer.Certificate, below, depth + 1)).Max();
            visited.Remove(current.Sha256Fingerprint);
            return Through(current, direct is { } directWay && !best.IsPreferredTo(directWay) ? directWay : best);
        }
    }

    /// <summary>
    /// Returns whether the path length limit of <paramref name="ca"/> allows fewer intermediate CA certificates than
    /// <paramref name="below"/>.
    /// </summary>
    private static bool TooLong(OsslCertificate ca, int below) => ca.Info.PathLength is { } limit && below > limit;

    /// <summary>
    /// Returns the certificate whose Basic Constraints clients apply where <paramref name="certificate"/> is in a
    /// chain: the certificate itself, except for a self-signed root that isn't trusted as supplied. Clients anchor the
    /// chain at their own copy of that root (the same CA: same name and key), which can have another path length limit,
    /// e.g. when an older copy is supplied. That is this computer's copy, else the one in Mozilla's list.
    /// </summary>
    /// <returns>The certificate, and where it came from when it isn't <paramref name="certificate"/>.</returns>
    private (OsslCertificate Certificate, string? From) LimitsOf(OsslCertificate certificate, PublicRootList? publicRoots)
    {
        if (!certificate.Info.IsSelfSigned || TrustStore.Contains(certificate))
        {
            return (certificate, null);
        }

        // A self-signed root's issuer in the trust store is a root with the same name and key.
        if (TrustStore.FindIssuer(certificate) is { } local)
        {
            return (local, TrustStore.Description);
        }

        return publicRoots?.FindEquivalent(certificate) is { } mozilla && mozilla.Sha256Fingerprint != certificate.Sha256Fingerprint
            ? (mozilla, publicRoots.Description)
            : (certificate, null);
    }

    /// <summary>
    /// Returns <paramref name="chain"/> (end-entity first) as clients check its limits: its last certificate is
    /// replaced as <see cref="LimitsOf"/> describes.
    /// </summary>
    private List<CertificateInfo> LimitsAlong(IReadOnlyList<OsslCertificate> chain, PublicRootList? publicRoots) =>
        chain.Count < 2
            ? chain.Select(c => c.Info).ToList()
            : [.. chain.SkipLast(1).Select(c => c.Info), LimitsOf(chain[^1], publicRoots).Certificate.Info];

    /// <summary>A CA certificate whose path length limit (Basic Constraints pathlen) a chain exceeds.</summary>
    /// <param name="Position">The position of the CA certificate in the path (end-entity first).</param>
    /// <param name="Ca">The CA certificate whose limit is exceeded.</param>
    /// <param name="Limit">The most intermediate CA certificates the CA certificate allows below it.</param>
    /// <param name="Below">
    /// The intermediate CA certificates between it and the end-entity that count towards its limit.
    /// </param>
    private sealed record PathLengthViolation(int Position, CertificateInfo Ca, int Limit, IReadOnlyList<CertificateInfo> Below);

    /// <summary>
    /// Returns the CA certificates of <paramref name="path"/>, from position <paramref name="from"/> on, whose path
    /// length limit (<see cref="CertificateInfo.PathLength"/>) is lower than the number of intermediate CA certificates
    /// between them and the end-entity, self-issued ones not counted (RFC 5280 6.1.4). A root's limit counts too:
    /// OpenSSL, Windows and Firefox enforce it.
    /// </summary>
    /// <param name="path">
    /// The certificates as clients check their limits, end-entity first, each followed by its issuer.
    /// </param>
    /// <param name="from">The first position to report; certificates below it are only counted.</param>
    /// <param name="countSelfIssued">
    /// True to count self-issued certificates too, as Firefox (mozilla::pkix) and Go do.
    /// </param>
    private static IEnumerable<PathLengthViolation> PathLengthViolations(IReadOnlyList<CertificateInfo> path, int from = 1, bool countSelfIssued = false)
    {
        var below = new List<CertificateInfo>();
        for (var i = 1; i < path.Count; i++)
        {
            if (i >= from && path[i].PathLength is { } limit && below.Count > limit)
            {
                yield return new PathLengthViolation(i, path[i], limit, below.ToList());
            }

            if (countSelfIssued || !path[i].IsSelfIssued)
            {
                below.Add(path[i]);
            }
        }
    }

    /// <summary>
    /// Returns where <paramref name="extra"/>, another version (same name) of a CA in one of <paramref name="chains"/>
    /// that also issued the certificate below it, would exceed its own path length limit if a client used it instead,
    /// or null when it wouldn't.
    /// </summary>
    /// <param name="extra">The supplied certificate that is not part of the chain.</param>
    /// <param name="chains">The chain and the chains through each cross-signed path, end-entity first.</param>
    /// <param name="search">The issuer checks of the analysis.</param>
    private static PathLengthViolation? AlternateExceedsLimit(OsslCertificate extra, IEnumerable<IReadOnlyList<OsslCertificate>> chains,
        IssuerSearch search)
    {
        if (extra.Info.IsSelfSigned || extra.Info.PathLength is not { } limit)
        {
            return null;
        }

        foreach (var chain in chains)
        {
            var below = new List<CertificateInfo>();
            for (var i = 1; i < chain.Count; i++)
            {
                if (chain[i].Info.Subject == extra.Info.Subject && below.Count > limit && search.Check(chain[i - 1], extra).SignatureValid)
                {
                    return new PathLengthViolation(i, extra.Info, limit, below.ToList());
                }

                if (!chain[i].Info.IsSelfIssued)
                {
                    below.Add(chain[i].Info);
                }
            }
        }

        return null;
    }

    /// <summary>Lists the certificates' display names, each in single quotes, separated by commas.</summary>
    private static string Quoted(IEnumerable<CertificateInfo> certificates) => string.Join(", ", certificates.Select(c => $"'{c.DisplayName}'"));

    /// <summary>Describes how many intermediate CA certificates a path length limit allows, for a finding.</summary>
    private static string AllowedIntermediates(int limit) => limit switch
    {
        0 => "no intermediate CA certificates",
        1 => "at most 1 intermediate CA certificate",
        _ => $"at most {limit} intermediate CA certificates",
    };

    /// <summary>
    /// Finds supplied cross-signed copies of the chain's CA certificates (same name and key as one in the chain,
    /// issued by another CA, which can have the same name as the chain's issuer) and follows each up through the
    /// remaining supplied certificates, or a CA higher up in the chain, to its root. When several supplied certificates
    /// could be the next issuer, each way up is tried and the best one is kept: usable (current and within path length
    /// limits) first, then by its root (trusted here, in Mozilla's list, any root).
    /// </summary>
    /// <param name="path">The chain, end-entity first.</param>
    /// <param name="complete">
    /// True when the chain reaches a root (a path that joins the chain then ends there too).
    /// </param>
    /// <param name="unique">The supplied certificates, without duplicates.</param>
    /// <param name="exclusive">
    /// The fingerprints no path may use (the chain, wrong issuers), except that a path can continue through a CA higher
    /// up in the chain.
    /// </param>
    /// <param name="publicRoots">Mozilla's root list, or null.</param>
    /// <param name="now">The evaluation time.</param>
    /// <param name="search">The issuer checks and search limit of the analysis.</param>
    /// <param name="cancellationToken">Stops waiting for the operating system's root lookup.</param>
    /// <returns>One path for each cross-signed copy, in chain order, with at most one marked as included.</returns>
    private List<AlternatePath> FindCrossSignedPaths(List<PathEntry> path, bool complete, List<Supplied> unique, HashSet<string> exclusive,
        PublicRootList? publicRoots, DateTimeOffset now, IssuerSearch search, CancellationToken cancellationToken)
    {
        // Each copy starts one path. The certificates above a copy may be shared by several paths (e.g. two versions of
        // a copy with the same issuer), but not one that starts a path, and a certificate above a copy doesn't start
        // one.
        var starts = new HashSet<string>(StringComparer.Ordinal);
        var above = new HashSet<string>(StringComparer.Ordinal);
        bool Available(Supplied s) => !exclusive.Contains(s.Certificate.Sha256Fingerprint) && !starts.Contains(s.Certificate.Sha256Fingerprint);

        var chainIndex = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < path.Count; i++)
        {
            chainIndex.TryAdd(path[i].Certificate.Sha256Fingerprint, i);
        }

        var paths = new List<AlternatePath>();
        for (var k = 1; k < path.Count; k++)
        {
            var replaced = path[k].Certificate.Info;
            var copyOfRoot = k == path.Count - 1 && replaced.IsSelfSigned;
            var issuer = k + 1 < path.Count ? path[k + 1].Certificate : copyOfRoot ? path[k].Certificate : null;
            var copies = unique.Where(s => !s.Certificate.Info.IsSelfSigned &&
                                           s.Certificate.Info.Subject == replaced.Subject &&
                                           (s.Certificate.Info.Issuer != replaced.Issuer ||
                                            (issuer is not null && !search.Check(s.Certificate, issuer).SignatureValid)) &&
                                           s.Certificate.Info.PublicKey.PublicKeySha256 == replaced.PublicKey.PublicKeySha256 &&
                                           Available(s) && !above.Contains(s.Certificate.Sha256Fingerprint)).ToList();
            starts.UnionWith(copies.Select(c => c.Certificate.Sha256Fingerprint));
            foreach (var copy in copies)
            {
                var routes = RoutesUp(copy, k);
                var best = routes.Select(r => Evaluate(r, k, copyOfRoot))
                    .OrderByDescending(p => p.NotCurrent is null && p.TooLong is null)
                    .ThenByDescending(p => p.RootTrusted ? 3 : p.RootInPublicList == true ? 2 : p.Root is not null ? 1 : 0)
                    .First();

                // Like the chain's own root: Windows downloads roots in Microsoft's program the first time they are
                // needed. Not for a path clients can't use, because asking is slow and may use the network; whether the
                // operating system trusts its root then stays unknown.
                if (!best.RootTrusted && best.JoinsChainAt is null && best.Root is { Info.IsSelfSigned: true } root && !TrustStore.IsDistrusted(root))
                {
                    best = best.NotCurrent is null && best.TooLong is null
                        ? best with { RootTrusted = TrustStore.TryAddSystemRoot(root, cancellationToken) && TrustStore.Contains(root) }
                        : best with { RootTrustChecked = !TrustStore.CanAddSystemRoots };
                }

                above.UnionWith(best.Members.Skip(1).Select(m => m.Certificate.Sha256Fingerprint));
                paths.Add(best);
            }
        }

        // The copy of the chain's root that is sent / exported: a usable one (current, within path length limits, nothing
        // on it explicitly distrusted) that leads to a root clients trust. That is one in Mozilla's list, or one this computer trusts when the chain's
        // own root isn't in that list (e.g. a private CA). Older clients (e.g. OpenSSL 1.0.1) build the chain through a
        // copy they are sent, and fail if they can't use it.
        var chainRootInPublicList = path[^1].Certificate.Info.IsSelfSigned &&
                                    (path[^1].Source == CertificateSource.PublicRootList || publicRoots?.ContainsEquivalent(path[^1].Certificate) == true);
        var included = paths
            .Where(p => p.CopyOfRoot && p.NotCurrent is null && p.TooLong is null &&
                        !p.Through.Any(TrustStore.IsDistrusted) &&
                        (p.RootInPublicList == true || (p.RootTrusted && !chainRootInPublicList)))
            .OrderByDescending(p => p.RootInPublicList == true)
            .ThenByDescending(p => p.RootTrusted)
            .FirstOrDefault();
        return paths.Select(p => ReferenceEquals(p, included) ? p with { IsIncluded = true } : p).ToList();

        // Every way up from a copy (the chain's CA at position k replaced by it), in supplied order: to a supplied
        // root, a trusted root (trusted-first: a trusted root that issued a certificate ends the way up), a CA higher
        // up in the chain, a root in Mozilla's list, or an issuer that can't be found.
        List<Route> RoutesUp(Supplied copy, int k)
        {
            var routes = new List<Route>();
            var trail = new List<Supplied> { copy };
            var onTrail = new HashSet<string>(StringComparer.Ordinal) { copy.Certificate.Sha256Fingerprint };
            Follow(copy.Certificate);
            return routes.Count > 0 ? routes : [new Route([copy], null, null, null, false)];

            // A root the chain ends at (e.g. a copy of an intermediate signed directly by the chain's trusted root):
            // the path continues through the chain, like one that reaches a supplied CA higher up in the chain.
            Route EndAt(List<Supplied> members, OsslCertificate root, CertificateSource source, bool trusted) =>
                chainIndex.TryGetValue(root.Sha256Fingerprint, out var join) && join > k
                    ? new Route(members, join, path[^1].Certificate, path[^1].Source, path[^1].Trusted)
                    : new Route(members, null, root, source, trusted);

            // Follows every way up from current, adding a route for each one that ends.
            void Follow(OsslCertificate current)
            {
                if (!search.TryStep())
                {
                    return;
                }

                if (current.Info.IsSelfSigned)
                {
                    routes.Add(new Route([.. trail], null, current, CertificateSource.Provided, TrustStore.Contains(current)));
                    return;
                }

                if (TrustStore.FindIssuer(current) is { } trustedIssuer)
                {
                    // Supplied (possibly as the chain's root, which then isn't a member of this path) or only trusted.
                    var supplied = unique.FirstOrDefault(s => s.Certificate.Sha256Fingerprint == trustedIssuer.Sha256Fingerprint);
                    routes.Add(EndAt(supplied is not null && Available(supplied) && !onTrail.Contains(supplied.Certificate.Sha256Fingerprint)
                            ? [.. trail, supplied]
                            : [.. trail],
                        trustedIssuer, supplied is null ? CertificateSource.TrustStore : CertificateSource.Provided, true));
                    return;
                }

                if (trail.Count >= MaxDepth)
                {
                    routes.Add(new Route([.. trail], null, null, null, false));
                    return;
                }

                // The next supplied certificate up, or a CA higher up in the chain: the path then continues through the
                // chain.
                var issuers = unique.Where(s => !onTrail.Contains(s.Certificate.Sha256Fingerprint) &&
                                                (Available(s) || chainIndex.GetValueOrDefault(s.Certificate.Sha256Fingerprint, -1) > k) &&
                                                current.IssuerNameEquals(s.Certificate) && search.Check(current, s.Certificate).SignatureValid).ToList();
                var publicRoot = publicRoots?.FindIssuer(current);
                if (issuers.Count == 0 && publicRoot is null)
                {
                    routes.Add(new Route([.. trail], null, null, null, false));
                    return;
                }

                foreach (var issuer in issuers)
                {
                    var fingerprint = issuer.Certificate.Sha256Fingerprint;
                    if (chainIndex.TryGetValue(fingerprint, out var join))
                    {
                        routes.Add(complete
                            ? new Route([.. trail], join, path[^1].Certificate, path[^1].Source, path[^1].Trusted)
                            : new Route([.. trail], join, null, null, false));
                        continue;
                    }

                    trail.Add(issuer);
                    onTrail.Add(fingerprint);
                    Follow(issuer.Certificate);
                    trail.RemoveAt(trail.Count - 1);
                    onTrail.Remove(fingerprint);
                }

                // Last, so that an equally good way up through supplied certificates is kept. Not when that root was
                // supplied: it is one of the issuers.
                if (publicRoot is not null && !issuers.Any(s => s.Certificate.Info.IsSelfSigned))
                {
                    routes.Add(EndAt([.. trail], publicRoot, CertificateSource.PublicRootList, false));
                }
            }
        }

        // Builds the path for a way up: whether Mozilla's list has its root, its first certificate outside its validity
        // period, and the first path length limit the chain built through it exceeds.
        AlternatePath Evaluate(Route route, int k, bool copyOfRoot)
        {
            var (members, joinsAt, root, rootSource, rootTrusted) = route;
            bool? inPublicList = root is not { Info.IsSelfSigned: true } ? null
                : rootSource == CertificateSource.PublicRootList || publicRoots?.ContainsEquivalent(root) == true ? true
                : publicRoots is null ? null : false;
            var notCurrent = members.Select(m => m.Certificate.Info).Concat(root is null ? [] : [root.Info])
                .FirstOrDefault(c => c.GetValidity(now) is ValidityState.Expired or ValidityState.NotYetValid);

            // The chain clients build through the copy, and its path length limits. Below the copy it is the chain
            // itself, whose limits are checked already.
            var through = path.Take(k).Select(p => p.Certificate).Concat(members.Select(m => m.Certificate)).ToList();
            if (joinsAt is { } joinedAt)
            {
                through.AddRange(path.Skip(joinedAt).Select(p => p.Certificate));
            }
            else if (root is not null && members[^1].Certificate.Sha256Fingerprint != root.Sha256Fingerprint)
            {
                through.Add(root);
            }

            var tooLong = PathLengthViolations(LimitsAlong(through, publicRoots), from: k).FirstOrDefault();
            return new AlternatePath(k, copyOfRoot, members, joinsAt, root, rootSource, rootTrusted, inPublicList, notCurrent, tooLong) { Through = through };
        }
    }

    /// <summary>
    /// Adds the findings for a cross-signed path: for its copy (not current, beyond a path length limit, or usable, and
    /// whether it is sent or exported), and once for each certificate above the copy.
    /// </summary>
    /// <param name="alternate">The cross-signed path.</param>
    /// <param name="path">The chain, end-entity first.</param>
    /// <param name="included">The path that is sent or exported, or null.</param>
    /// <param name="serverSent">True when the server sent the certificates.</param>
    /// <param name="publicRoots">Mozilla's root list, or null.</param>
    /// <param name="now">The evaluation time.</param>
    /// <param name="reported">
    /// The fingerprints of the certificates above a copy already reported (they can be shared by several paths);
    /// updated.
    /// </param>
    /// <param name="exported">The fingerprints of the members of the included path.</param>
    /// <param name="findings">The findings to add to.</param>
    private static void ReportCrossSigned(AlternatePath alternate, List<PathEntry> path, AlternatePath? included, bool serverSent,
        PublicRootList? publicRoots, DateTimeOffset now, HashSet<string> reported, HashSet<string> exported, List<Finding> findings)
    {
        var copy = alternate.Members[0];
        var info = copy.Certificate.Info;
        var replaced = path[alternate.ChainIndex].Certificate.Info;
        var ofRoot = alternate.CopyOfRoot;
        var issuer = replaced.Issuer == info.Issuer
            ? $"'{info.IssuerDisplayName}' (another CA with the same name as the chain's issuer, but a different key)"
            : $"'{info.IssuerDisplayName}'";
        var intro = $"'{info.DisplayName}' (position #{copy.Index + 1}) issued by {issuer} is a cross-signed copy of " +
                    (ofRoot ? $"the root '{replaced.DisplayName}'" : $"'{replaced.DisplayName}' in this chain") + " (same name and key).";
        var remedy = serverSent ? "Remove it from the server's chain file." : "It is not included in exports.";

        if (alternate.NotCurrent is { } stale)
        {
            var expired = stale.GetValidity(now) == ValidityState.Expired;
            var subject = stale.Sha256Fingerprint == info.Sha256Fingerprint ? "It" : $"'{stale.DisplayName}', which it chains to,";
            findings.Add(new Finding(Severity.Warning, FindingCode.CrossSignedExtra,
                $"{(expired ? "Expired" : "Not yet valid")} cross-signed path: {info.DisplayName}",
                $"{intro} {subject} {(expired ? $"expired on {FormatDate(stale.NotAfter)}" : $"is not valid until {FormatDate(stale.NotBefore)}")}. " +
                (ofRoot
                    ? $"Clients that trust '{replaced.DisplayName}' ignore it, but some older clients (e.g. OpenSSL 1.0.x) build the chain through it and fail. "
                    : "Most clients prefer a current issuer, but some older clients (e.g. OpenSSL 1.0.x) take the first one they are sent, " +
                      "build the chain through it and fail. ") +
                remedy,
                info.Sha256Fingerprint));
        }

        // Reported as well when the path isn't current: a renewed copy with the same Basic Constraints would still be
        // rejected.
        if (alternate.TooLong is { } tooLong)
        {
            var ca = tooLong.Ca;
            var subject = ca.Sha256Fingerprint == info.Sha256Fingerprint ? "It" : $"'{ca.DisplayName}', which it chains to,";
            findings.Add(new Finding(Severity.Warning, FindingCode.PathLengthExceeded,
                $"Cross-signed path exceeds a path length limit: {info.DisplayName}",
                $"{intro} {subject} allows {AllowedIntermediates(tooLong.Limit)} below it (Basic Constraints pathlen:{tooLong.Limit}), but the " +
                $"chain built through this copy has {tooLong.Below.Count}: {Quoted(tooLong.Below)}. " +
                (ofRoot
                    ? $"Clients that trust '{replaced.DisplayName}' stop there and ignore it, but clients that build the chain through it reject the chain. "
                    : "Clients that build the chain through it reject the chain, as OpenSSL-based clients (e.g. curl and Python) do when it is " +
                      $"the first '{replaced.DisplayName}' they are sent. ") +
                (alternate.NotCurrent is null ? string.Empty : "Renewing it with the same Basic Constraints would not help. ") +
                remedy,
                info.Sha256Fingerprint));
        }

        if (alternate.NotCurrent is null && alternate.TooLong is null)
        {
            var reach = alternate.JoinsChainAt is not { } join || (join == path.Count - 1 && alternate.Root is not null)
                ? DescribeCrossSignedRoot(alternate, info, publicRoots)
                : alternate.Root is null
                    ? $"'{path[join].Certificate.Info.DisplayName}' in this chain"
                    : $"'{path[join].Certificate.Info.DisplayName}' in this chain and on to {DescribeCrossSignedRoot(alternate, info, publicRoots)}";

            // A copy of the root that leads to a root nobody is known to trust: older clients (e.g. OpenSSL 1.0.1) that
            // are sent it build the chain through it and fail.
            var useless = ofRoot && !alternate.RootTrusted && alternate.RootInPublicList != true;
            var rootName = alternate.Root?.Info.DisplayName ?? info.IssuerDisplayName;
            var outcome = alternate.IsIncluded
                ? serverSent ? "Keep sending it after the intermediates." : "It is included in exports, after the intermediates."
                : included is not null && ofRoot
                    ? $"{(serverSent ? "It is not needed: clients" : "It is not included in exports: exports")} use the cross-signed copy at position " +
                      $"#{included.Members[0].Index + 1} (issued by '{included.Members[0].Certificate.Info.IssuerDisplayName}') instead."
                    : useless
                        ? $"Clients that don't trust '{rootName}' can't use it, and some older clients (e.g. OpenSSL 1.0.1) " +
                          (serverSent
                              ? "build the chain through it and fail. Remove it from the server's chain file unless your clients trust that root."
                              : "would build the chain through it and fail, so it is not included in exports.")
                        : ofRoot
                            ? $"Clients that trust '{replaced.DisplayName}' don't need it, so " +
                              (serverSent ? "it is not needed." : "it is not included in exports.")
                            : IsOnlyWayToPublicRoot(alternate, path, included, publicRoots)
                                ? $"Mozilla's list does not have the chain's root '{path[^1].Certificate.Info.DisplayName}', so clients that use it " +
                                  "(e.g. Firefox, curl and most Linux systems) trust this certificate only through this copy. " +
                                  (serverSent ? "Keep sending it if such clients connect. " : "It is not included in exports: add it to the server's chain file if such clients connect. ") +
                                  "Clients that don't try other paths (e.g. OpenSSL-based ones such as curl) use whichever version the server sends first."
                            : serverSent ? "It is not needed." : "It is not included in exports.";
            findings.Add(new Finding(useless && serverSent && !alternate.IsIncluded ? Severity.Warning : Severity.Info, FindingCode.CrossSignedExtra,
                $"Cross-signed {(ofRoot ? "root" : "CA certificate")}: {info.DisplayName}",
                $"{intro} " +
                (ofRoot
                    ? $"Clients that trust '{replaced.DisplayName}' stop there; clients that don't have it yet build the chain through this copy to {reach}. "
                    : $"Clients can also build the chain through it to {reach}. ") +
                outcome,
                info.Sha256Fingerprint));
        }

        for (var i = 1; i < alternate.Members.Count; i++)
        {
            var member = alternate.Members[i];
            var memberInfo = member.Certificate.Info;
            var fingerprint = memberInfo.Sha256Fingerprint;
            if (!reported.Add(fingerprint))
            {
                continue;
            }

            var isExported = exported.Contains(fingerprint);
            if (memberInfo.IsSelfSigned)
            {
                findings.Add(serverSent
                    ? new Finding(Severity.Info, FindingCode.RootIncluded, $"Server sends the root of the cross-signed path: {memberInfo.DisplayName}",
                        $"Sending '{memberInfo.DisplayName}' (position #{member.Index + 1}), the root above the cross-signed '{info.DisplayName}', is unnecessary " +
                        "(clients use their own trusted copy) and adds bytes to every handshake, but it is harmless.", fingerprint)
                    : new Finding(Severity.Info, FindingCode.RootIncluded, $"Root of the cross-signed path included: {memberInfo.DisplayName}",
                        $"'{memberInfo.DisplayName}' (position #{member.Index + 1}) is the root above the cross-signed '{info.DisplayName}'. " +
                        (isExported ? "Including it is optional; exports add it only when the root is included." : "It is not included in exports."),
                        fingerprint));
            }
            else
            {
                findings.Add(new Finding(Severity.Info, FindingCode.CrossSignedExtra, $"Part of the cross-signed path: {memberInfo.DisplayName}",
                    $"'{memberInfo.DisplayName}' (position #{member.Index + 1}) issued '{alternate.Members[i - 1].Certificate.Info.DisplayName}' in the " +
                    $"cross-signed path above '{info.DisplayName}'." +
                    (serverSent ? string.Empty : isExported ? " It is included in exports." : " It is not included in exports."),
                    fingerprint));
            }
        }
    }

    /// <summary>
    /// Returns whether clients that use Mozilla's root list can trust the chain only through a copy of an intermediate,
    /// <paramref name="alternate"/>: it is usable and leads to a root in the list, which has neither the chain's root nor
    /// that of the <paramref name="included"/> copy.
    /// </summary>
    private static bool IsOnlyWayToPublicRoot(AlternatePath alternate, List<PathEntry> path, AlternatePath? included, PublicRootList? publicRoots) =>
        !alternate.CopyOfRoot && alternate.NotCurrent is null && alternate.TooLong is null && alternate.RootInPublicList == true &&
        included?.RootInPublicList != true && path[^1].Certificate.Info.IsSelfSigned && publicRoots?.ContainsEquivalent(path[^1].Certificate) == false;

    /// <summary>
    /// Describes the root a cross-signed path leads to, and whether this computer trusts it or Mozilla's list has it,
    /// for a finding.
    /// </summary>
    private static string DescribeCrossSignedRoot(AlternatePath alternate, CertificateInfo copy, PublicRootList? publicRoots)
    {
        if (alternate.Root is not { } root)
        {
            return $"'{copy.IssuerDisplayName}', which was not supplied and is not a trusted root on this computer" +
                   (publicRoots is null ? string.Empty : " or in Mozilla's root list");
        }

        var name = root.Info.DisplayName;
        return (name == copy.IssuerDisplayName ? $"'{name}'" : $"the root '{name}'") +
               (alternate.RootInPublicList == true ? $", which is in {publicRoots!.Description}"
                   : alternate.RootTrusted ? ", which this computer trusts"
                   : alternate.RootInPublicList == false ? ", which is neither trusted on this computer nor in Mozilla's root list"
                   : ", which is not trusted on this computer");
    }

    /// <summary>
    /// Compares the private key with the end-entity certificate and adds the key findings.
    /// <paramref name="keyMatched"/> is the supplied certificate the key matches, if any.
    /// </summary>
    private static KeyMatchResult EvaluateKey(OsslPrivateKey key, OsslCertificate leaf, OsslCertificate? keyMatched, List<Finding> findings)
    {
        var consistent = key.CheckConsistency();
        if (consistent == false)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.KeyInconsistent, "Private key is corrupted",
                "OpenSSL's pairwise consistency check failed: the private and public parts of the key do not belong together."));
        }

        var matchesLeaf = keyMatched is not null && keyMatched.Sha256Fingerprint == leaf.Sha256Fingerprint;
        var keyDetails = key.Details;
        var certKey = leaf.Info.PublicKey;
        if (matchesLeaf)
        {
            var evidence = keyDetails.ModulusMd5 is not null
                ? $"Modulus MD5 {keyDetails.ModulusMd5} is identical for the key and certificate."
                : $"Public key SHA-256 {Shorten(keyDetails.PublicKeySha256)} is identical for the key and certificate.";
            findings.Add(new Finding(Severity.Ok, FindingCode.KeyMatches, "Private key matches the certificate",
                $"{keyDetails.Description} key. {evidence}", leaf.Sha256Fingerprint));
        }
        else if (keyMatched is not null)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.KeyMatchesOtherCertificate,
                $"Private key belongs to a CA certificate: {keyMatched.Info.DisplayName}",
                "The private key matches a certificate authority certificate rather than the server certificate. Supply the key generated with the CSR for the server certificate.",
                keyMatched.Sha256Fingerprint));
        }
        else
        {
            var detail = keyDetails.ModulusMd5 is not null && certKey.ModulusMd5 is not null
                ? $"Key modulus MD5 {keyDetails.ModulusMd5} ≠ certificate modulus MD5 {certKey.ModulusMd5}."
                : $"Key: {keyDetails.Description} ({Shorten(keyDetails.PublicKeySha256)}); certificate: {certKey.Description} ({Shorten(certKey.PublicKeySha256)}).";
            findings.Add(new Finding(Severity.Error, FindingCode.KeyMismatch, "Private key does NOT match the certificate",
                $"{detail} Use the private key that was generated together with the CSR for '{leaf.Info.DisplayName}'.",
                leaf.Sha256Fingerprint));
        }

        return new KeyMatchResult(matchesLeaf, keyDetails, certKey, consistent, keyMatched?.Sha256Fingerprint);
    }

    /// <summary>
    /// Adds the findings for one certificate of the chain: validity, signature algorithm, key size, CA flag and, for
    /// the end-entity certificate, its names and usage. <paramref name="forServer"/> says whether the end-entity may be
    /// used by a TLS server, which its intermediates then have to allow too.
    /// </summary>
    private static void CheckCertificate(OsslCertificate certificate, ChainRole role, int position, int chainLength,
        DateTimeOffset now, int expiringSoonDays, bool forServer, List<Finding> list)
    {
        var info = certificate.Info;
        var name = info.DisplayName;
        var fp = info.Sha256Fingerprint;
        var roleText = role switch
        {
            ChainRole.EndEntity => "Certificate",
            ChainRole.Intermediate => "Intermediate",
            _ => "Root",
        };

        switch (info.GetValidity(now, expiringSoonDays))
        {
            case ValidityState.Expired:
                list.Add(new Finding(Severity.Error, FindingCode.Expired, $"{roleText} expired: {name}",
                    $"Expired on {FormatDate(info.NotAfter)} ({-info.DaysRemaining(now)} days ago).", fp));
                break;
            case ValidityState.NotYetValid:
                list.Add(new Finding(Severity.Error, FindingCode.NotYetValid, $"{roleText} not yet valid: {name}",
                    $"Valid from {FormatDate(info.NotBefore)}. Check the computer clock or wait until then.", fp));
                break;
            case ValidityState.ExpiringSoon:
                list.Add(new Finding(Severity.Warning, FindingCode.ExpiringSoon, $"{roleText} expires soon: {name}",
                    $"Expires on {FormatDate(info.NotAfter)} ({info.DaysRemaining(now)} days left). Plan the renewal.", fp));
                break;
            default:
                if (role == ChainRole.EndEntity)
                {
                    list.Add(new Finding(Severity.Ok, FindingCode.Valid, "Certificate is within its validity period",
                        $"Valid from {FormatDate(info.NotBefore)} until {FormatDate(info.NotAfter)} ({info.DaysRemaining(now)} days left).", fp));
                }

                break;
        }

        if (!info.IsSelfSigned)
        {
            var signature = info.SignatureAlgorithm.ToLowerInvariant();
            var named = signature.Contains("md5") || signature.Contains("sha1");
            if (named || info.SignatureDigest is "MD5" or "SHA1")
            {
                // An RSA-PSS algorithm name doesn't include the digest.
                list.Add(new Finding(Severity.Error, FindingCode.WeakSignature, $"Weak signature algorithm: {name}",
                    $"Signed with {info.SignatureAlgorithm}{(named ? string.Empty : $" and {info.SignatureDigest}")}. SHA-1 and MD5 signatures are rejected by modern clients; reissue with SHA-256 or better.", fp));
            }
        }

        var key = info.PublicKey;
        if (key.Algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase) && key.Bits < 2048)
        {
            list.Add(new Finding(Severity.Error, FindingCode.WeakKey, $"Weak RSA key: {name}",
                $"{key.Bits}-bit RSA keys are considered insecure. Use at least 2048 bits.", fp));
        }
        else if (key.Algorithm == "EC" && key.Bits < 256)
        {
            list.Add(new Finding(Severity.Warning, FindingCode.WeakKey, $"Small EC key: {name}",
                $"{key.Bits}-bit EC keys are below current recommendations (P-256 or larger).", fp));
        }

        if (position > 0 && !info.IsCertificateAuthority)
        {
            list.Add(new Finding(Severity.Error, FindingCode.IssuerNotCa, $"Issuer is not a CA certificate: {name}",
                $"'{name}' is used to issue another certificate but is not marked as a certificate authority (Basic Constraints CA:TRUE).", fp));
        }

        if (role == ChainRole.Intermediate && forServer && !info.AllowsServerAuthentication)
        {
            list.Add(new Finding(Severity.Error, FindingCode.IssuerCannotSign, $"Intermediate may not issue TLS server certificates: {name}",
                $"The Extended Key Usage of '{name}' ({info.ExtendedKeyUsage}) does not include 'TLS Web Server Authentication', which also " +
                "limits the certificates below it, so clients reject the chain for a TLS server. Use a certificate from a CA that may issue them.", fp));
        }

        if (role == ChainRole.EndEntity)
        {
            if (chainLength > 1 && info.BasicConstraints?.Contains("CA:TRUE", StringComparison.OrdinalIgnoreCase) == true)
            {
                list.Add(new Finding(Severity.Warning, FindingCode.LeafIsCa, "Server certificate is a CA certificate",
                    "The end-entity certificate has Basic Constraints CA:TRUE. Server certificates should be CA:FALSE.", fp));
            }

            if (info.DnsNames.Count == 0 && !info.SubjectAlternativeNames.Any(s => s.StartsWith("IP:", StringComparison.Ordinal)))
            {
                list.Add(new Finding(Severity.Warning, FindingCode.NoSubjectAltNames, "No Subject Alternative Names",
                    "Browsers ignore the Common Name and require host names in the Subject Alternative Name extension.", fp));
            }

            if (!info.AllowsServerAuthentication)
            {
                list.Add(new Finding(Severity.Warning, FindingCode.NotForServerAuth, "Not valid for TLS server authentication",
                    $"The Extended Key Usage ({info.ExtendedKeyUsage}) does not include 'TLS Web Server Authentication'.", fp));
            }
        }
    }

    /// <summary>
    /// Verifies the end-entity certificate with OpenSSL's own path builder and verifier, independently of the chain
    /// CertCheck built.
    /// </summary>
    /// <param name="leaf">The end-entity certificate.</param>
    /// <param name="intermediates">
    /// The untrusted certificates OpenSSL may build the chain from, in the order it tries them.
    /// </param>
    /// <param name="path">The chain CertCheck built, end-entity first.</param>
    /// <param name="retryTrustingRoot">
    /// True to verify again trusting the untrusted root the chain ends at, when the first attempt fails.
    /// </param>
    /// <param name="rootFromPublicList">Mozilla's root list, when the untrusted root is in it; otherwise null.</param>
    /// <param name="serverSent">True when the server sent the certificates.</param>
    /// <param name="now">The evaluation time.</param>
    /// <returns>Whether the chain verified, OpenSSL's result text, and the finding that reports it.</returns>
    private (bool Verified, string Text, Finding Finding) VerifyWithOpenSsl(OsslCertificate leaf, IReadOnlyList<OsslCertificate> intermediates,
        List<PathEntry> path, bool retryTrustingRoot, PublicRootList? rootFromPublicList, bool serverSent, DateTimeOffset now)
    {
        var (ok, error, depth, failedAt) = RunVerify(leaf, intermediates, null, serverSent, now);
        if (ok)
        {
            return (true, "OK", new Finding(Severity.Ok, FindingCode.OpenSslVerifyOk, "OpenSSL verification passed",
                $"OpenSSL built and verified the chain to a trusted root ({TrustStore.Description})."));
        }

        if (retryTrustingRoot)
        {
            var pathRoots = path.Where(p => p.Certificate.Info.IsSelfSigned).Select(p => p.Certificate).ToList();

            // Mozilla's own copy, which may differ from a supplied root with the same name and key (e.g. re-issued).
            var mozillaRoots = rootFromPublicList is null
                ? []
                : pathRoots.Select(rootFromPublicList.FindEquivalent).OfType<OsslCertificate>().ToList();
            if (mozillaRoots.Count > 0 && RunVerify(leaf, intermediates, mozillaRoots, serverSent, now).Ok)
            {
                return (false, $"{error} (passes with Mozilla's root list)", new Finding(Severity.Warning, FindingCode.OpenSslVerifyFailed,
                    "OpenSSL verification passes only with Mozilla's root list",
                    $"OpenSSL reports '{error}' using this computer's trusted roots, but the chain verifies correctly when " +
                    $"'{mozillaRoots[0].Info.DisplayName}' from {rootFromPublicList!.Description} is trusted."));
            }

            var suppliedRoots = pathRoots.Where(r => !mozillaRoots.Any(m => m.Sha256Fingerprint == r.Sha256Fingerprint)).ToList();
            if (suppliedRoots.Count > 0 && RunVerify(leaf, intermediates, suppliedRoots, serverSent, now).Ok)
            {
                return (false, $"{error} (passes when trusting the supplied root)", new Finding(serverSent ? Severity.Error : Severity.Warning, FindingCode.OpenSslVerifyFailed,
                    "OpenSSL verification passes only with the supplied root",
                    $"OpenSSL reports '{error}' using this computer's trusted roots, but the chain verifies correctly when the supplied root " +
                    $"'{suppliedRoots[0].Info.DisplayName}' is trusted."));
            }
        }

        // The certificate OpenSSL reports, which can differ from the one at that depth of CertCheck's chain when
        // OpenSSL built another chain (e.g. through a cross-signed copy CertCheck passed over).
        var at = failedAt is not null ? $" at '{failedAt}'" : string.Empty;
        return (false, error, new Finding(Severity.Error, FindingCode.OpenSslVerifyFailed, $"OpenSSL verification failed: {error}",
            $"OpenSSL's verifier (X509_verify_cert) reported '{error}' (depth {depth}{at})."));
    }

    /// <summary>
    /// Runs OpenSSL's <c>X509_verify_cert</c> once, with this computer's roots and <paramref name="extraTrusted"/> as
    /// trust anchors and the TLS server purpose for server-sent certificates.
    /// </summary>
    /// <returns>
    /// Whether the chain verified, OpenSSL's error, its depth and the display name of the certificate it reports.
    /// </returns>
    private (bool Ok, string Error, int Depth, string? FailedAt) RunVerify(OsslCertificate leaf, IReadOnlyList<OsslCertificate> intermediates,
        IReadOnlyList<OsslCertificate>? extraTrusted, bool serverSent, DateTimeOffset now)
    {
        LibCrypto.ERR_clear_error();
        using var store = TrustStore is InMemoryTrustStore memory
            ? memory.CreateNativeStore(extraTrusted)
            : new InMemoryTrustStore(TrustStore.Roots).CreateNativeStore(extraTrusted);
        using var untrusted = BorrowedStack.Create();
        foreach (var intermediate in intermediates)
        {
            untrusted.Push(intermediate.Handle);
        }

        using var ctx = LibCrypto.X509_STORE_CTX_new();
        if (ctx.IsInvalid || LibCrypto.X509_STORE_CTX_init(ctx, store, leaf.Handle, untrusted) != 1)
        {
            var ex = OpenSslException.FromErrorQueue("Unable to initialize verification");
            return (false, ex.Message, -1, null);
        }

        if (serverSent)
        {
            LibCrypto.X509_STORE_CTX_set_purpose(ctx, LibCrypto.X509_PURPOSE_SSL_SERVER);
        }

        LibCrypto.X509_VERIFY_PARAM_set_time(LibCrypto.X509_STORE_CTX_get0_param(ctx), now.ToUnixTimeSeconds());
        var result = LibCrypto.X509_verify_cert(ctx);
        var error = LibCrypto.X509_STORE_CTX_get_error(ctx);
        var depth = LibCrypto.X509_STORE_CTX_get_error_depth(ctx);
        string? failedAt = null;
        if (result != 1 && LibCrypto.X509_STORE_CTX_get_current_cert(ctx) is var current and not 0)
        {
            try
            {
                // Read while the context still holds it.
                using var certificate = OsslCertificate.FromBorrowed(current);
                failedAt = certificate.Info.DisplayName;
            }
            catch (OpenSslException)
            {
                // The error is reported without the certificate.
            }
        }

        LibCrypto.ERR_clear_error();
        GC.KeepAlive(intermediates);
        if (result == 1)
        {
            return (true, "OK", -1, null);
        }

        var text = MemoryBio.PtrToString(LibCrypto.X509_verify_cert_error_string(new CLong(error))) ?? $"error {error}";
        return (false, text, depth, failedAt);
    }

    /// <summary>
    /// Lists the certificate's Subject Alternative Names (else its common name), at most 20, for a finding.
    /// </summary>
    private static string DescribeNames(CertificateInfo info)
    {
        var names = info.SubjectAlternativeNames.Count > 0
            ? info.SubjectAlternativeNames.Select(n => GeneralNames.Display(n, includeType: false))
            : info.CommonName is null ? [] : [info.CommonName];
        var list = names.ToList();
        return list.Count == 0 ? "(no names)" : string.Join(", ", list.Take(20)) + (list.Count > 20 ? $" and {list.Count - 20} more" : string.Empty);
    }

    /// <summary>Adds a finding to the findings of the chain element for <paramref name="certificate"/>.</summary>
    private static void AddElementFinding(Dictionary<string, List<Finding>> map, OsslCertificate certificate, Finding finding)
    {
        if (!map.TryGetValue(certificate.Sha256Fingerprint, out var list))
        {
            map[certificate.Sha256Fingerprint] = list = [];
        }

        list.Add(finding);
    }

    /// <summary>
    /// Returns the supplied position of <paramref name="certificate"/>, or null when it wasn't supplied.
    /// </summary>
    private static int? IndexOf(List<Supplied> unique, OsslCertificate certificate) =>
        unique.FirstOrDefault(s => s.Certificate.Sha256Fingerprint == certificate.Sha256Fingerprint)?.Index;

    /// <summary>Formats a date and time as UTC (e.g. <c>2026-11-05 04:12 UTC</c>), the same in every culture.</summary>
    /// <param name="value">The date and time.</param>
    /// <returns>The formatted date and time.</returns>
    internal static string FormatDate(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    /// <summary>Shortens a hex string to its first 16 digits for display.</summary>
    private static string Shorten(string hex) => hex.Length > 16 ? hex[..16] + "…" : hex;

    /// <summary>A supplied certificate and its position in the input or server order.</summary>
    /// <param name="Certificate">The certificate.</param>
    /// <param name="Index">The zero-based position in the input or server order.</param>
    private sealed record Supplied(OsslCertificate Certificate, int Index);

    /// <summary>A certificate of the chain being built.</summary>
    /// <param name="Certificate">The certificate.</param>
    /// <param name="Source">Where the certificate came from.</param>
    /// <param name="Index">
    /// The zero-based position in the input or server order, or null when it wasn't supplied.
    /// </param>
    /// <param name="Trusted">A value indicating whether the certificate is a root this computer trusts.</param>
    private sealed record PathEntry(OsslCertificate Certificate, CertificateSource Source, int? Index, bool Trusted);

    /// <summary>
    /// A supplied cross-signed copy of a CA in the chain and the best way up from it; the source of a
    /// <see cref="CrossSignedPath"/>.
    /// </summary>
    /// <param name="ChainIndex">
    /// The position in the chain of the CA certificate the first member is a cross-signed copy of.
    /// </param>
    /// <param name="CopyOfRoot">A value indicating whether that CA is the root the chain ends at.</param>
    /// <param name="Members">The supplied certificates, the copy first, each followed by its issuer.</param>
    /// <param name="JoinsChainAt">
    /// The position in the chain of the last member's issuer, when the path continues through the chain.
    /// </param>
    /// <param name="Root">The root the path ends at, or null when it is unknown.</param>
    /// <param name="RootSource">Where the root came from, or null without a root.</param>
    /// <param name="RootTrusted">A value indicating whether this computer trusts the root.</param>
    /// <param name="RootInPublicList">
    /// A value indicating whether Mozilla's list has the root; null without the list or without a self-signed root.
    /// </param>
    /// <param name="NotCurrent">
    /// The first certificate of the path (root included) outside its validity period, or null.
    /// </param>
    /// <param name="TooLong">The first path length limit the chain built through the path exceeds, or null.</param>
    private sealed record AlternatePath(int ChainIndex, bool CopyOfRoot, List<Supplied> Members, int? JoinsChainAt, OsslCertificate? Root,
        CertificateSource? RootSource, bool RootTrusted, bool? RootInPublicList, CertificateInfo? NotCurrent, PathLengthViolation? TooLong)
    {
        /// <summary>
        /// Gets a value indicating whether the path is sent or exported (see <see cref="CrossSignedPath.IsIncluded"/>).
        /// </summary>
        public bool IsIncluded { get; init; }

        /// <summary>
        /// Gets a value indicating whether the operating system was asked about the root (see
        /// <see cref="CrossSignedPath.RootTrustChecked"/>).
        /// </summary>
        public bool RootTrustChecked { get; init; } = true;

        /// <summary>
        /// Gets the chain clients build through the path: the chain below the copy, the members, then the rest of the
        /// chain or the root.
        /// </summary>
        public IReadOnlyList<OsslCertificate> Through { get; init; } = [];
    }

    /// <summary>One way up from a cross-signed copy (see <see cref="AlternatePath"/> for the parameters).</summary>
    private sealed record Route(List<Supplied> Members, int? JoinsChainAt, OsslCertificate? Root, CertificateSource? RootSource, bool RootTrusted);
}
