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
public sealed class ChainAnalyzer(ITrustStore trustStore)
{
    /// <summary>The most issuer steps followed up from a certificate.</summary>
    private const int MaxDepth = 12;

    /// <summary>
    /// The most certificates one search for the ways up from a candidate issuer or cross-signed copy looks at.
    /// </summary>
    private const int MaxSearch = 500;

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
    /// Stops waiting for the operating system's root lookup (see <see cref="ITrustStore.TryAddSystemRoot"/>).
    /// </param>
    /// <returns>The analysis.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public ChainAnalysis Analyze(IReadOnlyList<OsslCertificate> certificates, OsslPrivateKey? privateKey, ChainAnalysisOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new ChainAnalysisOptions();
        var now = options.Now ?? DateTimeOffset.UtcNow;
        var serverSent = options.SourceKind == ChainSourceKind.ServerSent;
        var findings = new List<Finding>();

        // Read once: the list can be replaced by an update while the analysis runs.
        var publicRoots = TrustStore.PublicRoots;

        // 1. Remove exact duplicates, remembering the original positions.
        var unique = new List<Supplied>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < certificates.Count; i++)
        {
            var certificate = certificates[i];
            if (!seen.Add(certificate.Sha256Fingerprint))
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DuplicateCertificate,
                    $"Duplicate certificate: {certificate.Info.DisplayName}",
                    serverSent
                        ? $"The server sends '{certificate.Info.DisplayName}' more than once (position #{i + 1}). Remove the duplicate from the server's chain file."
                        : $"'{certificate.Info.DisplayName}' appears more than once (position #{i + 1}). The duplicate is ignored.",
                    certificate.Sha256Fingerprint));
                continue;
            }

            unique.Add(new Supplied(certificate, i));
        }

        if (unique.Count == 0)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.NoCertificates, "No certificate supplied",
                serverSent ? "The server did not send any certificate." : "Paste or open the certificate (PEM) to analyse."));
            return Empty(options.SourceKind, findings, TrustStore, publicRoots);
        }

        // 2. Identify the end-entity (leaf) certificate.
        OsslCertificate? keyMatchedCertificate = null;
        if (privateKey is not null)
        {
            keyMatchedCertificate = unique.FirstOrDefault(s => s.Certificate.MatchesPrivateKey(privateKey))?.Certificate;
        }

        OsslCertificate leaf;
        if (serverSent)
        {
            leaf = unique[0].Certificate;
        }
        else
        {
            // The key picks the end-entity (e.g. the renewed certificate rather than the old one), but not a CA
            // certificate that issued another supplied certificate: such a key is reported as a CA's rather than taken
            // as the server's.
            leaf = keyMatchedCertificate is not null && !IssuesAnother(keyMatchedCertificate, unique)
                ? keyMatchedCertificate
                : GuessEndEntity(unique);
        }

        // 3. Walk from the leaf up to a root.
        var path = new List<PathEntry> { new(leaf, CertificateSource.Provided, IndexOf(unique, leaf), false) };
        var used = new HashSet<string>(StringComparer.Ordinal) { leaf.Sha256Fingerprint };
        var elementFindings = new Dictionary<string, List<Finding>>(StringComparer.Ordinal);
        MissingIssuer? missing = null;
        var complete = false;
        var trusted = false;
        var current = leaf;

        for (var depth = 0; depth < MaxDepth; depth++)
        {
            if (current.Info.IsSelfSigned)
            {
                complete = true;
                trusted = TrustStore.Contains(current) || (TrustStore.TryAddSystemRoot(current, cancellationToken) && TrustStore.Contains(current));
                path[^1] = path[^1] with { Trusted = trusted };
                break;
            }

            var nameCandidates = unique
                .Where(s => !used.Contains(s.Certificate.Sha256Fingerprint) && current.IssuerNameEquals(s.Certificate))
                .Select(s => s.Certificate)
                .ToList();

            var validCandidates = new List<(OsslCertificate Certificate, IssuerCheck Check)>();
            var wrongCandidates = new List<OsslCertificate>();
            foreach (var candidate in nameCandidates)
            {
                var check = current.CheckIssuedBy(candidate);
                if (check.SignatureValid)
                {
                    validCandidates.Add((candidate, check));
                }
                else
                {
                    wrongCandidates.Add(candidate);
                }
            }

            // Trusted-first, like modern clients: if a trusted root directly issued the current certificate the
            // chain ends here, even when a cross-signed copy of that root was also supplied.
            var trustedIssuer = TrustStore.FindIssuer(current);

            // Several supplied certificates can have issued this one: a CA and its cross-signed copies, e.g. a new root
            // that isn't trusted here and the same root cross-signed by an older one that is. Like clients that try
            // alternative paths, follow the one that leads to a trusted root, whatever order they were supplied in.
            OsslCertificate? next = null;
            IssuerCheck? nextCheck = null;
            if (validCandidates.Count > 0)
            {
                (next, nextCheck) = trustedIssuer is null && validCandidates.Count > 1
                    ? ChooseIssuer(validCandidates, unique, used, publicRoots, path.Skip(1).Count(p => !p.Certificate.Info.IsSelfIssued), cancellationToken)
                    : validCandidates[0];
            }

            // Let the operating system supply a trusted root it hasn't downloaded yet (Windows) before reporting the
            // issuer as missing, and before following a supplied cross-signed copy of a root in Mozilla's list (e.g.
            // ISRG Root X1 signed by DST Root CA X3), so the chain anchors at that root whatever was analyzed before.
            // Only then, because it is slow and may use the network.
            var publicIssuer = trustedIssuer is null ? publicRoots?.FindIssuer(current) : null;
            if (trustedIssuer is null && (next is null || (publicIssuer is not null && !next.Info.IsSelfSigned)) &&
                TrustStore.TryAddSystemRoot(current, cancellationToken))
            {
                trustedIssuer = TrustStore.FindIssuer(current);
            }

            if (trustedIssuer is not null)
            {
                var suppliedCopy = unique.FirstOrDefault(s => s.Certificate.Sha256Fingerprint == trustedIssuer.Sha256Fingerprint);
                path.Add(suppliedCopy is not null
                    ? new PathEntry(suppliedCopy.Certificate, CertificateSource.Provided, suppliedCopy.Index, true)
                    : new PathEntry(trustedIssuer, CertificateSource.TrustStore, null, true));
                used.Add(trustedIssuer.Sha256Fingerprint);
                complete = true;
                trusted = true;
                break;
            }

            if (next is not null && nextCheck is not null)
            {
                if (!nextCheck.KeyIdentifierMatches)
                {
                    AddElementFinding(elementFindings, current, new Finding(Severity.Warning, FindingCode.KeyIdentifierMismatch,
                        $"Key identifier mismatch: {current.Info.DisplayName}",
                        $"The Authority Key Identifier of '{current.Info.DisplayName}' ({current.Info.AuthorityKeyIdentifier}) does not match the " +
                        $"Subject Key Identifier of its issuer '{next.Info.DisplayName}' ({next.Info.SubjectKeyIdentifier}). Some clients will not link them.",
                        current.Sha256Fingerprint));
                }

                if (!nextCheck.IssuerMaySignCertificates)
                {
                    AddElementFinding(elementFindings, next, new Finding(Severity.Error, FindingCode.IssuerCannotSign,
                        $"Issuer may not sign certificates: {next.Info.DisplayName}",
                        $"'{next.Info.DisplayName}' has a Key Usage extension without 'Certificate Sign', so it cannot be used as an issuer.",
                        next.Sha256Fingerprint));
                }

                path.Add(new PathEntry(next, CertificateSource.Provided, IndexOf(unique, next), false));
                used.Add(next.Sha256Fingerprint);
                current = next;
                continue;
            }

            foreach (var wrong in wrongCandidates)
            {
                used.Add(wrong.Sha256Fingerprint);
                findings.Add(new Finding(Severity.Error, FindingCode.WrongIssuerCertificate,
                    $"Wrong intermediate: {wrong.Info.DisplayName}",
                    $"'{wrong.Info.DisplayName}' has the right name to be the issuer of '{current.Info.DisplayName}', but its key did not sign it. " +
                    "It is a different version of that CA certificate (renewed, re-keyed or cross-signed). " +
                    (current.Info.AuthorityKeyIdentifier is { } akid
                        ? $"Use the CA certificate whose Subject Key Identifier is {akid}."
                        : "Download the correct intermediate from your certificate authority."),
                    wrong.Sha256Fingerprint));
            }

            // Not trusted here, but issued by a root in Mozilla's list: the chain is complete, and is reported as
            // "root not trusted on this computer" (or distrusted) rather than as a missing intermediate.
            if (publicIssuer is { } publicRoot)
            {
                path.Add(new PathEntry(publicRoot, CertificateSource.PublicRootList, null, false));
                used.Add(publicRoot.Sha256Fingerprint);
                complete = true;
                break;
            }

            missing = new MissingIssuer(current.Info.Issuer, current.Info.IssuerCommonName, current.Info.AuthorityKeyIdentifier,
                current.Info.CaIssuerUrls, current.Sha256Fingerprint);
            break;
        }

        var chainFingerprints = path.Select(p => p.Certificate.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
        var wrongFingerprints = findings.Where(f => f.Code == FindingCode.WrongIssuerCertificate)
            .Select(f => f.CertificateFingerprint).ToHashSet(StringComparer.Ordinal);
        var unusedForReport = unique.Where(s => !chainFingerprints.Contains(s.Certificate.Sha256Fingerprint)).ToList();

        // 3b. Cross-signed copies of the chain's CAs and the certificates above them (e.g. a new root cross-signed by
        //     an older one). Trusted-first stops at the root this computer trusts; clients without it use the copy.
        var crossSigned = FindCrossSignedPaths(path, complete, unique, [.. chainFingerprints, .. wrongFingerprints.OfType<string>()], publicRoots,
            now, cancellationToken);
        var includedCrossSigned = crossSigned.FirstOrDefault(p => p.IsIncluded);
        var crossSignedFingerprints = crossSigned.SelectMany(p => p.Members).Select(m => m.Certificate.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);

        // 4. Key checks.
        KeyMatchResult? keyMatch = null;
        if (privateKey is not null)
        {
            keyMatch = EvaluateKey(privateKey, leaf, keyMatchedCertificate, findings);
        }
        else if (!serverSent)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.KeyMissing, "No private key supplied",
                "Add the private key to confirm it matches the certificate and to build a PFX file."));
        }

        // 5. Order: each certificate followed by its issuer. The included cross-signed path is a second sequence (the
        //    chain up to the CA it is a copy of, then the path), so the copy may come before or after a supplied root.
        var chainOrder = path.Where(p => p.Index is not null).Select(p => new Supplied(p.Certificate, p.Index!.Value)).ToList();
        var crossOrder = includedCrossSigned is null
            ? []
            : path.Take(includedCrossSigned.ChainIndex).Where(p => p.Index is not null).Select(p => new Supplied(p.Certificate, p.Index!.Value))
                .Concat(includedCrossSigned.Members).ToList();
        static bool InOrder(List<Supplied> sequence) => sequence.Zip(sequence.Skip(1)).All(pair => pair.Second.Index > pair.First.Index);
        var outOfOrder = !InOrder(chainOrder) || !InOrder(crossOrder);

        // Expected: the chain below its root, then the included cross-signed path, then the chain's root (if supplied).
        var suppliedRoot = includedCrossSigned is not null && chainOrder.Count > 1 && chainOrder[^1].Certificate.Info.IsSelfSigned ? chainOrder[^1] : null;
        var ordered = includedCrossSigned is null
            ? chainOrder
            : [.. chainOrder.Where(s => !ReferenceEquals(s, suppliedRoot)), .. includedCrossSigned.Members, .. suppliedRoot is null ? [] : new[] { suppliedRoot }];
        if (outOfOrder)
        {
            var expected = string.Join(" → ", ordered.Select(s => s.Certificate.Info.DisplayName));
            findings.Add(serverSent
                ? new Finding(Severity.Warning, FindingCode.OrderIncorrect, "Server sends the chain out of order",
                    $"Each certificate should be followed by the one that issued it. Expected order: {expected}. " +
                    "Browsers usually cope, but stricter clients (Java, older Android, some API clients) can fail. Fix the order in the server's chain file.")
                : new Finding(Severity.Warning, FindingCode.OrderIncorrect, "Certificates are not in chain order",
                    $"The correct order is: {expected}. CertCheck writes them in the correct order when you export (PFX or PEM)."));
        }
        else if (ordered.Count > 1)
        {
            findings.Add(new Finding(Severity.Ok, FindingCode.OrderCorrect,
                serverSent ? "Server sends the chain in the correct order" : "Certificates are in the correct order",
                "Each certificate is followed by the certificate that issued it."));
        }

        // 6. Extra certificates.
        var reportedMembers = new HashSet<string>(StringComparer.Ordinal);
        var exportedMembers = (includedCrossSigned?.Members ?? []).Select(m => m.Certificate.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
        foreach (var alternate in crossSigned)
        {
            ReportCrossSigned(alternate, path, includedCrossSigned, serverSent, publicRoots, now, reportedMembers, exportedMembers, findings);
        }

        // The chains clients can build: the chain itself and the chain through each cross-signed path.
        List<IReadOnlyList<OsslCertificate>> clientChains = [path.Select(p => p.Certificate).ToList(), .. crossSigned.Select(p => p.Through)];
        foreach (var extra in unusedForReport.Where(s => !wrongFingerprints.Contains(s.Certificate.Sha256Fingerprint) &&
                                                         !crossSignedFingerprints.Contains(s.Certificate.Sha256Fingerprint)))
        {
            var info = extra.Certificate.Info;
            var alternateOf = path.FirstOrDefault(p => p.Certificate.Info.Subject == info.Subject);
            if (serverSent && info.IsSelfSigned && alternateOf is { Index: { } usedAt } && extra.Index < usedAt && !alternateOf.Certificate.Info.IsSelfSigned)
            {
                // A new root this computer doesn't trust, sent ahead of the cross-signed copy the chain goes through.
                findings.Add(new Finding(Severity.Warning, FindingCode.CrossSignedExtra,
                    $"Untrusted root sent before the cross-signed copy: {info.DisplayName}",
                    $"The server sends the self-signed '{info.DisplayName}' (position #{extra.Index + 1}), which this computer does not trust, " +
                    $"before the cross-signed '{alternateOf.Certificate.Info.DisplayName}' (position #{usedAt + 1}) that leads to " +
                    $"'{path[^1].Certificate.Info.DisplayName}'. Clients that don't try other paths (OpenSSL-based clients such as curl and Python) " +
                    "take the first one and fail. Remove the self-signed root from the server's chain file, or send it after the cross-signed copy.",
                    info.Sha256Fingerprint));
                continue;
            }

            // Another version of a CA that a client could take instead (e.g. re-issued by the same CA), but whose own
            // path length limit the chain exceeds. Clients that try other paths skip it; OpenSSL-based clients take the
            // first matching certificate they are sent and reject the chain.
            if (AlternateExceedsLimit(extra.Certificate, clientChains) is { } overLimit)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.PathLengthExceeded,
                    $"Alternate CA certificate exceeds a path length limit: {info.DisplayName}",
                    $"'{info.DisplayName}' (position #{extra.Index + 1}) issued by '{info.IssuerDisplayName}' is another version of " +
                    $"'{info.DisplayName}', which the chain goes through, but it allows {AllowedIntermediates(overLimit.Limit)} below it " +
                    $"(Basic Constraints pathlen:{overLimit.Limit}) and there {(overLimit.Below.Count == 1 ? "is" : "are")} {overLimit.Below.Count}: " +
                    $"{Quoted(overLimit.Below)}. Clients that build the chain through it reject the chain ('path length constraint exceeded'), as " +
                    "OpenSSL-based clients (e.g. curl and Python) do when it is the first matching certificate they are sent. " +
                    (serverSent ? "Remove it from the server's chain file." : "It is not included in exports."),
                    info.Sha256Fingerprint));
                continue;
            }

            if (alternateOf is not null)
            {
                findings.Add(new Finding(Severity.Info, FindingCode.CrossSignedExtra,
                    $"Alternate (cross-signed) CA certificate: {info.DisplayName}",
                    $"'{info.DisplayName}' issued by '{info.IssuerDisplayName}' is another version of a CA already in the chain. " +
                    "Clients that trust the root directly do not need it; it can help very old clients.",
                    info.Sha256Fingerprint));
                continue;
            }

            if (missing is not null && info.IsCertificateAuthority)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.UnrelatedCertificate,
                    $"Not linked to the chain: {info.DisplayName}",
                    $"'{info.DisplayName}' (position #{extra.Index + 1}) is a CA certificate that cannot be connected to the chain, " +
                    $"most likely because the intermediate '{missing.IssuerCommonName ?? missing.IssuerName}' between them is missing.",
                    info.Sha256Fingerprint));
                continue;
            }

            findings.Add(new Finding(Severity.Warning, FindingCode.UnrelatedCertificate,
                $"Unrelated certificate: {info.DisplayName}",
                serverSent
                    ? $"The server sends '{info.DisplayName}' (position #{extra.Index + 1}), which is not part of the chain for its certificate. Remove it from the server configuration."
                    : $"'{info.DisplayName}' (position #{extra.Index + 1}) is not part of this certificate's chain and will not be included in exports.",
                info.Sha256Fingerprint));
        }

        // 7. Completeness and trust, cross-checked with Mozilla's public root list when available. Only a self-signed
        //    root is compared: the trust store can also hold other certificates (e.g. a cross-certificate) as anchors.
        var last = path[^1];
        bool? rootInPublicList = complete && path.Count > 1 && last.Certificate.Info.IsSelfSigned
            ? publicRoots?.ContainsEquivalent(last.Certificate)
            : null;
        var rootDistrusted = complete && !trusted && TrustStore.IsDistrusted(last.Certificate);
        if (path.Count == 1 && leaf.Info.IsSelfSigned)
        {
            findings.Add(new Finding(trusted ? Severity.Info : serverSent || rootDistrusted ? Severity.Error : Severity.Warning, FindingCode.SelfSignedLeaf, "Self-signed certificate",
                trusted
                    ? "The certificate is self-signed and is trusted on this computer only because it is installed as a trusted root."
                    : rootDistrusted
                        ? "The certificate is self-signed, and this computer explicitly distrusts it (it is in the Disallowed certificate store)."
                        : "The certificate is self-signed. Clients will show security warnings unless it is installed as trusted on every client.",
                leaf.Sha256Fingerprint));
        }
        else if (missing is not null)
        {
            var name = missing.IssuerCommonName ?? missing.IssuerName;
            var where = missing.CaIssuerUrls.Count > 0
                ? $" It can usually be downloaded from {missing.CaIssuerUrls[0]} (use 'Fetch missing intermediates')."
                : " Download it from your certificate authority's repository.";
            findings.Add(serverSent
                ? new Finding(Severity.Error, FindingCode.MissingIntermediate, $"Server does not send intermediate: {name}",
                    $"The certificate '{current.Info.DisplayName}' was issued by '{name}', which the server does not send and which is not a trusted root. " +
                    "Browsers may work around this, but curl, Java, Android, mobile apps and API clients will fail with 'unable to get local issuer certificate'." + where)
                : new Finding(Severity.Error, FindingCode.MissingIntermediate, $"Missing intermediate certificate: {name}",
                    $"'{current.Info.DisplayName}' was issued by '{missing.IssuerName}', which was not supplied and is not a trusted root on this computer." + where));
        }
        else if (complete)
        {
            if (last.Source == CertificateSource.Provided && path.Count > 1)
            {
                findings.Add(serverSent
                    ? new Finding(Severity.Info, FindingCode.RootIncluded, "Server sends the root certificate",
                        $"Sending the root '{last.Certificate.Info.DisplayName}' is unnecessary (clients use their own trusted copy) and adds bytes to every handshake, but it is harmless.",
                        last.Certificate.Sha256Fingerprint)
                    : new Finding(Severity.Info, FindingCode.RootIncluded, "Root certificate included",
                        $"The root '{last.Certificate.Info.DisplayName}' was supplied. Including it is optional; servers normally send only the intermediates.",
                        last.Certificate.Sha256Fingerprint));
            }

            if (path.Count > 1)
            {
                var rootName = last.Certificate.Info.DisplayName;
                var rootFingerprint = last.Certificate.Sha256Fingerprint;
                if (trusted)
                {
                    findings.Add(new Finding(Severity.Ok, FindingCode.RootTrusted, $"Chains to trusted root: {rootName}",
                        $"The root CA is in the {TrustStore.Description}." +
                        (rootInPublicList == true ? $" It is also in {publicRoots!.Description}, which Firefox, curl and most Linux systems use." : string.Empty),
                        rootFingerprint));
                    if (rootInPublicList == false && includedCrossSigned is { RootInPublicList: true, Root: { } crossRoot })
                    {
                        var copy = includedCrossSigned.Members[0].Certificate.Info;
                        findings.Add(new Finding(Severity.Info, FindingCode.RootNotInPublicList, $"Root not in Mozilla's root list, but cross-signed: {rootName}",
                            $"{publicRoots!.Description} does not include '{rootName}', but the chain also has '{copy.DisplayName}' cross-signed by " +
                            $"'{copy.IssuerDisplayName}', and the list includes '{crossRoot.Info.DisplayName}'. Firefox, curl, most Linux systems and " +
                            "many API clients build the chain through the cross-signed copy, so they trust it too" +
                            (serverSent ? "." : " (exports include the cross-signed copy)."), rootFingerprint));
                    }
                    else if (rootInPublicList == false)
                    {
                        findings.Add(new Finding(Severity.Info, FindingCode.RootNotInPublicList, $"Root not in Mozilla's root list: {rootName}",
                            $"This computer trusts '{rootName}', but {publicRoots!.Description} does not include it. Firefox, curl, most Linux " +
                            "systems and many API clients use that list, so they reject this chain unless the root is installed on them. " +
                            "This is expected for a private or internal CA.", rootFingerprint));
                    }
                }
                else if (rootDistrusted)
                {
                    findings.Add(new Finding(Severity.Error, FindingCode.RootDistrusted, $"Root explicitly distrusted on this computer: {rootName}",
                        $"'{rootName}' is in this computer's Disallowed (explicitly distrusted) certificate store, so this computer rejects the chain" +
                        (rootInPublicList == true ? $" even though {publicRoots!.Description} still includes it" : string.Empty) +
                        ". A root is distrusted on purpose (by Microsoft or an administrator): use a certificate from another CA.", rootFingerprint));
                }
                else if (rootInPublicList == true)
                {
                    findings.Add(new Finding(Severity.Warning, FindingCode.RootNotTrusted, $"Root not trusted on this computer: {rootName}",
                        $"'{rootName}' is in {publicRoots!.Description}, so Firefox, curl and most Linux systems trust this chain, " +
                        $"but it is not in the {TrustStore.Description}. " +
                        (OperatingSystem.IsWindows()
                            ? "Windows downloads roots in Microsoft's program the first time they are needed and could not confirm this one: " +
                              "the computer may be offline, automatic root updates may be turned off by policy, or Microsoft may not include this root."
                            : "Updating the operating system's CA certificates usually adds it."), rootFingerprint));
                }
                else
                {
                    findings.Add(new Finding(serverSent ? Severity.Error : Severity.Warning, FindingCode.RootNotTrusted, $"Root not trusted on this computer: {rootName}",
                        "The chain is complete but its root is not in the " + TrustStore.Description + ". " +
                        "If this is a private / internal CA, every client must have this root installed.", rootFingerprint));
                }

                var intermediates = path.Count(p => !p.Certificate.Info.IsSelfSigned) - 1;
                findings.Add(new Finding(Severity.Ok, FindingCode.ChainComplete, "Chain is complete",
                    $"{leaf.Info.DisplayName} → {intermediates} intermediate(s) → {last.Certificate.Info.DisplayName}"));
            }
        }

        // 7b. Path length limits (Basic Constraints pathlen) of the chain's CA certificates. For the root the chain
        //     ends at, clients apply the limit of their own copy, which can differ from a supplied one.
        var limits = LimitsAlong(path.Select(p => p.Certificate).ToList(), publicRoots);
        var anchorFrom = path.Count > 1 ? LimitsOf(last.Certificate, publicRoots).From : null;
        // Names the clients' own copy of the root when the exceeded limit is that copy's.
        string LimitText(PathLengthViolation violation) =>
            $"Basic Constraints pathlen:{violation.Limit}" +
            (violation.Position == path.Count - 1 && anchorFrom is not null ? $" in the copy in {anchorFrom}, which clients use" : string.Empty);

        var violations = PathLengthViolations(limits).ToList();
        foreach (var violation in violations)
        {
            var certificate = path[violation.Position].Certificate;
            var ca = certificate.Info;

            // A usable cross-signed path that avoids this CA (e.g. a copy of a trusted root that breaks the limit,
            // which trusted-first ends the chain at): clients that try other paths build the chain through it instead.
            var around = crossSigned.FirstOrDefault(p => p.ChainIndex <= violation.Position &&
                                                         (p.JoinsChainAt is not { } join || join > violation.Position) &&
                                                         p.NotCurrent is null && p.TooLong is null && (p.RootTrusted || p.RootInPublicList == true));
            var copy = around?.Members[0];
            AddElementFinding(elementFindings, certificate, new Finding(Severity.Error, FindingCode.PathLengthExceeded,
                $"Path length limit exceeded: {ca.DisplayName}",
                $"'{ca.DisplayName}' allows {AllowedIntermediates(violation.Limit)} below it ({LimitText(violation)}), but this " +
                $"chain has {violation.Below.Count} between it and '{leaf.Info.DisplayName}': {Quoted(violation.Below)}. " +
                (copy is null
                    ? "Clients reject the chain ('path length constraint exceeded'). The usual cause is an intermediate that doesn't belong in " +
                      "this chain (e.g. an extra or cross-signed CA certificate); if they all belong, the CA has to reissue the certificate from " +
                      "a CA certificate that allows it."
                    : "Clients that build the chain this way reject it ('path length constraint exceeded'). Clients that try other paths " +
                      $"(e.g. Windows, Chrome and Firefox) can build it through the cross-signed '{copy.Certificate.Info.DisplayName}' " +
                      $"(position #{copy.Index + 1}, issued by '{copy.Certificate.Info.IssuerDisplayName}') instead, which is within the limits; " +
                      "clients that don't (e.g. OpenSSL-based ones such as curl and Python) can still fail."),
                ca.Sha256Fingerprint));
        }

        // RFC 5280 (and OpenSSL) don't count self-issued certificates (e.g. a key rollover certificate) towards a
        // limit, but Firefox (mozilla::pkix) and Go count every CA certificate.
        var exceeded = violations.Select(v => v.Position).ToHashSet();
        foreach (var violation in PathLengthViolations(limits, countSelfIssued: true).Where(v => !exceeded.Contains(v.Position)))
        {
            var certificate = path[violation.Position].Certificate;
            var ca = certificate.Info;
            var selfIssued = violation.Below.Where(c => c.IsSelfIssued).ToList();
            AddElementFinding(elementFindings, certificate, new Finding(Severity.Warning, FindingCode.PathLengthExceeded,
                $"Path length limit met only by not counting a self-issued certificate: {ca.DisplayName}",
                $"'{ca.DisplayName}' allows {AllowedIntermediates(violation.Limit)} below it ({LimitText(violation)}), and this chain has " +
                $"{violation.Below.Count} between it and '{leaf.Info.DisplayName}' counting the self-issued (key rollover) " +
                $"{(selfIssued.Count == 1 ? "certificate" : "certificates")} {Quoted(selfIssued)}. RFC 5280 and OpenSSL don't count " +
                "self-issued certificates, so they accept the chain, but Firefox and Go count every CA certificate and reject it " +
                "('path length constraint exceeded', 'too many intermediates'). For those clients, the chain must be within the limit " +
                "with every CA certificate counted.",
                ca.Sha256Fingerprint));
        }

        // 8. Per-certificate checks.
        var elements = new List<ChainElement>();
        for (var i = 0; i < path.Count; i++)
        {
            var entry = path[i];
            var role = i == 0 ? ChainRole.EndEntity : entry.Certificate.Info.IsSelfSigned ? ChainRole.Root : ChainRole.Intermediate;
            var list = elementFindings.TryGetValue(entry.Certificate.Sha256Fingerprint, out var existing) ? existing : [];
            CheckCertificate(entry.Certificate, role, i, path.Count, now, options.ExpiringSoonDays, list);
            findings.AddRange(list);
            elements.Add(new ChainElement
            {
                Certificate = entry.Certificate.Info,
                Role = role,
                Source = entry.Source,
                ProvidedIndex = entry.Index,
                IsTrustedRoot = entry.Trusted,
                InPublicRootList = role == ChainRole.Root ? publicRoots?.ContainsEquivalent(entry.Certificate) : null,
                Findings = list,
            });
        }

        // 9. Host names.
        foreach (var host in options.HostNames.Where(h => !string.IsNullOrWhiteSpace(h)).Select(h => h.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            findings.Add(leaf.MatchesHost(host)
                ? new Finding(Severity.Ok, FindingCode.HostnameMatch, $"Valid for {host}",
                    $"'{host}' is covered by the certificate's names.", leaf.Sha256Fingerprint)
                : new Finding(Severity.Error, FindingCode.HostnameMismatch, $"Not valid for {host}",
                    $"The certificate does not cover '{host}'. It is valid for: {DescribeNames(leaf.Info)}.", leaf.Sha256Fingerprint));
        }

        // 10. Independent cross-check with OpenSSL's own path builder / verifier. It is given what the server sends, in
        //     its order; for supplied certificates, what CertCheck exports (the chain, then the included cross-signed
        //     path), so a certificate left out of exports (e.g. a cross-signed copy beyond a path length limit) can't
        //     change the result. A distrusted root isn't tried as an anchor: the plain failure stands.
        var verifyIntermediates = serverSent
            ? unique.Select(s => s.Certificate).Where(c => !ReferenceEquals(c, leaf)).ToList()
            : path.Skip(1).Where(p => p.Source == CertificateSource.Provided).Select(p => p.Certificate)
                .Concat((includedCrossSigned?.Members ?? []).Select(m => m.Certificate)).ToList();
        var (verified, verifyText, verifyFinding) = VerifyWithOpenSsl(leaf, verifyIntermediates, path, complete && !trusted && !rootDistrusted,
            rootInPublicList == true ? publicRoots : null, serverSent, now);
        findings.Add(verifyFinding);

        return new ChainAnalysis
        {
            SourceKind = options.SourceKind,
            SuppliedCertificates = unique.Select(s => s.Certificate.Info).ToList(),
            Chain = elements,
            UnusedCertificates = unusedForReport.Select(s => s.Certificate.Info).ToList(),
            CrossSignedPaths = crossSigned.Select(p => new CrossSignedPath
            {
                ChainIndex = p.ChainIndex,
                IsCopyOfRoot = p.CopyOfRoot,
                Certificates = p.Members.Select(m => m.Certificate.Info).ToList(),
                ProvidedIndices = p.Members.Select(m => m.Index).ToList(),
                JoinsChainAt = p.JoinsChainAt,
                Root = p.Root?.Info,
                RootSource = p.RootSource,
                RootTrusted = p.RootTrusted,
                RootTrustChecked = p.RootTrustChecked,
                RootInPublicList = p.RootInPublicList,
                IsCurrent = p.NotCurrent is null,
                ExceedsPathLength = p.TooLong is not null,
                IsIncluded = p.IsIncluded,
            }).ToList(),
            Missing = missing,
            KeyMatch = keyMatch,
            Findings = findings,
            IsComplete = complete,
            IsTrusted = trusted,
            IsOutOfOrder = outOfOrder,
            OpenSslVerifyResult = verifyText,
            OpenSslVerified = verified,
            TrustStore = TrustStore,
            PublicRoots = publicRoots,
        };
    }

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
    private static OsslCertificate GuessEndEntity(List<Supplied> unique)
    {
        var bottom = unique.Where(s => !IssuesAnother(s.Certificate, unique)).ToList();
        return (bottom.FirstOrDefault(s => !s.Certificate.Info.IsCertificateAuthority)
                ?? bottom.FirstOrDefault()
                ?? unique[0]).Certificate;
    }

    /// <summary>
    /// Returns whether <paramref name="candidate"/> issued (and signed) another supplied certificate that is not
    /// self-signed.
    /// </summary>
    private static bool IssuesAnother(OsslCertificate candidate, List<Supplied> unique) => unique.Any(other =>
        !ReferenceEquals(other.Certificate, candidate) &&
        other.Certificate.IssuerNameEquals(candidate) &&
        !other.Certificate.Info.IsSelfSigned &&
        other.Certificate.CheckIssuedBy(candidate).SignatureValid);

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

    /// <summary>
    /// Picks the issuer to follow among supplied certificates that all issued the current one: the first, in supplied
    /// order, of those that lead (through the other supplied certificates, within their path length limits) to a root
    /// this computer trusts, else to a root in Mozilla's list, else to any root. Before passing over a self-signed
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
    /// <param name="cancellationToken">Stops waiting for the operating system's root lookup.</param>
    /// <returns>The candidate to follow, with its check.</returns>
    private (OsslCertificate, IssuerCheck) ChooseIssuer(List<(OsslCertificate Certificate, IssuerCheck Check)> candidates, List<Supplied> unique,
        HashSet<string> used, PublicRootList? publicRoots, int below, CancellationToken cancellationToken)
    {
        var ranked = candidates.OrderByDescending(c => ReachOf(c.Certificate, unique, used, publicRoots, below)).ToList();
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
    private Reach ReachOf(OsslCertificate start, List<Supplied> unique, HashSet<string> used, PublicRootList? publicRoots, int below)
    {
        var visited = new HashSet<string>(used, StringComparer.Ordinal);
        var budget = MaxSearch;
        return From(start, below, 0);

        // The best way up from current, depth issuer steps above start.
        Reach From(OsslCertificate current, int below, int depth)
        {
            if (depth >= MaxDepth || --budget < 0)
            {
                return Reach.Nowhere;
            }

            if (TooLong(LimitsOf(current, publicRoots).Certificate, below))
            {
                return Reach.BreaksLimit;
            }

            if (current.Info.IsSelfSigned)
            {
                return TrustStore.Contains(current) ? Reach.TrustedRoot
                    : publicRoots?.ContainsEquivalent(current) == true ? Reach.PublicRoot
                    : Reach.UntrustedRoot;
            }

            if (!current.Info.IsSelfIssued)
            {
                below++;
            }

            // Trusted-first, like the walk: a trusted root that issued it ends the way up.
            if (TrustStore.FindIssuer(current) is { } anchor)
            {
                return TooLong(anchor, below) ? Reach.BreaksLimit : Reach.TrustedRoot;
            }

            var issuers = unique.Where(s => !visited.Contains(s.Certificate.Sha256Fingerprint) &&
                                            current.IssuerNameEquals(s.Certificate) && current.CheckIssuedBy(s.Certificate).SignatureValid).ToList();
            if (issuers.Count == 0)
            {
                return publicRoots?.FindIssuer(current) is not { } publicRoot ? Reach.Nowhere
                    : TooLong(publicRoot, below) ? Reach.BreaksLimit
                    : Reach.PublicRoot;
            }

            visited.Add(current.Sha256Fingerprint);
            var best = Reach.BreaksLimit;
            foreach (var issuer in issuers)
            {
                var reach = From(issuer.Certificate, below, depth + 1);
                if (reach > best)
                {
                    best = reach;
                }

                if (best == Reach.TrustedRoot)
                {
                    break;
                }
            }

            visited.Remove(current.Sha256Fingerprint);
            return best;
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
    private static PathLengthViolation? AlternateExceedsLimit(OsslCertificate extra, IEnumerable<IReadOnlyList<OsslCertificate>> chains)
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
                if (chain[i].Info.Subject == extra.Info.Subject && below.Count > limit && chain[i - 1].CheckIssuedBy(extra).SignatureValid)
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
    /// another issuer) and follows each up through the remaining supplied certificates, or a CA higher up in the chain,
    /// to its root. When several supplied certificates could be the next issuer, each way up is tried and the best one
    /// is kept: usable (current and within path length limits) first, then by its root (trusted here, in Mozilla's
    /// list, any root).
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
    /// <param name="cancellationToken">Stops waiting for the operating system's root lookup.</param>
    /// <returns>One path for each cross-signed copy, in chain order, with at most one marked as included.</returns>
    private List<AlternatePath> FindCrossSignedPaths(List<PathEntry> path, bool complete, List<Supplied> unique, HashSet<string> exclusive,
        PublicRootList? publicRoots, DateTimeOffset now, CancellationToken cancellationToken)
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
            var copies = unique.Where(s => !s.Certificate.Info.IsSelfSigned &&
                                           s.Certificate.Info.Subject == replaced.Subject &&
                                           s.Certificate.Info.Issuer != replaced.Issuer &&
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

        // The copy of the chain's root that is sent / exported: a usable one (current, within path length limits) that
        // leads to a root clients trust. That is one in Mozilla's list, or one this computer trusts when the chain's
        // own root isn't in that list (e.g. a private CA). Older clients (e.g. OpenSSL 1.0.1) build the chain through a
        // copy they are sent, and fail if they can't use it.
        var chainRootInPublicList = path[^1].Certificate.Info.IsSelfSigned &&
                                    (path[^1].Source == CertificateSource.PublicRootList || publicRoots?.ContainsEquivalent(path[^1].Certificate) == true);
        var included = paths
            .Where(p => p.CopyOfRoot && p.NotCurrent is null && p.TooLong is null &&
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
            var budget = MaxSearch;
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
                if (--budget < 0)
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
                                                current.IssuerNameEquals(s.Certificate) && current.CheckIssuedBy(s.Certificate).SignatureValid).ToList();
                if (issuers.Count == 0)
                {
                    routes.Add(publicRoots?.FindIssuer(current) is { } publicRoot
                        ? EndAt([.. trail], publicRoot, CertificateSource.PublicRootList, false)
                        : new Route([.. trail], null, null, null, false));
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
        var intro = $"'{info.DisplayName}' (position #{copy.Index + 1}) issued by '{info.IssuerDisplayName}' is a cross-signed copy of " +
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
    /// the end-entity certificate, its names and usage.
    /// </summary>
    private static void CheckCertificate(OsslCertificate certificate, ChainRole role, int position, int chainLength,
        DateTimeOffset now, int expiringSoonDays, List<Finding> list)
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
            if (signature.Contains("md5") || signature.Contains("sha1"))
            {
                list.Add(new Finding(Severity.Error, FindingCode.WeakSignature, $"Weak signature algorithm: {name}",
                    $"Signed with {info.SignatureAlgorithm}. SHA-1 and MD5 signatures are rejected by modern clients; reissue with SHA-256 or better.", fp));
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
            ? info.SubjectAlternativeNames.Select(n => n.Contains(':') ? n[(n.IndexOf(':') + 1)..] : n)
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
