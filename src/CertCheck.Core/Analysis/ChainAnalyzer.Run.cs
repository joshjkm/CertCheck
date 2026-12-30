using CertCheck.Core.Certificates;

namespace CertCheck.Core.Analysis;

public sealed partial class ChainAnalyzer
{
    /// <summary>One run of <see cref="Analyze"/>: its input, and what each step found for the steps after it.</summary>
    private sealed class AnalysisRun(ChainAnalyzer analyzer, OsslPrivateKey? privateKey, ChainAnalysisOptions options, CancellationToken cancellationToken)
    {
        private readonly OsslPrivateKey? _privateKey = privateKey;
        private readonly ChainAnalysisOptions _options = options;
        private readonly CancellationToken _cancellationToken = cancellationToken;
        private readonly DateTimeOffset _now = options.Now ?? DateTimeOffset.UtcNow;
        private readonly bool _serverSent = options.SourceKind == ChainSourceKind.ServerSent;
        /// <summary>Mozilla's root list, read once: an update can replace it while the analysis runs.</summary>
        private readonly PublicRootList? _publicRoots = analyzer.TrustStore.PublicRoots;
        private readonly List<Finding> _findings = [];
        private readonly IssuerSearch _search = new(cancellationToken);

        /// <summary>The supplied certificates, without duplicates.</summary>
        private readonly List<Supplied> _unique = [];
        /// <summary>The supplied certificate the private key belongs to, if any.</summary>
        private OsslCertificate? _keyMatchedCertificate;
        private OsslCertificate _leaf = null!;

        /// <summary>The chain, from the leaf up.</summary>
        private readonly List<PathEntry> _path = [];
        /// <summary>The fingerprints of the certificates that are in the chain or were rejected for it.</summary>
        private readonly HashSet<string> _used = new(StringComparer.Ordinal);
        /// <summary>The findings about certificates of the chain, by fingerprint.</summary>
        private readonly Dictionary<string, List<Finding>> _elementFindings = new(StringComparer.Ordinal);
        /// <summary>The certificate whose issuer is looked for; the last of the chain when the issuer is missing.</summary>
        private OsslCertificate _current = null!;
        private MissingIssuer? _missing;
        private bool _complete;
        /// <summary>Whether the chain has more issuers than <see cref="MaxDepth"/>, so it wasn't followed to its end.</summary>
        private bool _tooLong;
        private bool _trusted;

        /// <summary>The supplied certificates that aren't in the chain.</summary>
        private List<Supplied> _unused = [];
        private HashSet<string?> _wrongFingerprints = [];
        private List<AlternatePath> _crossSigned = [];
        /// <summary>The cross-signed path that is sent or exported, if any.</summary>
        private AlternatePath? _includedCrossSigned;
        private HashSet<string> _crossSignedFingerprints = [];

        private KeyMatchResult? _keyMatch;
        private bool _outOfOrder;
        private bool? _rootInPublicList;
        private bool _rootDistrusted;
        /// <summary>Whether a certificate below the root is explicitly distrusted, so the chain isn't trusted.</summary>
        private bool _certificateDistrusted;
        /// <summary>Whether this computer trusts the root, but not for the TLS server certificate the chain is for.</summary>
        private bool _rootNotForServers;

        private ITrustStore TrustStore => analyzer.TrustStore;

        /// <summary>Gets the last certificate of the chain: its root when the chain is complete.</summary>
        private PathEntry Last => _path[^1];

        /// <summary>Runs the analysis.</summary>
        /// <param name="certificates">The certificates as supplied, or in the order the server sent them.</param>
        /// <returns>The analysis.</returns>
        public ChainAnalysis Run(IReadOnlyList<OsslCertificate> certificates)
        {
            if (!RemoveDuplicates(certificates))
            {
                return Empty(_options.SourceKind, _findings, TrustStore, _publicRoots);
            }

            // Findings are listed in the order they are added, so the order of these steps matters.
            FindEndEntity();
            BuildChain();
            FindCrossSigned();
            CheckKey();
            CheckOrder();
            ReportExtras();
            ReportCompleteness();
            CheckPathLengths();
            var elements = CheckCertificates();
            CheckHostNames();
            var (verified, verifyText) = VerifyIndependently();

            return new ChainAnalysis
            {
                SourceKind = _options.SourceKind,
                SuppliedCertificates = _unique.Select(s => s.Certificate.Info).ToList(),
                Chain = elements,
                UnusedCertificates = _unused.Select(s => s.Certificate.Info).ToList(),
                CrossSignedPaths = _crossSigned.Select(p => new CrossSignedPath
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
                    IsOnlyPublicPath = IsOnlyWayToPublicRoot(p, _path, _includedCrossSigned, _publicRoots) && !p.Through.Any(TrustStore.IsDistrusted),
                }).ToList(),
                Missing = _missing,
                KeyMatch = _keyMatch,
                Findings = _findings,
                IsComplete = _complete,
                IsTrusted = _trusted && !_certificateDistrusted && !_rootNotForServers,
                IsOutOfOrder = _outOfOrder,
                OpenSslVerifyResult = verifyText,
                OpenSslVerified = verified,
                TrustStore = TrustStore,
                PublicRoots = _publicRoots,
            };
        }

        /// <summary>Removes exact duplicates, remembering the original positions; returns false when no certificate was supplied.</summary>
        private bool RemoveDuplicates(IReadOnlyList<OsslCertificate> certificates)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (var i = 0; i < certificates.Count; i++)
            {
                var certificate = certificates[i];
                if (!seen.Add(certificate.Sha256Fingerprint))
                {
                    _findings.Add(new Finding(Severity.Warning, FindingCode.DuplicateCertificate,
                        $"Duplicate certificate: {certificate.Info.DisplayName}",
                        _serverSent
                            ? $"The server sends '{certificate.Info.DisplayName}' more than once (position #{i + 1}). Remove the duplicate from the server's chain file."
                            : $"'{certificate.Info.DisplayName}' appears more than once (position #{i + 1}). The duplicate is ignored.",
                        certificate.Sha256Fingerprint));
                    continue;
                }

                _unique.Add(new Supplied(certificate, i));
            }

            if (_unique.Count == 0)
            {
                _findings.Add(new Finding(Severity.Error, FindingCode.NoCertificates, "No certificate supplied",
                    _serverSent ? "The server did not send any certificate." : "Paste or open the certificate (PEM) to analyse."));
                return false;
            }

            return true;
        }

        /// <summary>Identifies the end-entity (leaf) certificate.</summary>
        private void FindEndEntity()
        {
            if (_privateKey is not null)
            {
                _keyMatchedCertificate = _unique.FirstOrDefault(s => s.Certificate.MatchesPrivateKey(_privateKey))?.Certificate;
            }

            if (_serverSent)
            {
                _leaf = _unique[0].Certificate;
            }
            else
            {
                // The key picks the end-entity (e.g. the renewed certificate rather than the old one), but not a CA
                // certificate that issued another supplied certificate: such a key is reported as a CA's rather than taken
                // as the server's.
                _leaf = _keyMatchedCertificate is not null && !IssuesAnother(_keyMatchedCertificate, _unique, _search)
                    ? _keyMatchedCertificate
                    : GuessEndEntity(_unique, _search);
            }
        }

        /// <summary>Walks from the leaf up to a root.</summary>
        private void BuildChain()
        {
            _path.Add(new PathEntry(_leaf, CertificateSource.Provided, IndexOf(_unique, _leaf), false));
            _used.Add(_leaf.Sha256Fingerprint);
            _current = _leaf;
            for (var depth = 0; depth < MaxDepth; depth++)
            {
                if (!AddIssuer())
                {
                    return;
                }
            }

            // The last issuer followed can still be the root, which ends the chain.
            if (_current.Info.IsSelfSigned)
            {
                AddIssuer();
            }
            else
            {
                _tooLong = true;
            }
        }

        /// <summary>
        /// Adds the issuer of the current certificate to the chain, or records that it is missing; returns false when the
        /// chain ends.
        /// </summary>
        private bool AddIssuer()
        {
            if (_current.Info.IsSelfSigned)
            {
                _complete = true;
                _trusted = TrustStore.Contains(_current) || (TrustStore.TryAddSystemRoot(_current, _cancellationToken) && TrustStore.Contains(_current));
                _path[^1] = _path[^1] with { Trusted = _trusted };
                return false;
            }

            var (validCandidates, wrongCandidates) = SuppliedIssuers();

            // Trusted-first, like modern clients: if a trusted root directly issued the current certificate the
            // chain ends here, even when a cross-signed copy of that root was also supplied.
            var trustedIssuer = TrustStore.FindIssuer(_current);

            // Several supplied certificates can have issued this one: a CA and its cross-signed copies, e.g. a new root
            // that isn't trusted here and the same root cross-signed by an older one that is. Like clients that try
            // alternative paths, follow the one that leads to a trusted root, whatever order they were supplied in.
            OsslCertificate? next = null;
            IssuerCheck? nextCheck = null;
            var below = _path.Skip(1).Count(p => !p.Certificate.Info.IsSelfIssued);
            if (validCandidates.Count > 0)
            {
                (next, nextCheck) = trustedIssuer is null && validCandidates.Count > 1
                    ? analyzer.ChooseIssuer(validCandidates, _unique, _used, _publicRoots, below, _now, _search, _cancellationToken)
                    : validCandidates[0];
            }

            // Let the operating system supply a trusted root it hasn't downloaded yet (Windows) before reporting the
            // issuer as missing, and before following a supplied cross-signed copy of a root in Mozilla's list (e.g.
            // ISRG Root X1 signed by DST Root CA X3), so the chain anchors at that root whatever was analyzed before.
            // Only then, because it is slow and may use the network.
            var publicIssuer = trustedIssuer is null ? _publicRoots?.FindIssuer(_current) : null;
            if (trustedIssuer is null && (next is null || (publicIssuer is not null && !next.Info.IsSelfSigned)) &&
                TrustStore.TryAddSystemRoot(_current, _cancellationToken))
            {
                trustedIssuer = TrustStore.FindIssuer(_current);
            }

            if (trustedIssuer is not null)
            {
                var suppliedCopy = _unique.FirstOrDefault(s => s.Certificate.Sha256Fingerprint == trustedIssuer.Sha256Fingerprint);
                _path.Add(suppliedCopy is not null
                    ? new PathEntry(suppliedCopy.Certificate, CertificateSource.Provided, suppliedCopy.Index, true)
                    : new PathEntry(trustedIssuer, CertificateSource.TrustStore, null, true));
                _used.Add(trustedIssuer.Sha256Fingerprint);
                _complete = true;
                _trusted = true;
                return false;
            }

            // A root in Mozilla's list issued this one: end there (at the supplied version of it, if any) rather than
            // follow a cross-signed copy that leads to no better root, e.g. to one nobody sent.
            if (publicIssuer is not null && next is { Info.IsSelfSigned: false } copy)
            {
                var (root, rootCheck) = validCandidates.FirstOrDefault(c => c.Certificate.Info.IsSelfSigned);
                if (!analyzer.FollowsCopy(copy, root ?? publicIssuer, _unique, _used, _publicRoots, below, _now, _search, _cancellationToken))
                {
                    (next, nextCheck) = (root, rootCheck);
                }
            }

            if (next is not null && nextCheck is not null)
            {
                ReportIssuerProblems(next, nextCheck);
                _path.Add(new PathEntry(next, CertificateSource.Provided, IndexOf(_unique, next), false));
                _used.Add(next.Sha256Fingerprint);
                _current = next;
                return true;
            }

            if (validCandidates.Count == 0)
            {
                ReportWrongIntermediates(wrongCandidates);
            }

            // Not trusted here, but issued by a root in Mozilla's list: the chain is complete, and is reported as
            // "root not trusted on this computer" (or distrusted) rather than as a missing intermediate.
            if (publicIssuer is { } publicRoot)
            {
                _path.Add(new PathEntry(publicRoot, CertificateSource.PublicRootList, null, false));
                _used.Add(publicRoot.Sha256Fingerprint);
                _complete = true;
                return false;
            }

            _missing = new MissingIssuer(_current.Info.Issuer, _current.Info.IssuerCommonName, _current.Info.AuthorityKeyIdentifier,
                _current.Info.CaIssuerUrls, _current.Sha256Fingerprint);
            return false;
        }

        /// <summary>
        /// Returns the supplied certificates with the name of the current one's issuer: those whose key signed it, and those
        /// whose key didn't.
        /// </summary>
        private (List<(OsslCertificate Certificate, IssuerCheck Check)> Valid, List<OsslCertificate> Wrong) SuppliedIssuers()
        {
            var nameCandidates = _unique
                .Where(s => !_used.Contains(s.Certificate.Sha256Fingerprint) && _current.IssuerNameEquals(s.Certificate))
                .Select(s => s.Certificate)
                .ToList();

            var validCandidates = new List<(OsslCertificate Certificate, IssuerCheck Check)>();
            var wrongCandidates = new List<OsslCertificate>();
            foreach (var candidate in nameCandidates)
            {
                var check = _search.Check(_current, candidate);
                if (check.SignatureValid)
                {
                    validCandidates.Add((candidate, check));
                }
                else
                {
                    wrongCandidates.Add(candidate);
                }
            }

            return (validCandidates, wrongCandidates);
        }

        /// <summary>Reports what clients may hold against the link from the current certificate to its issuer.</summary>
        private void ReportIssuerProblems(OsslCertificate next, IssuerCheck nextCheck)
        {
            if (!nextCheck.KeyIdentifierMatches)
            {
                AddElementFinding(_elementFindings, _current, new Finding(Severity.Warning, FindingCode.KeyIdentifierMismatch,
                    $"Key identifier mismatch: {_current.Info.DisplayName}",
                    $"The Authority Key Identifier of '{_current.Info.DisplayName}' ({_current.Info.AuthorityKeyIdentifier}) does not match the " +
                    $"Subject Key Identifier of its issuer '{next.Info.DisplayName}' ({next.Info.SubjectKeyIdentifier}). Some clients will not link them.",
                    _current.Sha256Fingerprint));
            }

            if (!nextCheck.IssuerMaySignCertificates)
            {
                AddElementFinding(_elementFindings, next, new Finding(Severity.Error, FindingCode.IssuerCannotSign,
                    $"Issuer may not sign certificates: {next.Info.DisplayName}",
                    $"'{next.Info.DisplayName}' has a Key Usage extension without 'Certificate Sign', so it cannot be used as an issuer.",
                    next.Sha256Fingerprint));
            }
        }

        /// <summary>Reports the supplied certificates that have the name of the current one's issuer but not its key.</summary>
        private void ReportWrongIntermediates(List<OsslCertificate> wrongCandidates)
        {
            foreach (var wrong in wrongCandidates)
            {
                _used.Add(wrong.Sha256Fingerprint);
                _findings.Add(new Finding(Severity.Error, FindingCode.WrongIssuerCertificate,
                    $"Wrong intermediate: {wrong.Info.DisplayName}",
                    $"'{wrong.Info.DisplayName}' has the right name to be the issuer of '{_current.Info.DisplayName}', but its key did not sign it. " +
                    "It is a different version of that CA certificate (renewed, re-keyed or cross-signed). " +
                    (_current.Info.AuthorityKeyIdentifier is { } akid
                        ? $"Use the CA certificate whose Subject Key Identifier is {akid}."
                        : "Download the correct intermediate from your certificate authority."),
                    wrong.Sha256Fingerprint));
            }
        }

        /// <summary>Finds the certificates the chain doesn't use, and which of them form cross-signed paths.</summary>
        private void FindCrossSigned()
        {
            var chainFingerprints = _path.Select(p => p.Certificate.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
            _wrongFingerprints = _findings.Where(f => f.Code == FindingCode.WrongIssuerCertificate)
                .Select(f => f.CertificateFingerprint).ToHashSet(StringComparer.Ordinal);
            _unused = _unique.Where(s => !chainFingerprints.Contains(s.Certificate.Sha256Fingerprint)).ToList();

            // Cross-signed copies of the chain's CAs and the certificates above them (e.g. a new root cross-signed by
            // an older one). Trusted-first stops at the root this computer trusts; clients without it use the copy.
            _crossSigned = analyzer.FindCrossSignedPaths(_path, _complete, _unique, [.. chainFingerprints, .. _wrongFingerprints.OfType<string>()], _publicRoots,
                _now, _search, _cancellationToken);
            _includedCrossSigned = _crossSigned.FirstOrDefault(p => p.IsIncluded);
            _crossSignedFingerprints = _crossSigned.SelectMany(p => p.Members).Select(m => m.Certificate.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
        }

        /// <summary>Compares the private key with the certificate, or reports that there is none.</summary>
        private void CheckKey()
        {
            if (_privateKey is not null)
            {
                _keyMatch = EvaluateKey(_privateKey, _leaf, _keyMatchedCertificate, _findings);
            }
            else if (!_serverSent)
            {
                _findings.Add(new Finding(Severity.Info, FindingCode.KeyMissing, "No private key supplied",
                    "Add the private key to confirm it matches the certificate and to build a PFX file."));
            }
        }

        /// <summary>
        /// Checks the order: each certificate followed by its issuer. The included cross-signed path is a second sequence (the
        /// chain up to the CA it is a copy of, then the path), so the copy may come before or after a supplied root.
        /// </summary>
        private void CheckOrder()
        {
            var chainOrder = _path.Where(p => p.Index is not null).Select(p => new Supplied(p.Certificate, p.Index!.Value)).ToList();
            var crossOrder = _includedCrossSigned is null
                ? []
                : _path.Take(_includedCrossSigned.ChainIndex).Where(p => p.Index is not null).Select(p => new Supplied(p.Certificate, p.Index!.Value))
                    .Concat(_includedCrossSigned.Members).ToList();
            static bool InOrder(List<Supplied> sequence) => sequence.Zip(sequence.Skip(1)).All(pair => pair.Second.Index > pair.First.Index);
            _outOfOrder = !InOrder(chainOrder) || !InOrder(crossOrder);

            // Expected: the chain below its root, then the included cross-signed path, then the chain's root (if supplied).
            var suppliedRoot = _includedCrossSigned is not null && chainOrder.Count > 1 && chainOrder[^1].Certificate.Info.IsSelfSigned ? chainOrder[^1] : null;
            var ordered = _includedCrossSigned is null
                ? chainOrder
                : [.. chainOrder.Where(s => !ReferenceEquals(s, suppliedRoot)), .. _includedCrossSigned.Members, .. suppliedRoot is null ? [] : new[] { suppliedRoot }];
            if (_outOfOrder)
            {
                var expected = string.Join(" → ", ordered.Select(s => s.Certificate.Info.DisplayName));
                _findings.Add(_serverSent
                    ? new Finding(Severity.Warning, FindingCode.OrderIncorrect, "Server sends the chain out of order",
                        $"Each certificate should be followed by the one that issued it. Expected order: {expected}. " +
                        "Browsers usually cope, but stricter clients (Java, older Android, some API clients) can fail. Fix the order in the server's chain file.")
                    : new Finding(Severity.Warning, FindingCode.OrderIncorrect, "Certificates are not in chain order",
                        $"The correct order is: {expected}. CertCheck writes them in the correct order when you export (PFX or PEM)."));
            }
            else if (ordered.Count > 1)
            {
                _findings.Add(new Finding(Severity.Ok, FindingCode.OrderCorrect,
                    _serverSent ? "Server sends the chain in the correct order" : "Certificates are in the correct order",
                    "Each certificate is followed by the certificate that issued it."));
            }
        }

        /// <summary>Reports the cross-signed paths and the other certificates that aren't part of the chain.</summary>
        private void ReportExtras()
        {
            var reportedMembers = new HashSet<string>(StringComparer.Ordinal);
            var exportedMembers = (_includedCrossSigned?.Members ?? []).Select(m => m.Certificate.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
            foreach (var alternate in _crossSigned)
            {
                ReportCrossSigned(alternate, _path, _includedCrossSigned, _serverSent, _publicRoots, _now, reportedMembers, exportedMembers, _findings);
            }

            // The chains clients can build: the chain itself and the chain through each cross-signed path.
            List<IReadOnlyList<OsslCertificate>> clientChains = [_path.Select(p => p.Certificate).ToList(), .. _crossSigned.Select(p => p.Through)];
            foreach (var extra in _unused.Where(s => !_wrongFingerprints.Contains(s.Certificate.Sha256Fingerprint) &&
                                                             !_crossSignedFingerprints.Contains(s.Certificate.Sha256Fingerprint)))
            {
                ReportExtra(extra, clientChains);
            }
        }

        /// <summary>Reports a certificate that is part of neither the chain nor a cross-signed path.</summary>
        private void ReportExtra(Supplied extra, List<IReadOnlyList<OsslCertificate>> clientChains)
        {
            var info = extra.Certificate.Info;
            if (_tooLong && info.IsCertificateAuthority)
            {
                // Probably part of the chain above where it was followed to, which is reported as too long.
                return;
            }

            // The places in those chains of a CA with this name, and those whose certificate below this one's key signed.
            var sameName = clientChains.SelectMany(chain => chain.Skip(1).Zip(chain, (ca, issued) => (Ca: ca, Issued: issued, Top: chain[^1])))
                .Where(link => link.Ca.Info.Subject == info.Subject).ToList();
            var replaceable = sameName.Where(link => _search.Check(link.Issued, extra.Certificate).SignatureValid).ToList();
            if (sameName.Count > 0 && replaceable.Count == 0)
            {
                _findings.Add(new Finding(Severity.Warning, FindingCode.SameNameDifferentKey,
                    $"Same name but a different key: {info.DisplayName}",
                    $"'{info.DisplayName}' (position #{extra.Index + 1}) issued by '{info.IssuerDisplayName}' has the name of a CA in the chain, but its key did " +
                    $"not sign '{sameName[0].Issued.Info.DisplayName}'. It is another generation of that CA (re-keyed), so no client can use it for this certificate. " +
                    (_serverSent ? "Remove it from the server's chain file." : "It is not included in exports."),
                    info.Sha256Fingerprint));
                return;
            }

            var alternateOf = _path.FirstOrDefault(p => p.Certificate.Info.Subject == info.Subject);
            if (_serverSent && info.IsSelfSigned && alternateOf is { Index: { } usedAt } && extra.Index < usedAt && !alternateOf.Certificate.Info.IsSelfSigned)
            {
                // A new root this computer doesn't trust, sent ahead of the cross-signed copy the chain goes through.
                _findings.Add(new Finding(Severity.Warning, FindingCode.CrossSignedExtra,
                    $"Untrusted root sent before the cross-signed copy: {info.DisplayName}",
                    $"The server sends the self-signed '{info.DisplayName}' (position #{extra.Index + 1}), which this computer does not trust, " +
                    $"before the cross-signed '{alternateOf.Certificate.Info.DisplayName}' (position #{usedAt + 1}) that leads to " +
                    $"'{_path[^1].Certificate.Info.DisplayName}'. Clients that don't try other paths (OpenSSL-based clients such as curl and Python) " +
                    "take the first one and fail. Remove the self-signed root from the server's chain file, or send it after the cross-signed copy.",
                    info.Sha256Fingerprint));
                return;
            }

            // Another version of a CA that a client could take instead (e.g. re-issued by the same CA), but whose own
            // path length limit the chain exceeds. Clients that try other paths skip it; OpenSSL-based clients take the
            // first matching certificate they are sent and reject the chain.
            if (AlternateExceedsLimit(extra.Certificate, clientChains, _search) is { } overLimit)
            {
                _findings.Add(new Finding(Severity.Warning, FindingCode.PathLengthExceeded,
                    $"Alternate CA certificate exceeds a path length limit: {info.DisplayName}",
                    $"'{info.DisplayName}' (position #{extra.Index + 1}) issued by '{info.IssuerDisplayName}' is another version of " +
                    $"'{info.DisplayName}', which the chain goes through, but it allows {AllowedIntermediates(overLimit.Limit)} below it " +
                    $"(Basic Constraints pathlen:{overLimit.Limit}) and there {(overLimit.Below.Count == 1 ? "is" : "are")} {overLimit.Below.Count}: " +
                    $"{Quoted(overLimit.Below)}. Clients that build the chain through it reject the chain ('path length constraint exceeded'), as " +
                    "OpenSSL-based clients (e.g. curl and Python) do when it is the first matching certificate they are sent. " +
                    (_serverSent ? "Remove it from the server's chain file." : "It is not included in exports."),
                    info.Sha256Fingerprint));
                return;
            }

            // The self-signed version of a CA the chain has a cross-signed copy of: the more direct path, for clients that
            // trust it.
            if (info.IsSelfSigned && replaceable.FirstOrDefault(link => !link.Ca.Info.IsSelfSigned) is { Ca: { } crossSigned, Top: { } top })
            {
                _findings.Add(new Finding(Severity.Info, FindingCode.CrossSignedExtra,
                    $"Self-signed root of a cross-signed CA: {info.DisplayName}",
                    $"'{info.DisplayName}' (position #{extra.Index + 1}) is the self-signed root with the same name and key as the cross-signed " +
                    $"'{crossSigned.Info.DisplayName}' issued by '{crossSigned.Info.IssuerDisplayName}', which the chain goes through to '{top.Info.DisplayName}'. " +
                    "Clients that trust this root use their own copy of it and stop there; other clients can't use it. " +
                    (_serverSent ? "Sending it is unnecessary, but it is harmless after the cross-signed copy." : "It is not included in exports."),
                    info.Sha256Fingerprint));
                return;
            }

            if (sameName.Count > 0)
            {
                _findings.Add(new Finding(Severity.Info, FindingCode.CrossSignedExtra,
                    $"Alternate (cross-signed) CA certificate: {info.DisplayName}",
                    $"'{info.DisplayName}' issued by '{info.IssuerDisplayName}' is another version of a CA already in the chain{(alternateOf is null ? " (or in a cross-signed path)" : string.Empty)}. " +
                    "Clients that trust the root directly do not need it; it can help very old clients.",
                    info.Sha256Fingerprint));
                return;
            }

            if (_missing is not null && info.IsCertificateAuthority)
            {
                _findings.Add(new Finding(Severity.Warning, FindingCode.UnrelatedCertificate,
                    $"Not linked to the chain: {info.DisplayName}",
                    $"'{info.DisplayName}' (position #{extra.Index + 1}) is a CA certificate that cannot be connected to the chain, " +
                    $"most likely because the intermediate '{_missing.IssuerCommonName ?? _missing.IssuerName}' between them is missing.",
                    info.Sha256Fingerprint));
                return;
            }

            _findings.Add(new Finding(Severity.Warning, FindingCode.UnrelatedCertificate,
                $"Unrelated certificate: {info.DisplayName}",
                _serverSent
                    ? $"The server sends '{info.DisplayName}' (position #{extra.Index + 1}), which is not part of the chain for its certificate. Remove it from the server configuration."
                    : $"'{info.DisplayName}' (position #{extra.Index + 1}) is not part of this certificate's chain and will not be included in exports.",
                info.Sha256Fingerprint));
        }

        /// <summary>
        /// Reports completeness and trust, cross-checked with Mozilla's public root list when available. Only a self-signed
        /// root is compared: the trust store can also hold other certificates (e.g. a cross-certificate) as anchors.
        /// </summary>
        private void ReportCompleteness()
        {
            _rootInPublicList = _complete && _path.Count > 1 && Last.Certificate.Info.IsSelfSigned
                ? _publicRoots?.ContainsEquivalent(Last.Certificate)
                : null;
            _rootDistrusted = _complete && !_trusted && TrustStore.IsDistrusted(Last.Certificate);
            _rootNotForServers = _trusted && _path.Count > 1 && _leaf.Info.AllowsServerAuthentication && !TrustStore.AllowsServerAuthentication(Last.Certificate);
            ReportDistrusted();
            if (_path.Count == 1 && _leaf.Info.IsSelfSigned)
            {
                _findings.Add(new Finding(_trusted ? Severity.Info : _serverSent || _rootDistrusted ? Severity.Error : Severity.Warning, FindingCode.SelfSignedLeaf, "Self-signed certificate",
                    _trusted
                        ? "The certificate is self-signed and is trusted on this computer only because it is installed as a trusted root."
                        : _rootDistrusted
                            ? "The certificate is self-signed, and this computer explicitly distrusts it (it is in the Disallowed certificate store)."
                            : "The certificate is self-signed. Clients will show security warnings unless it is installed as trusted on every client.",
                    _leaf.Sha256Fingerprint));
            }
            else if (_missing is not null)
            {
                var name = _missing.IssuerCommonName ?? _missing.IssuerName;
                var where = _missing.CaIssuerUrls.Count > 0
                    ? $" It can usually be downloaded from {_missing.CaIssuerUrls[0]} (use 'Fetch missing intermediates')."
                    : " Download it from your certificate authority's repository.";
                _findings.Add(_serverSent
                    ? new Finding(Severity.Error, FindingCode.MissingIntermediate, $"Server does not send intermediate: {name}",
                        $"The certificate '{_current.Info.DisplayName}' was issued by '{name}', which the server does not send and which is not a trusted root. " +
                        "Browsers may work around this, but curl, Java, Android, mobile apps and API clients will fail with 'unable to get local issuer certificate'." + where)
                    : new Finding(Severity.Error, FindingCode.MissingIntermediate, $"Missing intermediate certificate: {name}",
                        $"'{_current.Info.DisplayName}' was issued by '{_missing.IssuerName}', which was not supplied and is not a trusted root on this computer." + where));
            }
            else if (_tooLong)
            {
                _findings.Add(new Finding(Severity.Error, FindingCode.ChainTooLong, $"Chain is too long: more than {MaxDepth} issuers",
                    $"CertCheck follows a chain for up to {MaxDepth} issuers and stopped at '{_current.Info.DisplayName}', issued by " +
                    $"'{_current.Info.IssuerDisplayName}', so it did not check whether the chain reaches a trusted root. Some clients " +
                    "also refuse chains this long. Public CAs use one or two intermediates.", _current.Sha256Fingerprint));
            }
            else if (_complete)
            {
                if (Last.Source == CertificateSource.Provided && _path.Count > 1)
                {
                    _findings.Add(_serverSent
                        ? new Finding(Severity.Info, FindingCode.RootIncluded, "Server sends the root certificate",
                            $"Sending the root '{Last.Certificate.Info.DisplayName}' is unnecessary (clients use their own trusted copy) and adds bytes to every handshake, but it is harmless.",
                            Last.Certificate.Sha256Fingerprint)
                        : new Finding(Severity.Info, FindingCode.RootIncluded, "Root certificate included",
                            $"The root '{Last.Certificate.Info.DisplayName}' was supplied. Including it is optional; servers normally send only the intermediates.",
                            Last.Certificate.Sha256Fingerprint));
                }

                if (_path.Count > 1)
                {
                    ReportRoot();
                }
            }
        }

        /// <summary>
        /// Reports the server certificate and intermediates this computer explicitly distrusts: it rejects the chain, even
        /// one that ends at a trusted root. A distrusted root is reported with the root.
        /// </summary>
        private void ReportDistrusted()
        {
            foreach (var entry in _path.Where(p => TrustStore.IsDistrusted(p.Certificate)))
            {
                if (_rootDistrusted && ReferenceEquals(entry.Certificate, Last.Certificate))
                {
                    continue;
                }

                _certificateDistrusted = true;
                var name = entry.Certificate.Info.DisplayName;
                AddElementFinding(_elementFindings, entry.Certificate, new Finding(Severity.Error, FindingCode.CertificateDistrusted,
                    $"Certificate explicitly distrusted on this computer: {name}",
                    $"'{name}' is in this computer's Disallowed (explicitly distrusted) certificate store, so this computer rejects the chain. " +
                    "A certificate is distrusted on purpose (by Microsoft or an administrator), e.g. because its key was compromised: " +
                    (ReferenceEquals(entry.Certificate, _leaf) ? "replace it with a new certificate." : "use a certificate from another CA."),
                    entry.Certificate.Sha256Fingerprint));
            }
        }

        /// <summary>Reports the root a complete chain ends at, and whether clients trust it.</summary>
        private void ReportRoot()
        {
            var rootName = Last.Certificate.Info.DisplayName;
            var rootFingerprint = Last.Certificate.Sha256Fingerprint;
            if (_trusted)
            {
                if (_rootNotForServers)
                {
                    _findings.Add(new Finding(Severity.Error, FindingCode.RootNotTrusted, $"Root not trusted for TLS servers on this computer: {rootName}",
                        $"'{rootName}' is in the {TrustStore.Description}, but only for other purposes (e.g. code signing), so this computer rejects " +
                        "the chain for a TLS server. Use a certificate from a CA that is trusted for TLS servers.", rootFingerprint));
                }
                else if (!_certificateDistrusted)
                {
                    _findings.Add(new Finding(Severity.Ok, FindingCode.RootTrusted, $"Chains to trusted root: {rootName}",
                        $"The root CA is in the {TrustStore.Description}." +
                        (_rootInPublicList == true ? $" It is also in {_publicRoots!.Description}, which Firefox, curl and most Linux systems use." : string.Empty),
                        rootFingerprint));
                }

                if (_rootInPublicList == false && _includedCrossSigned is { RootInPublicList: true, Root: { } crossRoot })
                {
                    var copy = _includedCrossSigned.Members[0].Certificate.Info;
                    _findings.Add(new Finding(Severity.Info, FindingCode.RootNotInPublicList, $"Root not in Mozilla's root list, but cross-signed: {rootName}",
                        $"{_publicRoots!.Description} does not include '{rootName}', but the chain also has '{copy.DisplayName}' cross-signed by " +
                        $"'{copy.IssuerDisplayName}', and the list includes '{crossRoot.Info.DisplayName}'. Firefox, curl, most Linux systems and " +
                        "many API clients build the chain through the cross-signed copy, so they trust it too" +
                        (_serverSent ? "." : " (exports include the cross-signed copy)."), rootFingerprint));
                }
                else if (_rootInPublicList == false &&
                         _crossSigned.FirstOrDefault(p => IsOnlyWayToPublicRoot(p, _path, _includedCrossSigned, _publicRoots)) is { Root: { } publicRoot } way)
                {
                    var copy = way.Members[0].Certificate.Info;
                    _findings.Add(new Finding(Severity.Info, FindingCode.RootNotInPublicList, $"Root not in Mozilla's root list, but an intermediate is cross-signed: {rootName}",
                        $"This computer trusts '{rootName}', but {_publicRoots!.Description} does not include it. The list does include '{publicRoot.Info.DisplayName}', " +
                        $"which the cross-signed '{copy.DisplayName}' (position #{way.Members[0].Index + 1}, issued by '{copy.IssuerDisplayName}') leads to. Firefox, curl, " +
                        "most Linux systems and many API clients use that list, so they trust the certificate only when the server sends that copy" +
                        (_serverSent ? "." : ", which exports include only when you choose that option."), rootFingerprint));
                }
                else if (_rootInPublicList == false)
                {
                    _findings.Add(new Finding(Severity.Info, FindingCode.RootNotInPublicList, $"Root not in Mozilla's root list: {rootName}",
                        $"This computer trusts '{rootName}', but {_publicRoots!.Description} does not include it. Firefox, curl, most Linux " +
                        "systems and many API clients use that list, so they reject this chain unless the root is installed on them. " +
                        "This is expected for a private or internal CA.", rootFingerprint));
                }
            }
            else if (_rootDistrusted)
            {
                _findings.Add(new Finding(Severity.Error, FindingCode.RootDistrusted, $"Root explicitly distrusted on this computer: {rootName}",
                    $"'{rootName}' is in this computer's Disallowed (explicitly distrusted) certificate store, so this computer rejects the chain" +
                    (_rootInPublicList == true ? $" even though {_publicRoots!.Description} still includes it" : string.Empty) +
                    ". A root is distrusted on purpose (by Microsoft or an administrator): use a certificate from another CA.", rootFingerprint));
            }
            else if (_rootInPublicList == true)
            {
                _findings.Add(new Finding(Severity.Warning, FindingCode.RootNotTrusted, $"Root not trusted on this computer: {rootName}",
                    $"'{rootName}' is in {_publicRoots!.Description}, so Firefox, curl and most Linux systems trust this chain, " +
                    $"but it is not in the {TrustStore.Description}. " +
                    (OperatingSystem.IsWindows()
                        ? "Windows downloads roots in Microsoft's program the first time they are needed and could not confirm this one: " +
                          "the computer may be offline, automatic root updates may be turned off by policy, or Microsoft may not include this root."
                        : "Updating the operating system's CA certificates usually adds it."), rootFingerprint));
            }
            else
            {
                _findings.Add(new Finding(_serverSent ? Severity.Error : Severity.Warning, FindingCode.RootNotTrusted, $"Root not trusted on this computer: {rootName}",
                    "The chain is complete but its root is not in the " + TrustStore.Description + ". " +
                    "If this is a private / internal CA, every client must have this root installed.", rootFingerprint));
            }

            var intermediates = _path.Count(p => !p.Certificate.Info.IsSelfSigned) - 1;
            _findings.Add(new Finding(Severity.Ok, FindingCode.ChainComplete, "Chain is complete",
                $"{_leaf.Info.DisplayName} → {intermediates} intermediate(s) → {Last.Certificate.Info.DisplayName}"));
        }

        /// <summary>
        /// Checks the path length limits (Basic Constraints pathlen) of the chain's CA certificates. For the root the chain
        /// ends at, clients apply the limit of their own copy, which can differ from a supplied one.
        /// </summary>
        private void CheckPathLengths()
        {
            var limits = analyzer.LimitsAlong(_path.Select(p => p.Certificate).ToList(), _publicRoots);
            var anchorFrom = _path.Count > 1 ? analyzer.LimitsOf(Last.Certificate, _publicRoots).From : null;
            // Names the clients' own copy of the root when the exceeded limit is that copy's.
            string LimitText(PathLengthViolation violation) =>
                $"Basic Constraints pathlen:{violation.Limit}" +
                (violation.Position == _path.Count - 1 && anchorFrom is not null ? $" in the copy in {anchorFrom}, which clients use" : string.Empty);

            var violations = PathLengthViolations(limits).ToList();
            foreach (var violation in violations)
            {
                var certificate = _path[violation.Position].Certificate;
                var ca = certificate.Info;

                // A usable cross-signed path that avoids this CA (e.g. a copy of a trusted root that breaks the limit,
                // which trusted-first ends the chain at): clients that try other paths build the chain through it instead.
                var around = _crossSigned.FirstOrDefault(p => p.ChainIndex <= violation.Position &&
                                                             (p.JoinsChainAt is not { } join || join > violation.Position) &&
                                                             p.NotCurrent is null && p.TooLong is null && (p.RootTrusted || p.RootInPublicList == true));
                var copy = around?.Members[0];
                AddElementFinding(_elementFindings, certificate, new Finding(Severity.Error, FindingCode.PathLengthExceeded,
                    $"Path length limit exceeded: {ca.DisplayName}",
                    $"'{ca.DisplayName}' allows {AllowedIntermediates(violation.Limit)} below it ({LimitText(violation)}), but this " +
                    $"chain has {violation.Below.Count} between it and '{_leaf.Info.DisplayName}': {Quoted(violation.Below)}. " +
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
                var certificate = _path[violation.Position].Certificate;
                var ca = certificate.Info;
                var selfIssued = violation.Below.Where(c => c.IsSelfIssued).ToList();
                AddElementFinding(_elementFindings, certificate, new Finding(Severity.Warning, FindingCode.PathLengthExceeded,
                    $"Path length limit met only by not counting a self-issued certificate: {ca.DisplayName}",
                    $"'{ca.DisplayName}' allows {AllowedIntermediates(violation.Limit)} below it ({LimitText(violation)}), and this chain has " +
                    $"{violation.Below.Count} between it and '{_leaf.Info.DisplayName}' counting the self-issued (key rollover) " +
                    $"{(selfIssued.Count == 1 ? "certificate" : "certificates")} {Quoted(selfIssued)}. RFC 5280 and OpenSSL don't count " +
                    "self-issued certificates, so they accept the chain, but Firefox and Go count every CA certificate and reject it " +
                    "('path length constraint exceeded', 'too many intermediates'). For those clients, the chain must be within the limit " +
                    "with every CA certificate counted.",
                    ca.Sha256Fingerprint));
            }
        }

        /// <summary>Checks each certificate of the chain and returns the chain's elements with their findings.</summary>
        private List<ChainElement> CheckCertificates()
        {
            var elements = new List<ChainElement>();
            for (var i = 0; i < _path.Count; i++)
            {
                var entry = _path[i];
                var role = i == 0 ? ChainRole.EndEntity : entry.Certificate.Info.IsSelfSigned ? ChainRole.Root : ChainRole.Intermediate;
                var list = _elementFindings.TryGetValue(entry.Certificate.Sha256Fingerprint, out var existing) ? existing : [];
                CheckCertificate(entry.Certificate, role, i, _path.Count, _now, _options.ExpiringSoonDays, _leaf.Info.AllowsServerAuthentication, list);
                _findings.AddRange(list);
                elements.Add(new ChainElement
                {
                    Certificate = entry.Certificate.Info,
                    Role = role,
                    Source = entry.Source,
                    ProvidedIndex = entry.Index,
                    IsTrustedRoot = entry.Trusted,
                    InPublicRootList = role == ChainRole.Root ? _publicRoots?.ContainsEquivalent(entry.Certificate) : null,
                    Findings = list,
                });
            }

            return elements;
        }

        /// <summary>Checks that the leaf is valid for each host name.</summary>
        private void CheckHostNames()
        {
            foreach (var host in _options.HostNames.Where(h => !string.IsNullOrWhiteSpace(h)).Select(h => h.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                _findings.Add(_leaf.MatchesHost(host)
                    ? new Finding(Severity.Ok, FindingCode.HostnameMatch, $"Valid for {host}",
                        $"'{host}' is covered by the certificate's names.", _leaf.Sha256Fingerprint)
                    : new Finding(Severity.Error, FindingCode.HostnameMismatch, $"Not valid for {host}",
                        $"The certificate does not cover '{host}'. It is valid for: {DescribeNames(_leaf.Info)}.", _leaf.Sha256Fingerprint));
            }
        }

        /// <summary>
        /// Cross-checks independently with OpenSSL's own path builder / verifier. It is given what the server sends, in its
        /// order; for supplied certificates, what CertCheck exports (the chain, then the included cross-signed path), so a
        /// certificate left out of exports (e.g. a cross-signed copy beyond a path length limit) can't change the result. A
        /// distrusted root isn't tried as an anchor: the plain failure stands.
        /// </summary>
        private (bool Verified, string Text) VerifyIndependently()
        {
            var verifyIntermediates = _serverSent
                ? _unique.Select(s => s.Certificate).Where(c => !ReferenceEquals(c, _leaf)).ToList()
                : _path.Skip(1).Where(p => p.Source == CertificateSource.Provided).Select(p => p.Certificate)
                    .Concat((_includedCrossSigned?.Members ?? []).Select(m => m.Certificate)).ToList();
            var (verified, verifyText, verifyFinding) = analyzer.VerifyWithOpenSsl(_leaf, verifyIntermediates, _path, _complete && !_trusted && !_rootDistrusted,
                _rootInPublicList == true ? _publicRoots : null, _serverSent, _now);
            _findings.Add(verifyFinding);
            return (verified, verifyText);
        }
    }
}
