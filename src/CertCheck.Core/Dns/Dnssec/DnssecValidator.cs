using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>
/// Validates DNSSEC itself, from the root trust anchors (RFC 4033–4035, 5155, 6840): DS ↔ DNSKEY, every signature on
/// the way, and the proofs of non-existence. It doesn't rely on a resolver's AD flag. Besides the status, it reports
/// what a zone operator should fix: the failing link, and problems that will break validation soon or for some
/// validators.
/// </summary>
/// <param name="source">Where the data comes from (a resolver queried with CD, or the authoritative servers).</param>
/// <param name="anchors">The root trust anchors as DS records (default: <see cref="TrustAnchors.Root"/>).</param>
/// <param name="limits">The bounds for each check (default: the <see cref="DnssecLimits"/> defaults).</param>
public sealed class DnssecValidator(IDnssecSource source, IReadOnlyList<WireRecord>? anchors = null, DnssecLimits? limits = null)
{
    /// <summary>
    /// Gets the function that verifies one signature (default: <see cref="DnssecCrypto.Verify"/>); the tests replace it
    /// to act like a system that disables an algorithm.
    /// </summary>
    internal SignatureVerifier Verifier { get; init; } = DnssecCrypto.Verify;

    /// <summary>Validates the <paramref name="type"/> records of <paramref name="name"/>.</summary>
    /// <param name="name">The name to check.</param>
    /// <param name="type">The record type to check.</param>
    /// <param name="now">The time to check signature validity at (default: the current time).</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The result, with the chain of trust and the findings.</returns>
    /// <exception cref="OperationCanceledException">The caller cancelled.</exception>
    public async Task<DnssecResult> ValidateAsync(DnsName name, int type, DateTimeOffset? now = null, CancellationToken cancellationToken = default)
    {
        var run = new Run(source, anchors ?? TrustAnchors.Root, limits ?? new DnssecLimits(), now ?? DateTimeOffset.UtcNow, Verifier, cancellationToken);
        try
        {
            return await run.ValidateAsync(name, type).ConfigureAwait(false);
        }
        finally
        {
            run.Dispose();
        }
    }

    /// <summary>
    /// Thrown when a check reaches one of its <see cref="DnssecLimits"/>, which makes the result indeterminate.
    /// </summary>
    /// <param name="message">Why the check was stopped.</param>
    private sealed class LimitException(string message) : Exception(message);

    /// <summary>
    /// The most CNAME or DNAME steps followed in an answer. A source that follows aliases itself must go as far: an answer
    /// that ends earlier looks like one without its proof.
    /// </summary>
    internal const int MaxChainSteps = 16;

    /// <summary>The state of one check: caches and counters.</summary>
    /// <param name="source">Where the data comes from.</param>
    /// <param name="anchors">The root trust anchors as DS records.</param>
    /// <param name="limits">The bounds for the check.</param>
    /// <param name="now">The time to check signature validity at.</param>
    /// <param name="verifier">Verifies one signature.</param>
    /// <param name="callerToken">The caller's cancellation token.</param>
    private sealed class Run(IDnssecSource source, IReadOnlyList<WireRecord> anchors, DnssecLimits limits, DateTimeOffset now, SignatureVerifier verifier,
        CancellationToken callerToken)
        : IDisposable
    {
        /// <summary>Cancels the check on the caller's token or after <see cref="DnssecLimits.MaxDuration"/>.</summary>
        private readonly CancellationTokenSource _deadline = CreateDeadline(callerToken, limits.MaxDuration);
        /// <summary>When the check started, as a <see cref="Stopwatch"/> timestamp.</summary>
        private readonly long _started = Stopwatch.GetTimestamp();
        /// <summary>The queries by name and type: each is sent once and shared by all that need its answer.</summary>
        private readonly ConcurrentDictionary<(DnsName, int), Lazy<Task<WireResponse>>> _queries = new();
        /// <summary>The check of each zone visited, by zone name: each zone is checked once.</summary>
        private readonly ConcurrentDictionary<DnsName, Lazy<Task<ZoneLink>>> _zones = new();
        /// <summary>The zone that holds each name looked up.</summary>
        private readonly ConcurrentDictionary<DnsName, Lazy<Task<HoldingZone>>> _zoneOf = new();
        private int _queryCount;

        /// <summary>Gets the token that cancels the check's queries.</summary>
        private CancellationToken Token => _deadline.Token;

        /// <inheritdoc />
        public void Dispose() => _deadline.Dispose();

        /// <summary>
        /// Creates a token source that cancels when <paramref name="caller"/> does or after
        /// <paramref name="duration"/>.
        /// </summary>
        private static CancellationTokenSource CreateDeadline(CancellationToken caller, TimeSpan duration)
        {
            var deadline = CancellationTokenSource.CreateLinkedTokenSource(caller);
            deadline.CancelAfter(duration);
            return deadline;
        }

        /// <summary>
        /// Queries the name and evaluates the answer. A limit reached, malformed data or the time limit make the result
        /// indeterminate.
        /// </summary>
        /// <param name="name">The name to check.</param>
        /// <param name="type">The record type to check.</param>
        /// <returns>The result.</returns>
        public async Task<DnssecResult> ValidateAsync(DnsName name, int type)
        {
            WireResponse? response = null;
            try
            {
                response = await QueryAsync(name, type).ConfigureAwait(false);
                return await EvaluateAsync(name, type, response).ConfigureAwait(false);
            }
            catch (LimitException ex)
            {
                return Indeterminate(name, type, response, ex.Message, null);
            }
            catch (FormatException ex)
            {
                // Record data is parsed defensively where it comes from DNS answers; this is the last resort.
                return Indeterminate(name, type, response, $"a record the check needed is malformed, so DNSSEC can't be checked ({ex.Message.TrimEnd('.')})", null);
            }
            catch (OperationCanceledException) when (!callerToken.IsCancellationRequested)
            {
                return Indeterminate(name, type, response,
                    $"the check took longer than {limits.MaxDuration.TotalSeconds.ToString("0", CultureInfo.InvariantCulture)} seconds and was stopped", null);
            }
        }

        /// <summary>Builds an indeterminate result, with the zones checked so far.</summary>
        /// <param name="name">The name checked.</param>
        /// <param name="type">The record type checked.</param>
        /// <param name="response">The answer for the name, or null when the check stopped before it arrived.</param>
        /// <param name="reason">Why the result is indeterminate.</param>
        /// <param name="failedRcode">See <see cref="DnssecResult.FailedQueryRcode"/>.</param>
        private DnssecResult Indeterminate(DnsName name, int type, WireResponse? response, string reason, int? failedRcode) => new()
        {
            Name = name,
            Type = type,
            Status = DnssecStatus.Indeterminate,
            Reason = Capitalize(reason),
            Source = source.Description,
            Rcode = response?.Rcode ?? -1,
            FailedQueryRcode = failedRcode,
            Chain = Chain(),
            Findings = [StatusFinding(name, type, DnssecStatus.Indeterminate, reason, null)],
            Queries = _queryCount,
        };

        // ---- Queries ----

        /// <summary>
        /// Gets how long the check may still take (the source only asks again when there is time for it).
        /// </summary>
        private TimeSpan TimeLeft => limits.MaxDuration - Stopwatch.GetElapsedTime(_started);

        /// <summary>
        /// Sends a query once per name and type, counting it against <see cref="DnssecLimits.MaxQueries"/>; throws a
        /// <see cref="LimitException"/> past the limit.
        /// </summary>
        private Task<WireResponse> QueryAsync(DnsName name, int type) =>
            _queries.GetOrAdd((name, type), key => new Lazy<Task<WireResponse>>(() =>
            {
                if (Interlocked.Increment(ref _queryCount) > limits.MaxQueries)
                {
                    throw new LimitException($"the check needed more than {limits.MaxQueries} queries and was stopped");
                }

                return source.QueryAsync(key.Item1, key.Item2, TimeLeft, Token);
            })).Value;

        // ---- The answer ----

        /// <summary>
        /// Evaluates the answer: follows its CNAME and DNAME chain, checks each RRset on the way or the proof of
        /// non-existence at its end, and combines their statuses, the worst one deciding.
        /// </summary>
        private async Task<DnssecResult> EvaluateAsync(DnsName name, int type, WireResponse response)
        {
            if (!response.Responded)
            {
                return Indeterminate(name, type, response, $"no answer from {source.Description}: {response.Error}", -1);
            }

            if (response.Rcode is not (0 or 3))
            {
                var failure = response.Error is { } error ? error
                    : response.Rcode == 2 ? $"the DNS server {source.Description} answered SERVFAIL even with checking disabled (CD): it can't get an answer from the zone's servers, or doesn't honor CD"
                    : $"the DNS server {source.Description} answered {response.StatusText}";
                return Indeterminate(name, type, response, failure, response.Rcode);
            }

            var answers = new List<RrsetResult>();
            DenialInfo? denial = null;
            var current = name;
            var seen = new HashSet<DnsName> { name };
            int step;
            for (step = 0; step < MaxChainSteps; step++)
            {
                // The CNAME a resolver synthesizes from a DNAME is unsigned (RFC 6672 §5.3.1): the DNAME is checked
                // instead. A CNAME query for a name under a DNAME gets that CNAME as its answer.
                var dname = response.Answer.FirstOrDefault(r => r.Type == RrType.DNAME && current.IsBelow(r.Owner));
                var synthesizedAnswer = type == RrType.CNAME && dname is not null && Signatures(response.Answer, current, RrType.CNAME).Count == 0;
                var rrset = response.Answer.Where(r => r.Owner == current && r.Type == type).ToList();
                if (rrset.Count > 0 && !synthesizedAnswer)
                {
                    answers.Add(await RrsetAsync(rrset, response).ConfigureAwait(false));
                    break;
                }

                if (dname is not null && type != RrType.DNAME)
                {
                    var dnameSet = response.Answer.Where(r => r.Type == RrType.DNAME && r.Owner == dname.Owner).ToList();
                    var checkedDname = await RrsetAsync(dnameSet, response).ConfigureAwait(false);
                    answers.Add(checkedDname);
                    var dnameTarget = dname.AsName();
                    if (dnameTarget.IsBelow(dname.Owner))
                    {
                        answers.Add(checkedDname with { Status = DnssecStatus.Bogus, Reason = $"the DNAME at {dname.Owner} points to {dnameTarget}, inside its own subtree, so the chain never ends" });
                        break;
                    }

                    DnsName target;
                    try
                    {
                        target = DnsName.FromLabels(current.Labels.Take(current.LabelCount - dname.Owner.LabelCount).Concat(dnameTarget.Labels));
                    }
                    catch (FormatException)
                    {
                        answers.Add(checkedDname with { Status = DnssecStatus.Bogus, Reason = $"the DNAME at {dname.Owner} turns {current} into a name longer than 255 bytes" });
                        break;
                    }

                    var synthesized = response.Answer.Where(r => r.Owner == current && r.Type == RrType.CNAME).ToList();
                    answers.Add(new RrsetResult(current, RrType.CNAME, synthesized, [], checkedDname.Zone, checkedDname.Status,
                        $"synthesized from the DNAME at {dname.Owner}"));
                    if (type == RrType.CNAME)
                    {
                        // The CNAME is the answer, not followed: it has to say what the DNAME does.
                        if (synthesized.FirstOrDefault(r => r.AsName() != target) is { } wrong)
                        {
                            answers.Add(checkedDname with { Status = DnssecStatus.Bogus, Reason = $"the CNAME for {current} points to {wrong.AsName()}, but the DNAME at {dname.Owner} makes it {target}" });
                        }

                        break;
                    }

                    current = target;
                    if (!seen.Add(current))
                    {
                        answers.Add(checkedDname with { Status = DnssecStatus.Bogus, Reason = $"the DNAME chain loops back to {current}" });
                        break;
                    }

                    continue;
                }

                var cname = response.Answer.Where(r => r.Owner == current && r.Type == RrType.CNAME).ToList();
                if (type != RrType.CNAME && cname.Count > 0)
                {
                    var checkedCname = await RrsetAsync(cname, response).ConfigureAwait(false);
                    answers.Add(checkedCname);
                    current = cname[0].AsName();
                    if (!seen.Add(current))
                    {
                        answers.Add(checkedCname with { Status = DnssecStatus.Bogus, Reason = $"the CNAME chain loops back to {current}" });
                        break;
                    }

                    continue;
                }

                denial = await DenialAsync(current, type, response.Rcode == 3, response).ConfigureAwait(false);
                break;
            }

            if (step == MaxChainSteps)
            {
                // Every step was a CNAME or DNAME: the end of the chain was never checked.
                answers.Add(answers[^1] with
                {
                    Status = DnssecStatus.Indeterminate,
                    Reason = $"the CNAME / DNAME chain is longer than {MaxChainSteps} steps, so CertCheck stopped following it at {current} and didn't check the answer at its end",
                    FailedQueryRcode = null,
                });
            }

            var parts = answers.Select(a => (a.Status, a.Reason, a.FailedQueryRcode))
                .Concat(denial is null ? [] : [(denial.Status, denial.Reason, denial.FailedQueryRcode)]).ToList();
            var status = parts.Count == 0 ? DnssecStatus.Indeterminate : parts.Select(p => p.Status).MaxBy(Rank);
            var deciding = parts.FirstOrDefault(p => p.Status == status);
            var reason = status == DnssecStatus.Secure
                ? denial is null ? ChainText(answers, denial) : $"{denial.Reason}; {ChainText(answers, denial)}"
                : deciding.Reason ?? "the answer is empty";
            reason = Capitalize(reason);

            try
            {
                await EnrichAsync(name).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is LimitException || (ex is OperationCanceledException && !callerToken.IsCancellationRequested))
            {
                // The status is decided; the zone's CDS, CDNSKEY and NSEC3PARAM records are only shown when there is
                // time and room for them.
            }

            var chain = Chain();
            var findings = new List<Finding> { StatusFinding(name, type, status, reason, chain) };
            findings.AddRange(chain.SelectMany(z => z.Findings));
            findings.AddRange(answers.SelectMany(a => a.Findings));
            findings.AddRange(denial?.Findings ?? []);
            return new DnssecResult
            {
                Name = name,
                Type = type,
                Status = status,
                Reason = reason,
                Source = source.Description,
                Rcode = response.Rcode,
                FailedQueryRcode = status == DnssecStatus.Indeterminate ? deciding.FailedQueryRcode : null,
                ResolverAuthenticated = response.Message?.AuthenticData == true,
                Chain = chain,
                Answer = answers,
                Denial = denial,
                Findings = Distinct(findings),
                Queries = _queryCount,
            };
        }

        /// <summary>
        /// Ranks a status so that the worst one decides: secure, insecure, indeterminate, then bogus.
        /// </summary>
        private static int Rank(DnssecStatus status) => status switch
        {
            DnssecStatus.Secure => 0,
            DnssecStatus.Insecure => 1,
            DnssecStatus.Indeterminate => 2,
            _ => 3,
        };

        /// <summary>
        /// Describes the chain of trust from the root to the zone of the answer, e.g. "validated from the root trust
        /// anchor: . → com → example.com".
        /// </summary>
        private string ChainText(List<RrsetResult> answers, DenialInfo? denial)
        {
            var zone = denial?.Zone ?? answers.LastOrDefault()?.Zone;
            var path = new List<string>();
            for (var z = zone; z is not null; z = _zones.TryGetValue(z, out var lazy) && lazy.IsValueCreated && lazy.Value.IsCompletedSuccessfully ? lazy.Value.Result.Parent : null)
            {
                path.Insert(0, z.IsRoot ? "." : z.ToString());
            }

            return path.Count == 0 ? "validated from the root trust anchor" : $"validated from the root trust anchor: {string.Join(" → ", path)}";
        }

        /// <summary>
        /// Checks one RRset of the answer: its signatures with the signer's validated keys and, for an answer expanded
        /// from a wildcard, the proof that the name itself doesn't exist.
        /// </summary>
        private async Task<RrsetResult> RrsetAsync(List<WireRecord> rrset, WireResponse response)
        {
            var owner = rrset[0].Owner;
            var type = rrset[0].Type;
            var what = $"{owner} {RrType.Name(type)}";
            var sigs = Signatures(response.Answer, owner, type);
            if (sigs.Count == 0)
            {
                var holder = await ZoneOfAsync(owner).ConfigureAwait(false);
                var (zone, lookupFailure) = (await ZoneAsync(holder.Name).ConfigureAwait(false), holder.Failure);
                if (zone.Status == DnssecStatus.Secure && lookupFailure is null)
                {
                    (zone, lookupFailure) = await DelegatedZoneAsync(zone, owner, type).ConfigureAwait(false);
                }

                var zoneName = zone.Zone;
                if (zone.Status == DnssecStatus.Secure && lookupFailure is { } failure)
                {
                    return new RrsetResult(owner, type, rrset, [], zoneName, DnssecStatus.Indeterminate,
                        $"the {what} records have no signature (RRSIG), and whether they are in an unsigned zone isn't known: {LookupFailure(failure)}")
                    { FailedQueryRcode = failure.Rcode };
                }

                return zone.Status == DnssecStatus.Secure
                    ? new RrsetResult(owner, type, rrset, [], zoneName, DnssecStatus.Bogus,
                        $"the {what} records have no signature (RRSIG), but their zone {zoneName} is signed: the zone's servers don't serve signatures for them, or the zone isn't fully signed")
                    : new RrsetResult(owner, type, rrset, [], zoneName, zone.Status, ZoneReason(zone)) { FailedQueryRcode = zone.FailedQueryRcode };
            }

            var signer = sigs.Select(s => s.AsRrsig().Signer).Where(owner.IsAtOrBelow).OrderByDescending(s => s.LabelCount).FirstOrDefault();
            if (signer is null)
            {
                return new RrsetResult(owner, type, rrset, [], null, DnssecStatus.Bogus, $"the signatures over {what} name a signer that isn't a parent of {owner}");
            }

            var link = await ZoneAsync(signer).ConfigureAwait(false);
            if (link.Status != DnssecStatus.Secure)
            {
                return new RrsetResult(owner, type, rrset, [], signer, link.Status, ZoneReason(link)) { FailedQueryRcode = link.FailedQueryRcode };
            }

            var infos = Check(sigs, rrset, link.ValidKeys);
            var valid = infos.Where(i => i.State == SignatureState.Valid).ToList();
            if (valid.Count == 0)
            {
                return Unverifiable(infos) is { } algorithm
                    ? new RrsetResult(owner, type, rrset, infos, signer, DnssecStatus.Indeterminate, UnverifiableText(what, algorithm))
                    : new RrsetResult(owner, type, rrset, infos, signer, DnssecStatus.Bogus, SignatureFailure(what, infos, link));
            }

            var findings = new List<Finding>();
            if (IsBelowTopLevel(signer))
            {
                SignatureHygiene(valid, rrset.Min(r => r.Ttl), what, findings);
                AlgorithmCoverage(link, infos, what, findings);
            }

            var labels = valid[0].Data.Labels;
            if (labels < owner.LabelCount - (owner.IsWildcard ? 1 : 0))
            {
                var proofSignatures = new List<SignatureInfo>();
                var proof = Denial.WildcardAnswer(owner, labels, signer, await VerifiedDenialRecordsAsync(response.Authority, link, proofSignatures).ConfigureAwait(false));
                proof = CheckableProof(proof, proofSignatures);
                if (proof.Outcome != DenialOutcome.Proven)
                {
                    var wildcard = owner.Ancestor(labels).Prepend("*");
                    var status = proof.Outcome switch
                    {
                        DenialOutcome.OptOut => DnssecStatus.Insecure,
                        DenialOutcome.Bogus => DnssecStatus.Bogus,
                        _ => DnssecStatus.Indeterminate,
                    };
                    var reason = proof.Outcome == DenialOutcome.OptOut
                        ? $"the {what} answer was expanded from the wildcard {wildcard}, and the proof that {owner} itself doesn't exist only holds up to an NSEC3 opt-out range, so it is insecure ({proof.Reason})"
                        : $"the {what} answer was expanded from the wildcard {wildcard}, but the proof that {owner} itself doesn't exist fails: {proof.Reason}";
                    return new RrsetResult(owner, type, rrset, infos, signer, status, reason) { Findings = findings };
                }
            }

            return new RrsetResult(owner, type, rrset, infos, signer, DnssecStatus.Secure, $"the {what} records are signed by {signer} and the signature verifies") { Findings = findings };
        }

        /// <summary>
        /// Checks a negative answer for <paramref name="name"/>: the zone that gave it, and its NSEC or NSEC3 proof.
        /// </summary>
        private async Task<DenialInfo> DenialAsync(DnsName name, int type, bool nameError, WireResponse response)
        {
            var authority = response.Authority;
            var what = nameError ? $"the name {name} doesn't exist (NXDOMAIN)" : $"the name {name} has no {RrType.Name(type)} records";
            var signerCandidates = authority.Where(r => r.Type == RrType.RRSIG).Select(r => TryParse(r.AsRrsig)?.Signer).OfType<DnsName>().Where(name.IsAtOrBelow);
            var soaOwner = authority.FirstOrDefault(r => r.Type == RrType.SOA && name.IsAtOrBelow(r.Owner))?.Owner;

            // The closest zone gave the answer. A signer above the SOA's zone belongs to an alias that led here: the proof
            // that a wildcard CNAME applied is in the same section.
            var holder = signerCandidates.Append(soaOwner).OfType<DnsName>().OrderByDescending(z => z.LabelCount).FirstOrDefault() is { } closest
                ? new HoldingZone(closest, null)
                : await ZoneOfAsync(name).ConfigureAwait(false);
            var zoneName = holder.Name;
            var zone = await ZoneAsync(zoneName).ConfigureAwait(false);
            var records = authority.Where(r => r.Type is RrType.NSEC or RrType.NSEC3 or RrType.SOA or RrType.RRSIG).ToList();
            if (zone.Status != DnssecStatus.Secure)
            {
                return new DenialInfo(name, type, nameError, zoneName, records, [], null, zone.Status, ZoneReason(zone)) { FailedQueryRcode = zone.FailedQueryRcode };
            }

            if (holder.Failure is { } failure)
            {
                return new DenialInfo(name, type, nameError, zoneName, records, [], null, DnssecStatus.Indeterminate,
                    $"{Capitalize(what)}, but the answer has no signed proof, and whether the name is in an unsigned zone isn't known: {LookupFailure(failure)}")
                { FailedQueryRcode = failure.Rcode };
            }

            var signatures = new List<SignatureInfo>();
            var proofRecords = await VerifiedDenialRecordsAsync(authority, zone, signatures).ConfigureAwait(false);
            var findings = new List<Finding>();
            if (!authority.Any(r => r.Type is RrType.NSEC or RrType.NSEC3))
            {
                var (delegated, lookupFailure) = await DelegatedZoneAsync(zone, name, type).ConfigureAwait(false);
                if (delegated.Status != DnssecStatus.Secure)
                {
                    return new DenialInfo(name, type, nameError, delegated.Zone, records, [], null, delegated.Status, ZoneReason(delegated)) { FailedQueryRcode = delegated.FailedQueryRcode };
                }

                zoneName = delegated.Zone;
                if (lookupFailure is not null)
                {
                    return new DenialInfo(name, type, nameError, zoneName, records, [], null, DnssecStatus.Indeterminate,
                        $"{Capitalize(what)}, but the answer has no signed proof, and whether the name is in an unsigned zone isn't known: {LookupFailure(lookupFailure)}")
                    { FailedQueryRcode = lookupFailure.Rcode };
                }

                return new DenialInfo(name, type, nameError, zoneName, records, signatures, null, DnssecStatus.Bogus,
                    $"{Capitalize(what)}, but the answer has no NSEC or NSEC3 records to prove it, although {zoneName} is signed")
                { Findings = findings };
            }

            if (proofRecords.Count == 0)
            {
                if (Unverifiable(signatures) is { } algorithm)
                {
                    return new DenialInfo(name, type, nameError, zoneName, records, signatures, null, DnssecStatus.Indeterminate,
                        $"{Capitalize(what)}, but {UnverifiableText("the NSEC/NSEC3 records", algorithm)}") { Findings = findings };
                }

                return new DenialInfo(name, type, nameError, zoneName, records, signatures, null, DnssecStatus.Bogus,
                    $"{Capitalize(what)}, but the signatures over the NSEC/NSEC3 records don't verify ({Describe(signatures)})") { Findings = findings };
            }

            var proof = CheckableProof(nameError ? Denial.NameError(name, zoneName, proofRecords) : Denial.NoData(name, type, zoneName, proofRecords), signatures);
            if (IsBelowTopLevel(zoneName))
            {
                Nsec3Hygiene(proofRecords, zoneName, findings);
            }

            var status = proof.Outcome switch
            {
                DenialOutcome.Proven => DnssecStatus.Secure,
                DenialOutcome.OptOut => DnssecStatus.Insecure,
                DenialOutcome.Bogus => DnssecStatus.Bogus,
                _ => DnssecStatus.Indeterminate,
            };
            var reason = proof.Outcome switch
            {
                DenialOutcome.Proven => $"{Capitalize(what)}, proven by {proof.Kind} records signed by {zoneName}",
                DenialOutcome.OptOut => $"the answer for {name} is only proven up to an NSEC3 opt-out range, so it is insecure ({proof.Reason})",
                _ => $"{Capitalize(what)}, but the proof fails: {proof.Reason}",
            };
            return new DenialInfo(name, type, nameError, zoneName, records, signatures, proof, status, reason) { Findings = findings };
        }

        /// <summary>
        /// Returns the NSEC and NSEC3 records of a section whose signatures verify with the zone's keys, and adds the
        /// signatures checked to <paramref name="signatures"/>. Records expanded from a wildcard don't count: they describe
        /// the wildcard, not the name they are shown at (RFC 4035 §5.4), so replaying them could deny a name that exists.
        /// </summary>
        private Task<List<WireRecord>> VerifiedDenialRecordsAsync(IReadOnlyList<WireRecord> section, ZoneLink zone, List<SignatureInfo>? signatures = null)
        {
            var verified = new List<WireRecord>();
            foreach (var rrset in section.Where(r => r.Type is RrType.NSEC or RrType.NSEC3).GroupBy(r => (r.Owner, r.Type)))
            {
                var records = rrset.ToList();
                var ownerLabels = rrset.Key.Owner.LabelCount - (rrset.Key.Owner.IsWildcard ? 1 : 0);
                var infos = Check(Signatures(section, rrset.Key.Owner, rrset.Key.Type), records, zone.ValidKeys)
                    .Select(i => i.State == SignatureState.Valid && i.Data.Labels != ownerLabels ? i with { State = SignatureState.Mismatch } : i).ToList();
                signatures?.AddRange(infos);
                if (infos.Any(i => i.State == SignatureState.Valid))
                {
                    verified.AddRange(records);
                }
            }

            return Task.FromResult(verified);
        }

        // ---- Zones ----

        /// <summary>The zone that holds a name.</summary>
        /// <param name="Name">The zone's name.</param>
        /// <param name="Failure">
        /// The query that failed, when the zone is only the closest one known: the name may be in a zone below it.
        /// </param>
        private sealed record HoldingZone(DnsName Name, WireResponse? Failure);

        /// <summary>Says which query for the zone that holds a name failed, and how.</summary>
        private static string LookupFailure(WireResponse failure) => $"the {RrType.Name(failure.Query.Type)} query for {failure.Query.Name} failed ({failure.StatusText})";

        /// <summary>
        /// Returns the zone that holds <paramref name="name"/> (from the SOA a resolver returns for it), looked up once
        /// per name.
        /// </summary>
        private Task<HoldingZone> ZoneOfAsync(DnsName name) =>
            _zoneOf.GetOrAdd(name, n => new Lazy<Task<HoldingZone>>(() => FindZoneAsync(n))).Value;

        /// <summary>
        /// Finds the zone that holds a name: the name itself when it has an SOA, else the owner of the SOA in the
        /// answer, else the signer of the answer's signatures, else the zone that holds the parent name. For an alias, only
        /// the signature over its CNAME counts: the rest of the answer is about the target, which can be in another zone.
        /// When the query fails, the parent name's zone is only a guess, and the result says so.
        /// </summary>
        private async Task<HoldingZone> FindZoneAsync(DnsName name)
        {
            if (name.IsRoot)
            {
                return new HoldingZone(DnsName.Root, null);
            }

            var response = await QueryAsync(name, RrType.SOA).ConfigureAwait(false);
            if (response.Answer.Any(r => r.Type == RrType.SOA && r.Owner == name))
            {
                return new HoldingZone(name, null);
            }

            if (response.Answer.Any(r => r.Type == RrType.CNAME && r.Owner == name))
            {
                var aliasSigner = Signatures(response.Answer, name, RrType.CNAME).Select(r => r.AsRrsig().Signer)
                    .Where(name.IsAtOrBelow).OrderByDescending(s => s.LabelCount).FirstOrDefault();
                return aliasSigner is not null ? new HoldingZone(aliasSigner, null) : await ZoneOfAsync(name.Parent).ConfigureAwait(false);
            }

            var soa = response.Authority.FirstOrDefault(r => r.Type == RrType.SOA && name.IsAtOrBelow(r.Owner));
            if (soa is not null)
            {
                return new HoldingZone(soa.Owner, null);
            }

            var signer = response.Answer.Concat(response.Authority).Where(r => r.Type == RrType.RRSIG)
                .Select(r => TryParse(r.AsRrsig)?.Signer).OfType<DnsName>().Where(name.IsAtOrBelow).OrderByDescending(s => s.LabelCount).FirstOrDefault();
            if (signer is not null)
            {
                return new HoldingZone(signer, null);
            }

            var parent = await ZoneOfAsync(name.Parent).ConfigureAwait(false);
            return response.Rcode is 0 or 3 ? parent : parent with { Failure = response };
        }

        /// <summary>
        /// Looks for a zone cut between a secure zone and a name whose records came without signatures, by asking for the
        /// DS records of each name on the way down. The SOA doesn't always show the cut: some name servers (load
        /// balancers, for example) answer SOA queries without any record.
        /// </summary>
        /// <param name="zone">The closest zone known above the name.</param>
        /// <param name="name">The name the records are at.</param>
        /// <param name="type">The type of the records; DS records belong to the parent zone.</param>
        /// <returns>
        /// The deepest zone found, which isn't secure when a proven unsigned delegation (or a broken zone) is on the way,
        /// and the DS query that failed, when that keeps it unknown. The zone given when there is no cut.
        /// </returns>
        private async Task<(ZoneLink Zone, WireResponse? Failure)> DelegatedZoneAsync(ZoneLink zone, DnsName name, int type)
        {
            var deepest = type == RrType.DS ? name.LabelCount - 1 : name.LabelCount;
            for (var labels = zone.Zone.LabelCount + 1; labels <= deepest && zone.Status == DnssecStatus.Secure; labels++)
            {
                var candidate = name.Ancestor(labels);
                var response = await QueryAsync(candidate, RrType.DS).ConfigureAwait(false);
                if (!response.Responded || response.Rcode is not (0 or 3))
                {
                    return (zone, response);
                }

                if (!response.Answer.Any(r => r.Type == RrType.DS && r.Owner == candidate))
                {
                    // Without a proof that this is a delegation, the missing signatures stay a failure.
                    var proof = Denial.NoData(candidate, RrType.DS, zone.Zone, await VerifiedDenialRecordsAsync(response.Authority, zone).ConfigureAwait(false));
                    if (proof.Outcome == DenialOutcome.Bogus || proof is { Outcome: DenialOutcome.Proven, IsDelegation: false })
                    {
                        continue;
                    }
                }

                zone = await ZoneAsync(candidate).ConfigureAwait(false);
            }

            return (zone, null);
        }

        /// <summary>
        /// Returns the check of a zone, run once per zone and counted against <see cref="DnssecLimits.MaxZones"/>;
        /// throws a <see cref="LimitException"/> past the limit.
        /// </summary>
        private Task<ZoneLink> ZoneAsync(DnsName zone)
        {
            if (_zones.Count >= limits.MaxZones && !_zones.ContainsKey(zone))
            {
                throw new LimitException($"the check reached more than {limits.MaxZones} zones and was stopped");
            }

            return _zones.GetOrAdd(zone, z => new Lazy<Task<ZoneLink>>(() => z.IsRoot ? RootAsync() : ChildZoneAsync(z))).Value;
        }

        /// <summary>
        /// Checks the root zone: a key of its DNSKEY set must match a trust anchor, and a signature by such a key over
        /// the set must verify.
        /// </summary>
        private async Task<ZoneLink> RootAsync()
        {
            var response = await QueryAsync(DnsName.Root, RrType.DNSKEY).ConfigureAwait(false);
            if (!response.Responded)
            {
                return Link(DnsName.Root, DnssecStatus.Indeterminate, $"no answer for the root DNSKEY records: {response.Error}") with { FailedQueryRcode = -1 };
            }

            var keys = response.Answer.Where(r => r.Type == RrType.DNSKEY && r.Owner.IsRoot).ToList();
            var sigs = Signatures(response.Answer, DnsName.Root, RrType.DNSKEY);
            if (keys.Count == 0)
            {
                return Link(DnsName.Root, DnssecStatus.Indeterminate, $"the DNS server {source.Description} returned no root DNSKEY records ({response.StatusText})")
                    with { FailedQueryRcode = response.Rcode is 0 or 3 ? null : response.Rcode };
            }

            if (sigs.Count == 0)
            {
                return Link(DnsName.Root, DnssecStatus.Indeterminate,
                    $"the DNS server {source.Description} returned DNS records without their signatures: it ignores the DNSSEC (DO) flag or strips RRSIGs, so DNSSEC can't be checked through it",
                    [new Finding(Severity.Warning, FindingCode.DnssecNoSignatures, "The DNS server returns no DNSSEC signatures",
                        $"{source.Description} answered without RRSIG records although CertCheck asked for them (EDNS DO flag). Some routers, firewalls and old resolvers do that. Choose another DNS server (e.g. 1.1.1.1 or 8.8.8.8) to check DNSSEC.")]);
            }

            var anchored = new HashSet<WireRecord>();
            var dsInfos = new List<DsInfo>();
            foreach (var anchor in anchors)
            {
                var ds = anchor.AsDs();
                var match = keys.FirstOrDefault(k => MatchesDs(ds, DnsName.Root, k));
                if (match is not null)
                {
                    anchored.Add(match);
                }

                dsInfos.Add(new DsInfo(anchor, ds, match?.AsDnsKey().KeyTag, true));
            }

            var infos = Check(sigs, keys, anchored.ToList());
            var keyInfos = Keys(keys, anchored, infos);
            var findings = new List<Finding>();
            foreach (var unknown in keyInfos.Where(k => k.Data is { IsSep: true, IsZoneKey: true, IsRevoked: false } && !anchored.Contains(k.Record)))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecUnknownRootKey, $"The root zone has a key CertCheck doesn't know (key tag {unknown.Data.KeyTag})",
                    "The root zone publishes a key-signing key that isn't one of CertCheck's trust anchors. This happens before a root key rollover; " +
                    "once the root signs with the new key, this version of CertCheck can no longer validate DNSSEC. Update CertCheck when a new version is available."));
            }

            if (anchored.Count == 0)
            {
                return Link(DnsName.Root, DnssecStatus.Bogus, "none of the root zone's keys matches CertCheck's root trust anchors", findings) with { Ds = dsInfos, Keys = keyInfos, KeySignatures = infos };
            }

            if (!infos.Any(i => i.State == SignatureState.Valid))
            {
                return Link(DnsName.Root, DnssecStatus.Bogus, $"the root DNSKEY set isn't validly signed by a trust anchor key ({Describe(infos)})", findings)
                    with { Ds = dsInfos, Keys = keyInfos, KeySignatures = infos };
            }

            return Link(DnsName.Root, DnssecStatus.Secure, "the root keys match the trust anchors", findings) with
            {
                Ds = dsInfos,
                Keys = keyInfos,
                KeySignatures = infos,
                ValidKeys = ValidKeys(keys),
            };
        }

        /// <summary>
        /// Checks a zone below the root: its DS records in the secure parent (signed with the parent's validated keys),
        /// a DNSKEY that a supported DS matches, and that key's signature over the DNSKEY set. SHA-1 DS records are ignored
        /// next to supported ones with a stronger digest, as validators do (RFC 4509 §3).
        /// </summary>
        private async Task<ZoneLink> ChildZoneAsync(DnsName zone)
        {
            var response = await QueryAsync(zone, RrType.DS).ConfigureAwait(false);
            if (!response.Responded || response.Rcode is not (0 or 3))
            {
                // Below an unsigned zone the DS records don't matter: nothing could make this zone secure.
                var above = await ZoneAsync((await ZoneOfAsync(zone.Parent).ConfigureAwait(false)).Name).ConfigureAwait(false);
                if (above.Status == DnssecStatus.Insecure)
                {
                    return await BelowInsecureAsync(zone, above).ConfigureAwait(false);
                }

                return Link(zone, DnssecStatus.Indeterminate, response.Responded
                    ? $"the DS query for {zone} failed: {response.StatusText}"
                    : $"no answer for the DS records of {zone}: {response.Error}") with { FailedQueryRcode = response.Rcode };
            }

            var ds = response.Answer.Where(r => r.Type == RrType.DS && r.Owner == zone).ToList();
            var holder = ParentOf(zone, response) is { } named ? new HoldingZone(named, null) : await ZoneOfAsync(zone.Parent).ConfigureAwait(false);
            var parentName = holder.Name;
            if (!zone.IsBelow(parentName))
            {
                return Link(zone, DnssecStatus.Indeterminate, $"the DS answer for {zone} didn't come from its parent zone");
            }

            var parent = await ZoneAsync(parentName).ConfigureAwait(false);
            if (parent.Status == DnssecStatus.Insecure)
            {
                return await BelowInsecureAsync(zone, parent).ConfigureAwait(false);
            }

            if (parent.Status != DnssecStatus.Secure)
            {
                // Nothing above is secure: this zone's own signatures can't be trusted, whatever they are.
                var keysAnyway = await KeysOfAsync(zone).ConfigureAwait(false);
                return Link(zone, parent.Status, ZoneReason(parent)) with { Parent = parentName, Keys = Keys(keysAnyway, [], []), FailedQueryRcode = parent.FailedQueryRcode };
            }

            if (holder.Failure is { } failure)
            {
                return Link(zone, DnssecStatus.Indeterminate, $"the DS answer for {zone} isn't signed, and its parent zone isn't known: {LookupFailure(failure)}")
                    with { Parent = parentName, FailedQueryRcode = failure.Rcode };
            }

            if (ds.Count == 0)
            {
                return await NoDsAsync(zone, parent, response).ConfigureAwait(false);
            }

            var dsSigs = Check(Signatures(response.Answer, zone, RrType.DS), ds, parent.ValidKeys);
            if (!dsSigs.Any(s => s.State == SignatureState.Valid))
            {
                if (Unverifiable(dsSigs) is { } dsAlgorithm)
                {
                    return Link(zone, DnssecStatus.Indeterminate, UnverifiableText($"the DS records of {zone} in {parentName}", dsAlgorithm)) with { Parent = parentName, DsSignatures = dsSigs };
                }

                return Link(zone, DnssecStatus.Bogus, SignatureFailure($"the DS records of {zone} in {parentName}", dsSigs, parent)) with { Parent = parentName, DsSignatures = dsSigs };
            }

            var keyResponse = await QueryAsync(zone, RrType.DNSKEY).ConfigureAwait(false);
            if (!keyResponse.Responded || keyResponse.Rcode is not (0 or 3))
            {
                return Link(zone, DnssecStatus.Indeterminate, $"the DNSKEY query for {zone} failed: {keyResponse.StatusText}")
                    with { Parent = parentName, DsSignatures = dsSigs, FailedQueryRcode = keyResponse.Rcode };
            }

            var keys = keyResponse.Answer.Where(r => r.Type == RrType.DNSKEY && r.Owner == zone).ToList();
            var dsInfos = ds.Select(d => (Record: d, Data: TryParse(d.AsDs))).Where(d => d.Data is not null).Select(d =>
            {
                var data = d.Data!;
                var match = keys.FirstOrDefault(k => MatchesDs(data, zone, k));
                return new DsInfo(d.Record, data, match?.AsDnsKey().KeyTag, DnssecCrypto.IsSupportedAlgorithm(data.Algorithm) && DnssecCrypto.IsSupportedDigest(data.DigestType));
            }).ToList();
            var findings = new List<Finding>();
            if (IsBelowTopLevel(zone))
            {
                DsHygiene(zone, parentName, dsInfos, findings);
            }

            var baseLink = Link(zone, DnssecStatus.Bogus, string.Empty, findings) with { Parent = parentName, Ds = dsInfos, DsSignatures = dsSigs };

            if (!dsInfos.Any(d => d.Supported))
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecUnsupportedAlgorithm, $"{zone}: DS records only use algorithms validators don't support",
                    $"The DS records of {zone} use {string.Join(", ", dsInfos.Select(d => $"{DnssecCrypto.AlgorithmName(d.Data.Algorithm)} / {DnssecCrypto.DigestName(d.Data.DigestType)}").Distinct())}. " +
                    "Validators treat the zone as unsigned. Re-sign the zone with algorithm 13 (ECDSAP256SHA256) or 8 (RSASHA256) and publish a SHA-256 DS."));
                return baseLink with { Status = DnssecStatus.Insecure, Reason = $"the DS records of {zone} only use algorithms or digests validators don't support", Keys = Keys(keys, [], []) };
            }

            if (keys.Count == 0)
            {
                return baseLink with
                {
                    Reason = $"{ParentText(parentName)} has DS records for {zone}, but {zone} publishes no DNSKEY records: re-sign the zone, or remove the DS records at the registrar",
                };
            }

            var usable = UsableDs(dsInfos);
            var matched = keys.Where(k => usable.Any(d => d.MatchedKeyTag is not null && MatchesDs(d.Data, zone, k))).ToHashSet();
            var keySigs = Check(Signatures(keyResponse.Answer, zone, RrType.DNSKEY), keys, matched.ToList());
            var keyInfos = Keys(keys, matched, keySigs);
            baseLink = baseLink with { Keys = keyInfos, KeySignatures = keySigs };
            if (matched.Count == 0)
            {
                var dsTags = string.Join(", ", dsInfos.Select(d => d.Data.KeyTag.ToString(CultureInfo.InvariantCulture)).Distinct());
                var keyTags = string.Join(", ", keyInfos.Select(k => $"{k.Data.KeyTag.ToString(CultureInfo.InvariantCulture)} ({k.Role})"));
                if (dsInfos.Any(d => d.Supported && d.MatchedKeyTag is not null))
                {
                    return baseLink with
                    {
                        Reason = $"only a SHA-1 DS record of {zone} in {parentName} matches a DNSKEY, and validators ignore SHA-1 when there is a DS with a stronger digest (RFC 4509) " +
                                 $"(DS key tags {dsTags}; DNSKEY key tags {keyTags}): replace the SHA-256 or SHA-384 DS at the registrar with one for the current key",
                    };
                }

                return baseLink with
                {
                    Reason = $"no DNSKEY of {zone} matches its DS records in {parentName} (DS key tags {dsTags}; DNSKEY key tags {keyTags}). " +
                             "This usually follows a key rollover or a move to another DNS provider: publish the key the DS points to, or replace the DS at the registrar",
                };
            }

            if (!keySigs.Any(s => s.State == SignatureState.Valid))
            {
                if (Unverifiable(keySigs) is { } keyAlgorithm)
                {
                    return baseLink with { Status = DnssecStatus.Indeterminate, Reason = UnverifiableText($"the DNSKEY set of {zone}", keyAlgorithm) };
                }

                var signedByOthers = Check(Signatures(keyResponse.Answer, zone, RrType.DNSKEY), keys, keys).Any(s => s.State == SignatureState.Valid);
                return baseLink with
                {
                    Reason = signedByOthers
                        ? $"the DNSKEY set of {zone} isn't signed by the key its DS points to (key {string.Join(", ", matched.Select(k => k.AsDnsKey().KeyTag))}), only by other keys"
                        : SignatureFailure($"the DNSKEY set of {zone}", keySigs, null),
                };
            }

            if (IsBelowTopLevel(zone))
            {
                KeyHygiene(zone, keyInfos, findings);
                SignatureHygiene(keySigs.Where(s => s.State == SignatureState.Valid).ToList(), keys.Min(k => k.Ttl), $"the DNSKEY set of {zone}", findings);
                var dsAlgorithms = usable.Where(d => d.MatchedKeyTag is not null).Select(d => d.Data.Algorithm).Distinct();
                var missing = dsAlgorithms.Except(SigningAlgorithms(keySigs)).ToList();
                if (missing.Count > 0)
                {
                    findings.Add(new Finding(Severity.Warning, FindingCode.DnssecAlgorithmNotSigning, $"{zone}: the DNSKEY set isn't signed with every DS algorithm",
                        $"The DS records use {string.Join(", ", missing.Select(DnssecCrypto.AlgorithmName))}, but no valid signature over the DNSKEY set uses it (RFC 4035 §2.2). " +
                        "Strict validators reject the zone. Usually an algorithm rollover done in the wrong order: sign with the new algorithm before its DS is published, and remove the old DS before the old key."));
                }
            }

            return baseLink with
            {
                Status = DnssecStatus.Secure,
                Reason = $"the DS of {zone} in {ParentText(parentName)} matches key {string.Join(", ", matched.Select(k => k.AsDnsKey().KeyTag))}, which signs the DNSKEY set",
                ValidKeys = ValidKeys(keys),
            };
        }

        /// <summary>Returns the link of a zone below an unsigned one: insecure, whatever its own signatures are.</summary>
        private async Task<ZoneLink> BelowInsecureAsync(DnsName zone, ZoneLink parent)
        {
            var keys = await KeysOfAsync(zone).ConfigureAwait(false);
            return Link(zone, DnssecStatus.Insecure, $"the zone {zone} is below the unsigned zone {UnsignedTop(parent)}") with { Parent = parent.Zone, Keys = Keys(keys, [], []) };
        }

        /// <summary>
        /// Returns the DS records validators use: the supported ones, without SHA-1 when another has a stronger digest (RFC
        /// 4509 §3).
        /// </summary>
        private static List<DsInfo> UsableDs(List<DsInfo> ds)
        {
            var supported = ds.Where(d => d.Supported).ToList();
            var strong = supported.Where(d => d.Data.DigestType != 1).ToList();
            return strong.Count > 0 ? strong : supported;
        }

        /// <summary>
        /// Checks a zone without DS records: the parent must prove that there are none, and that the zone is delegated or
        /// may be (an NSEC3 opt-out range). A name that isn't delegated belongs to the parent, which signs its records.
        /// </summary>
        private async Task<ZoneLink> NoDsAsync(DnsName zone, ZoneLink parent, WireResponse response)
        {
            var parentName = parent.Zone;
            var signatures = new List<SignatureInfo>();
            var records = await VerifiedDenialRecordsAsync(response.Authority, parent, signatures).ConfigureAwait(false);
            var proof = CheckableProof(Denial.NoData(zone, RrType.DS, parentName, records), signatures);
            var keys = await KeysOfAsync(zone).ConfigureAwait(false);
            var findings = new List<Finding>();
            var link = Link(zone, DnssecStatus.Insecure, string.Empty, findings) with { Parent = parentName, DsSignatures = signatures, Keys = Keys(keys, [], []) };
            switch (proof.Outcome)
            {
                case DenialOutcome.Proven when !proof.IsDelegation:
                    return link with
                    {
                        Status = DnssecStatus.Bogus,
                        Reason = $"{ParentText(parentName)} proves that {zone} isn't delegated (it has no NS records for it), so validators expect the records there to be signed by {parentName}. " +
                                 $"If {zone} is meant to be a zone of its own, add its NS records to {parentName}",
                    };
                case DenialOutcome.Proven or DenialOutcome.OptOut:
                    if (link.Keys.Count > 0 && IsBelowTopLevel(zone))
                    {
                        findings.Add(new Finding(Severity.Warning, FindingCode.DnssecSignedWithoutDs, $"{zone} is signed, but its parent has no DS record for it",
                            $"{zone} publishes DNSKEY records ({string.Join(", ", link.Keys.Select(k => k.Data.KeyTag))}), but {parentName} has no DS record, " +
                            "so the chain of trust never reaches it and validators treat it as unsigned. To finish turning DNSSEC on, add the DS record at the registrar " +
                            "(your DNS provider shows it). If you meant to turn DNSSEC off, you can stop signing."));
                    }

                    return link with { Reason = $"{ParentText(parentName)} proves there is no DS for {zone}: {zone} isn't signed" };
                case DenialOutcome.Indeterminate:
                    return link with { Status = DnssecStatus.Indeterminate, Reason = $"the proof that {zone} has no DS can't be checked: {proof.Reason}" };
                default:
                    return link with
                    {
                        Status = DnssecStatus.Bogus,
                        Reason = records.Count == 0 && signatures.Count > 0
                            ? $"{ParentText(parentName)} says {zone} has no DS, but the signatures over its proof don't verify ({Describe(signatures)})"
                            : $"{ParentText(parentName)} says {zone} has no DS, but doesn't prove it: {proof.Reason}",
                    };
            }
        }

        /// <summary>Returns the DNSKEY records of a zone, without validating them.</summary>
        private async Task<List<WireRecord>> KeysOfAsync(DnsName zone)
        {
            var response = await QueryAsync(zone, RrType.DNSKEY).ConfigureAwait(false);
            return response.Answer.Where(r => r.Type == RrType.DNSKEY && r.Owner == zone).ToList();
        }

        /// <summary>
        /// Returns the parent zone named by a DS answer: the DS signer, or the SOA owner or NSEC signer of a negative
        /// answer.
        /// </summary>
        private static DnsName? ParentOf(DnsName zone, WireResponse response) =>
            response.Answer.Concat(response.Authority).Where(r => r.Type == RrType.RRSIG).Select(r => TryParse(r.AsRrsig)?.Signer).OfType<DnsName>()
                .Concat(response.Authority.Where(r => r.Type == RrType.SOA).Select(r => r.Owner))
                .Where(zone.IsBelow).OrderByDescending(n => n.LabelCount).FirstOrDefault();

        /// <summary>
        /// Returns the topmost zone of the run of unsigned zones that <paramref name="link"/> belongs to: where the
        /// chain of trust ends.
        /// </summary>
        private string UnsignedTop(ZoneLink link)
        {
            var current = link;
            while (current.Parent is { } parent && _zones.TryGetValue(parent, out var lazy) && lazy.Value.IsCompletedSuccessfully &&
                   lazy.Value.Result.Status == DnssecStatus.Insecure)
            {
                current = lazy.Value.Result;
            }

            return current.Zone.ToString();
        }

        /// <summary>
        /// Adds the CDS, CDNSKEY and NSEC3PARAM records of the zone that holds the name to its link, with the findings
        /// about them.
        /// </summary>
        private async Task EnrichAsync(DnsName name)
        {
            var zoneName = (await ZoneOfAsync(name).ConfigureAwait(false)).Name;
            if (zoneName.IsRoot || !_zones.TryGetValue(zoneName, out var lazy))
            {
                return;
            }

            var link = await lazy.Value.ConfigureAwait(false);
            if (link.Keys.Count == 0)
            {
                return;
            }

            var cdsQuery = QueryAsync(zoneName, RrType.CDS);
            var cdnskeyQuery = QueryAsync(zoneName, RrType.CDNSKEY);
            var paramQuery = QueryAsync(zoneName, RrType.NSEC3PARAM);
            await Task.WhenAll(cdsQuery, cdnskeyQuery, paramQuery).ConfigureAwait(false);
            var (cds, cdnskey, param) = (cdsQuery.Result, cdnskeyQuery.Result, paramQuery.Result);
            var findings = link.Findings.ToList();
            var cdsRecords = cds.Answer.Where(r => r.Type == RrType.CDS && r.Owner == zoneName).ToList();
            var cdnskeyRecords = cdnskey.Answer.Where(r => r.Type == RrType.CDNSKEY && r.Owner == zoneName).ToList();
            if (IsBelowTopLevel(zoneName))
            {
                CdsHygiene(link, cds, cdsRecords, cdnskey, cdnskeyRecords, findings);
            }

            var nsec3 = param.Answer.FirstOrDefault(r => r.Type == RrType.NSEC3PARAM && r.Owner == zoneName) is { } p ? TryParse(p.AsNsec3Param) : null;
            _zones[zoneName] = new Lazy<Task<ZoneLink>>(Task.FromResult(link with { Cds = cdsRecords, Cdnskey = cdnskeyRecords, Nsec3 = nsec3, Findings = findings }));
        }

        /// <summary>Returns the zones checked so far, root first.</summary>
        private List<ZoneLink> Chain() =>
            _zones.Values.Where(l => l.IsValueCreated && l.Value.IsCompletedSuccessfully).Select(l => l.Value.Result)
                .OrderBy(z => z.Zone.LabelCount).ThenBy(z => z.Zone).ToList();

        // ---- Checks and hygiene ----

        /// <summary>
        /// Returns whether a zone is below the top-level domains. The root and the top-level domains aren't something a
        /// user can change: findings about them would only be noise.
        /// </summary>
        private static bool IsBelowTopLevel(DnsName zone) => zone.LabelCount >= 2;

        /// <summary>
        /// Returns whether a signature couldn't be verified on this computer, though validators in general support its
        /// algorithm: OpenSSL refuses it, e.g. RSA/SHA-1 where the system's crypto policy disables SHA-1 signatures.
        /// </summary>
        private static bool IsUnverifiable(SignatureInfo signature) =>
            signature.State == SignatureState.UnsupportedAlgorithm && DnssecCrypto.IsSupportedAlgorithm(signature.Data.Algorithm);

        /// <summary>
        /// Returns the name of the algorithm that keeps signatures from being checked on this computer, when that is why
        /// none is valid; null when a signature with an algorithm that can be checked here fails.
        /// </summary>
        private static string? Unverifiable(List<SignatureInfo> infos)
        {
            var unverifiable = infos.Where(IsUnverifiable).ToList();
            return unverifiable.Count > 0 && !infos.Any(i => i.State is SignatureState.BadSignature or SignatureState.Expired or SignatureState.NotYetValid &&
                                                             unverifiable.All(u => u.Data.Algorithm != i.Data.Algorithm))
                ? unverifiable[0].AlgorithmName
                : null;
        }

        /// <summary>Explains that signatures can't be checked on this computer (see <see cref="Unverifiable"/>).</summary>
        private static string UnverifiableText(string what, string algorithm) =>
            $"the signatures over {what} use {algorithm}, which OpenSSL can't verify on this computer (its crypto policy probably disables it)";

        /// <summary>
        /// Returns a failed proof as one that can't be checked when signatures over its records can't be verified on this
        /// computer, and any other proof as it is.
        /// </summary>
        private static DenialResult CheckableProof(DenialResult proof, List<SignatureInfo> signatures) =>
            proof.Outcome == DenialOutcome.Bogus && Unverifiable(signatures) is { } algorithm
                ? proof with { Outcome = DenialOutcome.Indeterminate, Reason = UnverifiableText("the NSEC/NSEC3 records", algorithm) }
                : proof;

        /// <summary>
        /// Returns the algorithms that sign an RRset: those of the valid signatures, and of those that can't be verified on
        /// this computer.
        /// </summary>
        private static IEnumerable<int> SigningAlgorithms(List<SignatureInfo> infos) =>
            infos.Where(i => i.State == SignatureState.Valid || IsUnverifiable(i)).Select(i => i.Data.Algorithm);

        /// <summary>Checks each signature over an RRset with the given keys.</summary>
        private List<SignatureInfo> Check(List<WireRecord> sigs, List<WireRecord> rrset, IReadOnlyList<WireRecord> keys) =>
            sigs.Select(s =>
            {
                var data = s.AsRrsig();
                var state = RrsigCheck.Check(s, rrset, keys, now, verifier, out _);
                return new SignatureInfo(s, data, state, data.InceptionDate(now), data.ExpirationDate(now));
            }).ToList();

        /// <summary>
        /// Returns the RRSIG records of a section that cover <paramref name="type"/> at <paramref name="owner"/>.
        /// </summary>
        private static List<WireRecord> Signatures(IEnumerable<WireRecord> section, DnsName owner, int type) =>
            section.Where(r => r.Type == RrType.RRSIG && r.Owner == owner && TryParse(r.AsRrsig)?.TypeCovered == type).ToList();

        /// <summary>
        /// Returns the keys of a validated DNSKEY set that may sign the zone's data: zone keys that aren't revoked (RFC
        /// 5011 §2.1).
        /// </summary>
        private static List<WireRecord> ValidKeys(List<WireRecord> keys) =>
            keys.Where(k => TryParse(k.AsDnsKey) is { Protocol: 3, IsZoneKey: true, IsRevoked: false }).ToList();

        /// <summary>
        /// Returns whether a DNSKEY matches a DS record: the same key tag and algorithm, and the digest of the key
        /// equals the DS digest.
        /// </summary>
        private static bool MatchesDs(DsData ds, DnsName zone, WireRecord key)
        {
            var data = TryParse(key.AsDnsKey);
            return data is not null && data.KeyTag == ds.KeyTag && data.Algorithm == ds.Algorithm &&
                   DnssecCrypto.DsDigest(ds.DigestType, zone, key.Rdata) is { } digest && digest.AsSpan().SequenceEqual(ds.Digest);
        }

        /// <summary>
        /// Returns whether a DS record is for a key, by its key tag and algorithm alone when its digest type is one CertCheck
        /// can't compute.
        /// </summary>
        private static bool PointsTo(DsData ds, DnsName zone, WireRecord key) =>
            DnssecCrypto.IsSupportedDigest(ds.DigestType)
                ? MatchesDs(ds, zone, key)
                : TryParse(key.AsDnsKey) is { } data && data.KeyTag == ds.KeyTag && data.Algorithm == ds.Algorithm;

        /// <summary>
        /// Describes DNSKEY records for the report: their size, whether a DS matches them, and whether they made a
        /// valid signature over the key set.
        /// </summary>
        private static List<KeyInfo> Keys(IEnumerable<WireRecord> keys, ICollection<WireRecord> matched, List<SignatureInfo> keySigs) =>
            keys.Select(k => (Record: k, Data: TryParse(k.AsDnsKey))).Where(k => k.Data is not null)
                .Select(k => new KeyInfo(k.Record, k.Data!, DnssecCrypto.KeyBits(k.Data!.Algorithm, k.Data.PublicKey), matched.Contains(k.Record),
                    keySigs.Any(s => s.State == SignatureState.Valid && s.Data.KeyTag == k.Data.KeyTag && s.Data.Algorithm == k.Data.Algorithm)))
                .ToList();

        /// <summary>
        /// Explains why no signature over <paramref name="what"/> is valid, from the most telling failure (an expired
        /// signature first).
        /// </summary>
        private static string SignatureFailure(string what, List<SignatureInfo> infos, ZoneLink? zone)
        {
            if (infos.Count == 0)
            {
                return $"{Capitalize(what)} has no signature";
            }

            var best = infos.OrderBy(i => i.State switch
            {
                SignatureState.Expired => 0,
                SignatureState.NotYetValid => 1,
                SignatureState.BadSignature => 2,
                SignatureState.KeyNotFound => 3,
                SignatureState.UnsupportedAlgorithm => 4,
                _ => 5,
            }).First();
            var date = (DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
            return best.State switch
            {
                SignatureState.Expired => $"the signature over {what} expired on {date(best.Expiration)}: the zone isn't being re-signed (check the signer, or the DNS provider's DNSSEC service)",
                SignatureState.NotYetValid => $"the signature over {what} isn't valid until {date(best.Inception)}: the signer's clock is probably wrong",
                SignatureState.BadSignature => $"the signature over {what} doesn't verify with key {best.Data.KeyTag}: the data changed after signing, or the key changed",
                SignatureState.KeyNotFound => $"the signature over {what} was made with key {best.Data.KeyTag} ({best.AlgorithmName}), which isn't in the validated DNSKEY set of {zone?.Zone.ToString() ?? best.Data.Signer.ToString()}",
                SignatureState.UnsupportedAlgorithm => $"the signatures over {what} only use {best.AlgorithmName}, which validators don't support",
                _ => $"the signature over {what} doesn't belong to it (wrong owner, type or signer)",
            };
        }

        /// <summary>Lists the key tag and state of each signature, e.g. "key 12345: expired".</summary>
        private static string Describe(List<SignatureInfo> infos) =>
            infos.Count == 0 ? "no signatures" : string.Join(", ", infos.Select(i => $"key {i.Data.KeyTag}: {DnssecReport.StateText(i.State)}").Distinct());

        /// <summary>
        /// Adds a finding when the valid signatures expire soon, or before cached copies of the records
        /// (<paramref name="ttl"/>) do.
        /// </summary>
        private void SignatureHygiene(List<SignatureInfo> valid, uint ttl, string what, List<Finding> findings)
        {
            if (valid.Count == 0)
            {
                return;
            }

            var latest = valid.MaxBy(v => v.Expiration)!;
            var until = latest.Expiration;
            var remaining = until - now;
            var when = until.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

            // Online signers (e.g. Cloudflare) make signatures valid for a day or two, so a short time left is normal
            // for them; it is a problem when most of the signature's validity period is used up.
            var period = latest.Expiration - latest.Inception;
            if (remaining < limits.SignatureWarning && remaining < period / 4)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecSignatureExpiring, $"Signatures over {what} expire soon ({when})",
                    $"The signatures expire in {Hours(remaining)}. Signers normally renew them days or weeks ahead, so re-signing may have stopped. When they expire, validating resolvers can't resolve these names."));
            }
            else if (remaining < TimeSpan.FromSeconds(ttl))
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecSignatureShorterThanTtl, $"Signatures over {what} expire before cached copies do",
                    $"The signatures are valid until {when}, but the records may be cached for {ttl.ToString(CultureInfo.InvariantCulture)} seconds, longer than that. Resolvers that cache them can serve expired signatures; lower the TTL or sign for longer."));
            }
        }

        /// <summary>
        /// Adds a finding when an RRset isn't validly signed with every algorithm of the zone's keys (RFC 4035 §2.2).
        /// </summary>
        private static void AlgorithmCoverage(ZoneLink zone, List<SignatureInfo> infos, string what, List<Finding> findings)
        {
            var algorithms = zone.Keys.Where(k => k.Data is { IsZoneKey: true, IsRevoked: false } && DnssecCrypto.IsSupportedAlgorithm(k.Data.Algorithm))
                .Select(k => k.Data.Algorithm).Distinct();
            var missing = algorithms.Except(SigningAlgorithms(infos)).ToList();
            if (missing.Count > 0)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecAlgorithmNotSigning, $"The {what} records aren't signed with every algorithm of {zone.Zone}'s keys",
                    $"{zone.Zone} has {string.Join(", ", missing.Select(DnssecCrypto.AlgorithmName))} keys, but {what} has no valid signature with that algorithm (RFC 4035 §2.2 requires one per algorithm). Strict validators reject it."));
            }
        }

        /// <summary>
        /// Adds findings for SHA-1 DS records, and for DS records that match no key while another one does.
        /// </summary>
        private static void DsHygiene(DnsName zone, DnsName parent, List<DsInfo> ds, List<Finding> findings)
        {
            var supported = ds.Where(d => d.Supported).ToList();
            if (supported.Count > 0 && supported.All(d => d.Data.DigestType == 1))
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecSha1DsOnly, $"{zone}: the DS records only use SHA-1",
                    $"SHA-1 DS digests are deprecated (RFC 8624) and some validators no longer accept them. Publish a SHA-256 DS (digest type 2) at the registrar, then remove the SHA-1 one."));
            }
            else if (ds.Any(d => d.Data.DigestType == 1))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecSha1Ds, $"{zone}: a SHA-1 DS record can be removed",
                    "Next to a SHA-256 DS, the SHA-1 DS (digest type 1) adds nothing; you can remove it at the registrar."));
            }

            var unmatched = supported.Where(d => d.MatchedKeyTag is null).ToList();
            if (unmatched.Count > 0 && UsableDs(ds).Any(d => d.MatchedKeyTag is not null))
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecStaleDs, $"{zone}: a DS record at {parent} matches no key",
                    $"DS {string.Join(", ", unmatched.Select(d => d.Data.KeyTag.ToString(CultureInfo.InvariantCulture)))} matches none of {zone}'s DNSKEY records (another DS does, so validation works). " +
                    "It is left over from a key rollover or a previous DNS provider; remove it at the registrar, or validation will break if the other key goes."));
            }
        }

        /// <summary>
        /// Adds findings for the zone's keys: SHA-1 or unsupported algorithms, a DS that points to a key without the
        /// SEP flag, RSA keys shorter than 2048 bits, and revoked keys.
        /// </summary>
        private static void KeyHygiene(DnsName zone, List<KeyInfo> keys, List<Finding> findings)
        {
            var sha1 = keys.Where(k => k.Data.IsZoneKey && DnssecCrypto.IsSha1Algorithm(k.Data.Algorithm)).Select(k => k.Data.Algorithm).Distinct().ToList();
            if (sha1.Count > 0)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecDeprecatedAlgorithm, $"{zone} is signed with RSA/SHA-1 ({string.Join(", ", sha1.Select(DnssecCrypto.AlgorithmName))})",
                    "SHA-1 signatures are deprecated (RFC 8624). Some validators (e.g. systems with SHA-1 disabled by their crypto policy) treat the zone as unsigned or fail it. " +
                    "Roll the zone over to algorithm 13 (ECDSAP256SHA256) or 8 (RSASHA256)."));
            }

            var unsupported = keys.Where(k => k.Data.IsZoneKey && !DnssecCrypto.IsSupportedAlgorithm(k.Data.Algorithm)).Select(k => k.Data.Algorithm).Distinct().ToList();
            if (unsupported.Count > 0)
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecUnsupportedAlgorithm, $"{zone} has keys with algorithms validators don't support",
                    $"{string.Join(", ", unsupported.Select(DnssecCrypto.AlgorithmName))}: validators ignore these keys."));
            }

            foreach (var key in keys.Where(k => k.MatchedByDs && !k.Data.IsSep))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecDsNotSep, $"{zone}: the DS points to a key without the SEP flag (key {key.Data.KeyTag})",
                    "It works, but by convention the key a DS points to is a key-signing key (flags 257). Some tools expect that."));
            }

            foreach (var key in keys.Where(k => k.Data.IsZoneKey && k.Data.Algorithm is 5 or 7 or 8 or 10 && k.Bits is > 0 and < 2048))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecWeakKey, $"{zone}: RSA key {key.Data.KeyTag} has {key.Bits} bits",
                    "RSA keys shorter than 2048 bits are considered weak. Use 2048-bit RSA, or ECDSA P-256 (algorithm 13)."));
            }

            foreach (var key in keys.Where(k => k.Data.IsRevoked))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecRevokedKey, $"{zone}: key {key.Data.KeyTag} is marked revoked",
                    "A DNSKEY with the REVOKE flag (RFC 5011) is published, usually during a trust anchor rollover. It can be removed once the rollover is done."));
            }
        }

        /// <summary>
        /// Adds findings for the zone's CDS and CDNSKEY records: a request to turn DNSSEC off, a DS change the parent
        /// hasn't picked up, or records without signatures in a secure zone.
        /// </summary>
        private static void CdsHygiene(ZoneLink link, WireResponse cds, List<WireRecord> cdsRecords, WireResponse cdnskey, List<WireRecord> cdnskeyRecords,
            List<Finding> findings)
        {
            if (cdsRecords.Count == 0 && cdnskeyRecords.Count == 0)
            {
                return;
            }

            var zone = link.Zone;
            var cdsData = cdsRecords.Select(r => TryParse(r.AsDs)).OfType<DsData>().ToList();
            if (cdsData.Any(d => d.IsDelete) || cdnskeyRecords.Any(r => TryParse(r.AsDnsKey) is { Algorithm: 0 }))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecCdsDelete, $"{zone} asks its parent to turn DNSSEC off",
                    "The zone publishes a CDS/CDNSKEY \"delete\" record (RFC 8078): a parent or registrar that supports it will remove the DS records."));
                return;
            }

            var current = link.Ds.Select(d => (d.Data.KeyTag, d.Data.Algorithm, d.Data.DigestType, Digest: Convert.ToHexString(d.Data.Digest))).ToHashSet();
            if (cdsData.Count > 0 && !cdsData.All(d => current.Contains((d.KeyTag, d.Algorithm, d.DigestType, Convert.ToHexString(d.Digest)))))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecCdsPending, $"{zone}: CDS records differ from the DS records at the parent",
                    $"The zone asks for DS {string.Join(", ", cdsData.Select(d => d.KeyTag).Distinct())} (CDS), but the parent has {(link.Ds.Count == 0 ? "none" : string.Join(", ", link.Ds.Select(d => d.Data.KeyTag).Distinct()))}. " +
                    "A key rollover is waiting for the parent (or registrar) to pick up the change; if the parent doesn't scan CDS, update the DS by hand."));
            }
            else if (cdsData.Count == 0)
            {
                // Some zones only publish CDNSKEY, for a parent that makes the DS itself.
                var pending = cdnskeyRecords.Where(r => !link.Ds.Any(d => PointsTo(d.Data, zone, r))).Select(r => TryParse(r.AsDnsKey)).OfType<DnsKeyData>().ToList();
                if (pending.Count > 0)
                {
                    findings.Add(new Finding(Severity.Info, FindingCode.DnssecCdsPending, $"{zone}: CDNSKEY records differ from the DS records at the parent",
                        $"The zone asks for a DS for key {string.Join(", ", pending.Select(k => k.KeyTag).Distinct())} (CDNSKEY), but the parent has {(link.Ds.Count == 0 ? "none" : string.Join(", ", link.Ds.Select(d => d.Data.KeyTag).Distinct()))}. " +
                        "A key rollover is waiting for the parent (or registrar) to pick up the change; if the parent doesn't scan CDNSKEY, update the DS by hand."));
                }
            }

            var signed = Signatures(cds.Answer, zone, RrType.CDS).Concat(Signatures(cdnskey.Answer, zone, RrType.CDNSKEY)).ToList();
            if (link.Status == DnssecStatus.Secure && signed.Count == 0)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecCdsUnsigned, $"{zone}: CDS/CDNSKEY records aren't signed",
                    "Parents only act on CDS/CDNSKEY records that validate (RFC 7344). Make sure the zone signs them."));
            }
        }

        /// <summary>
        /// Adds findings for NSEC3 settings that RFC 9276 advises against (extra iterations, a salt), and for opt-out.
        /// </summary>
        private static void Nsec3Hygiene(List<WireRecord> records, DnsName zone, List<Finding> findings)
        {
            var nsec3 = records.Where(r => r.Type == RrType.NSEC3).Select(r => TryParse(r.AsNsec3)).OfType<Nsec3Data>().ToList();
            if (nsec3.Count == 0)
            {
                return;
            }

            var first = nsec3[0];
            if (first.Iterations > 0)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DnssecNsec3Iterations, $"{zone}: NSEC3 uses {first.Iterations} extra hash iterations",
                    "RFC 9276 says to use 0 iterations: more add no security, cost resolvers CPU, and validators treat high counts as insecure or fail them. Set the NSEC3 iterations to 0."));
            }

            if (first.Salt.Length > 0)
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecNsec3Salt, $"{zone}: NSEC3 uses a salt",
                    "RFC 9276 recommends an empty salt (\"-\"); a salt adds nothing for zone walking protection."));
            }

            if (nsec3.Any(n => n.OptOut))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.DnssecNsec3OptOut, $"{zone}: NSEC3 opt-out is in use",
                    "Unsigned delegations aren't listed in the NSEC3 chain. That is normal for large delegation-only zones (TLDs), unusual for ordinary zones."));
            }
        }

        // ---- Results ----

        /// <summary>Builds a zone link with a status, a reason and findings.</summary>
        private static ZoneLink Link(DnsName zone, DnssecStatus status, string reason, List<Finding>? findings = null) =>
            new() { Zone = zone, Status = status, Reason = reason, Findings = findings ?? [] };

        /// <summary>
        /// Returns a zone's reason, capitalized, to give as the reason for data in or below the zone.
        /// </summary>
        private static string ZoneReason(ZoneLink zone) => Capitalize(zone.Reason);

        /// <summary>Builds the finding that states the overall result.</summary>
        private static Finding StatusFinding(DnsName name, int type, DnssecStatus status, string reason, List<ZoneLink>? chain)
        {
            var what = $"{name} {RrType.Name(type)}";
            return status switch
            {
                DnssecStatus.Secure => new Finding(Severity.Ok, FindingCode.DnssecSecure, $"{what}: DNSSEC secure", $"{Capitalize(reason)}."),
                DnssecStatus.Insecure => new Finding(Severity.Info, FindingCode.DnssecInsecure, $"{what}: not signed (DNSSEC insecure)",
                    $"{Capitalize(reason)}. Validators treat the answer as unsigned; that is fine if you don't use DNSSEC for it."),
                DnssecStatus.Bogus => new Finding(Severity.Error, FindingCode.DnssecBogus, $"{what}: DNSSEC validation fails",
                    $"{Capitalize(reason)}. Validating resolvers (such as 8.8.8.8, 1.1.1.1 and most ISPs' resolvers) answer SERVFAIL for this name, so it is unreachable for their users."),
                _ => new Finding(Severity.Warning, FindingCode.DnssecIndeterminate, $"{what}: DNSSEC couldn't be checked", $"{Capitalize(reason)}."),
            };
        }

        /// <summary>Removes findings with the same code and title as an earlier one.</summary>
        private static List<Finding> Distinct(List<Finding> findings) =>
            findings.DistinctBy(f => (f.Code, f.Title)).ToList();

        /// <summary>Formats a time span in hours (under 48 hours) or days.</summary>
        private static string Hours(TimeSpan span) =>
            span <= TimeSpan.Zero ? "no time" : span.TotalHours < 48 ? $"{Math.Max(1, (int)span.TotalHours)} hours" : $"{(int)span.TotalDays} days";

        /// <summary>Upper-cases the first letter of a sentence, unless it starts with a domain name.</summary>
        /// <param name="text">The sentence.</param>
        /// <returns>The sentence, capitalized unless its first word contains a dot.</returns>
        internal static string Capitalize(string text) =>
            text.Length == 0 || text.Split(' ', 2)[0].Contains('.', StringComparison.Ordinal) ? text : char.ToUpperInvariant(text[0]) + text[1..];

        /// <summary>Returns "the parent zone example.com", or "the root zone".</summary>
        private static string ParentText(DnsName parent) => parent.IsRoot ? "the root zone" : $"the parent zone {parent}";

        /// <summary>Runs a record data parser, returning null when the data is malformed.</summary>
        /// <typeparam name="T">The type of the parsed data.</typeparam>
        /// <param name="parse">The parser to run.</param>
        /// <returns>The parsed data, or null.</returns>
        private static T? TryParse<T>(Func<T> parse) where T : class
        {
            try
            {
                return parse();
            }
            catch (FormatException)
            {
                return null;
            }
        }
    }
}
