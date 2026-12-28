using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>
/// Tests <see cref="DnssecValidator"/> on signed test networks: secure, insecure, bogus and indeterminate results, and
/// the zone hygiene findings.
/// </summary>
public sealed class DnssecValidatorTests
{
    /// <summary>The validation time, inside the test zones' signature validity.</summary>
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Gets the test's cancellation token.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Validates <paramref name="name"/> through <paramref name="network"/>, with its trust anchors unless others are
    /// given.
    /// </summary>
    private static Task<DnssecResult> Validate(TestDnssecNetwork network, string name, int type = RrType.A, DnssecLimits? limits = null, List<WireRecord>? anchors = null) =>
        new DnssecValidator(network, anchors ?? network.Anchors, limits).ValidateAsync(DnsName.Parse(name), type, Now, Ct);

    /// <summary>
    /// Returns the one finding with <paramref name="code"/>, failing the test unless there is exactly one.
    /// </summary>
    private static Finding Single(DnssecResult result, FindingCode code) => Assert.Single(result.Findings, f => f.Code == code);

    /// <summary>
    /// Flips the bits of a signature byte in the RRSIG over <paramref name="covered"/> at <paramref name="owner"/>, so
    /// it no longer verifies.
    /// </summary>
    private static void Corrupt(TestSignedZone zone, string owner, int covered)
    {
        var index = zone.Signed.FindIndex(r => r.Type == RrType.RRSIG && r.Owner == DnsName.Parse(owner) && r.AsRrsig().TypeCovered == covered);
        var record = zone.Signed[index];
        var rdata = record.Rdata.ToArray();
        rdata[^5] ^= 0xFF;
        zone.Signed[index] = new WireRecord(record.Owner, record.Type, record.Class, record.Ttl, rdata);
    }

    /// <summary>
    /// Removes the RRSIGs over <paramref name="covered"/> at <paramref name="owner"/>, or only those of
    /// <paramref name="algorithm"/>.
    /// </summary>
    private static void RemoveSignatures(TestSignedZone zone, string owner, int covered, int? algorithm = null) =>
        zone.Signed.RemoveAll(r => r.Type == RrType.RRSIG && r.Owner == DnsName.Parse(owner) && r.AsRrsig().TypeCovered == covered &&
                                   (algorithm is null || r.AsRrsig().Algorithm == algorithm));

    /// <summary>
    /// Returns the signed records of <paramref name="zone"/> at <paramref name="owner"/>: the
    /// <paramref name="type"/> records and their RRSIGs.
    /// </summary>
    private static IEnumerable<WireRecord> SignedAt(TestSignedZone zone, string owner, int type) =>
        zone.Signed.Where(r => r.Owner == DnsName.Parse(owner) && (r.Type == type || (r.Type == RrType.RRSIG && r.AsRrsig().TypeCovered == type)));

    /// <summary>
    /// Makes <paramref name="network"/> answer the A (or <paramref name="type"/>) query for <paramref name="name"/>
    /// with NOERROR and <paramref name="answer"/> only.
    /// </summary>
    private static void AnswerWith(TestDnssecNetwork network, string name, IEnumerable<WireRecord> answer, int type = RrType.A)
    {
        var query = DnsName.Parse(name);
        var records = answer.ToList();
        network.Tamper = m => m.QuestionName == query && m.QuestionType == type
            ? new DnsMessage { IsResponse = true, QuestionName = m.QuestionName, QuestionType = m.QuestionType, Answer = records, HasEdns = true }
            : m;
    }

    /// <summary>
    /// Returns an unsigned CNAME from <paramref name="owner"/> to <paramref name="target"/>, as a resolver synthesizes
    /// it from a DNAME.
    /// </summary>
    private static WireRecord Synthesized(string owner, string target) => new(DnsName.Parse(owner), RrType.CNAME, 1, 300, DnsName.Parse(target).ToWire());

    // ---- Secure ----

    /// <summary>Verifies that a fully signed chain is secure, with each zone's keys and DS matches reported.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task SignedChain_IsSecure(TestDenialKind denial)
    {
        var network = TestDnssecNetwork.Standard(denial).SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal([".", "test", "example.test"], result.Chain.Select(z => z.Zone.ToString()));
        Assert.All(result.Chain, z => Assert.Equal(DnssecStatus.Secure, z.Status));
        Assert.Equal("Validated from the root trust anchor: . → test → example.test", result.Reason);
        Assert.Equal(Severity.Ok, Single(result, FindingCode.DnssecSecure).Severity);
        Assert.Equal(Severity.Ok, result.Severity);
        var answer = Assert.Single(result.Answer);
        Assert.Equal(SignatureState.Valid, Assert.Single(answer.Signatures).State);
        var zone = result.Chain[2];
        Assert.Contains(zone.Keys, k => k.Role == "KSK" && k.MatchedByDs && k.SignsKeySet);
        Assert.Contains(zone.Keys, k => k.Role == "ZSK" && !k.MatchedByDs);
        Assert.All(zone.Ds, d => Assert.NotNull(d.MatchedKeyTag));
    }

    /// <summary>Verifies that a proven NXDOMAIN is secure.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task NameError_IsSecure(TestDenialKind denial)
    {
        var network = TestDnssecNetwork.Standard(denial).SignAll();

        var result = await Validate(network, "nope.example.test");

        Assert.Equal(3, result.Rcode);
        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.True(result.Denial!.NameError);
        Assert.Contains("doesn't exist", result.Reason);
    }

    /// <summary>Verifies that a proven NODATA answer is secure.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task NoData_IsSecure(TestDenialKind denial)
    {
        var network = TestDnssecNetwork.Standard(denial).SignAll();

        var result = await Validate(network, "www.example.test", RrType.TXT);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.False(result.Denial!.NameError);
    }

    /// <summary>Verifies that NODATA for an empty non-terminal is secure.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task EmptyNonTerminal_NoData_IsSecure(TestDenialKind denial)
    {
        var network = TestDnssecNetwork.Standard(denial);
        network.Zone("example.test").Add("a.b 300 IN A 192.0.2.1");
        network.SignAll();

        var result = await Validate(network, "b.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
    }

    /// <summary>Verifies that a wildcard answer with its proof is secure.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task WildcardAnswer_IsSecure(TestDenialKind denial)
    {
        var network = TestDnssecNetwork.Standard(denial);
        network.Zone("example.test").Add("*.wild 300 IN A 192.0.2.99");
        network.SignAll();

        var result = await Validate(network, "anything.wild.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal("192.0.2.99", result.Answer[0].Records[0].DataText);
    }

    /// <summary>Verifies that a wildcard answer without the proof that no closer name exists is bogus.</summary>
    [Fact]
    public async Task WildcardAnswer_WithoutTheProof_IsBogus()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("*.wild 300 IN A 192.0.2.99");
        network.SignAll();
        network.Tamper = m => new DnsMessage
        {
            IsResponse = true, Rcode = m.Rcode, QuestionName = m.QuestionName, QuestionType = m.QuestionType, Answer = m.Answer,
            Authority = m.QuestionName == DnsName.Parse("anything.wild.example.test") ? [] : m.Authority, HasEdns = true,
        };

        var result = await Validate(network, "anything.wild.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("wildcard", result.Reason);
    }

    /// <summary>Verifies that a CNAME into another signed zone is secure, with that zone in the chain.</summary>
    [Fact]
    public async Task CnameIntoAnotherSignedZone_IsSecure()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("alias 300 IN CNAME www.other.test.");
        network.Add(new TestSignedZone("other.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false))).Add("www 300 IN A 192.0.2.50");
        network.SignAll();

        var result = await Validate(network, "alias.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal([RrType.CNAME, RrType.A], result.Answer.Select(a => a.Type));
        Assert.Contains(result.Chain, z => z.Zone == DnsName.Parse("other.test"));
    }

    /// <summary>Verifies that a CNAME into an unsigned zone is insecure, though the CNAME itself is secure.</summary>
    [Fact]
    public async Task CnameIntoAnUnsignedZone_IsInsecure()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("alias 300 IN CNAME www.plain.test.");
        network.Add(new TestSignedZone("plain.test")).Add("www 300 IN A 192.0.2.60");
        network.SignAll();

        var result = await Validate(network, "alias.example.test");

        Assert.Equal(DnssecStatus.Insecure, result.Status);
        Assert.Equal(DnssecStatus.Secure, result.Answer[0].Status);
        Assert.Equal(DnssecStatus.Insecure, result.Answer[1].Status);
    }

    /// <summary>Verifies that a signed DNAME with the resolver's unsigned synthesized CNAME is secure.</summary>
    [Fact]
    public async Task Dname_WithItsSynthesizedCname_IsSecure()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("old 300 IN DNAME example.test.");
        network.SignAll();
        var zone = network.Zone("example.test");
        AnswerWith(network, "www.old.example.test",
            [.. SignedAt(zone, "old.example.test", RrType.DNAME), Synthesized("www.old.example.test", "www.example.test"), .. SignedAt(zone, "www.example.test", RrType.A)]);

        var result = await Validate(network, "www.old.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal([RrType.DNAME, RrType.CNAME, RrType.A], result.Answer.Select(a => a.Type));
    }

    /// <summary>Verifies that a CNAME query's answer under a DNAME is secure only if it matches the DNAME.</summary>
    [Theory]
    [InlineData("www.example.test", DnssecStatus.Secure)]
    [InlineData("www.elsewhere.test", DnssecStatus.Bogus)]
    public async Task CnameQueryUnderADname_IsCheckedAgainstTheDname(string cnameTarget, DnssecStatus expected)
    {
        // The answer to a CNAME query is the resolver's unsigned CNAME: right only if it says what the signed DNAME
        // does.
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("old 300 IN DNAME example.test.");
        network.SignAll();
        var zone = network.Zone("example.test");
        AnswerWith(network, "www.old.example.test",
            [.. SignedAt(zone, "old.example.test", RrType.DNAME), Synthesized("www.old.example.test", cnameTarget)], RrType.CNAME);

        var result = await Validate(network, "www.old.example.test", RrType.CNAME);

        Assert.True(result.Status == expected, result.Reason);
        Assert.Equal([RrType.DNAME, RrType.CNAME], result.Answer.Select(a => a.Type).Distinct());
        if (expected == DnssecStatus.Bogus)
        {
            Assert.Contains("points to www.elsewhere.test, but the DNAME at old.example.test makes it www.example.test", result.Reason);
        }
    }

    /// <summary>Verifies that DNAMEs that loop back to the queried name are bogus.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DnameLoop_IsBogus(bool withSynthesizedCnames)
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("a 300 IN DNAME b.example.test.").Add("b 300 IN DNAME a.example.test.");
        network.SignAll();
        var zone = network.Zone("example.test");
        List<WireRecord> cnames = withSynthesizedCnames ? [Synthesized("x.a.example.test", "x.b.example.test"), Synthesized("x.b.example.test", "x.a.example.test")] : [];
        AnswerWith(network, "x.a.example.test", [.. SignedAt(zone, "a.example.test", RrType.DNAME), .. SignedAt(zone, "b.example.test", RrType.DNAME), .. cnames]);

        var result = await Validate(network, "x.a.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("loops back to x.a.example.test", result.Reason);
    }

    /// <summary>Verifies that a DNAME pointing into its own subtree is bogus.</summary>
    [Fact]
    public async Task DnameIntoItsOwnSubtree_IsBogus()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("a 300 IN DNAME b.a.example.test.");
        network.SignAll();
        AnswerWith(network, "x.a.example.test", SignedAt(network.Zone("example.test"), "a.example.test", RrType.DNAME));

        var result = await Validate(network, "x.a.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("inside its own subtree", result.Reason);
    }

    /// <summary>Verifies that a DNAME that makes a name longer than 255 bytes is bogus.</summary>
    [Fact]
    public async Task DnameMakingANameTooLong_IsBogus()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        var target = DnsName.Parse($"{new string('l', 63)}.{new string('l', 63)}.{new string('l', 63)}.{new string('l', 40)}.example.test");
        zone.Data.Add(new WireRecord(DnsName.Parse("a.example.test"), RrType.DNAME, 1, 300, target.ToWire()));
        network.SignAll();
        AnswerWith(network, "xxxxxxxxxx.a.example.test", SignedAt(zone, "a.example.test", RrType.DNAME));

        var result = await Validate(network, "xxxxxxxxxx.a.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("longer than 255 bytes", result.Reason);
    }

    /// <summary>Verifies that a CNAME chain longer than the check follows is indeterminate.</summary>
    [Fact]
    public async Task CnameChainLongerThanTheCheckFollows_IsIndeterminate()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        for (var i = 0; i < 20; i++)
        {
            zone.Add($"c{i} 300 IN CNAME c{i + 1}.example.test.");
        }

        zone.Add("c20 300 IN A 192.0.2.20");
        network.SignAll();
        AnswerWith(network, "c0.example.test",
            Enumerable.Range(0, 21).SelectMany(i => SignedAt(zone, $"c{i}.example.test", i < 20 ? RrType.CNAME : RrType.A)));

        var result = await Validate(network, "c0.example.test");

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.Contains("longer than 16 steps", result.Reason);
    }

    /// <summary>Verifies that a wildcard answer is insecure when its NSEC3 proof has opt-out.</summary>
    [Fact]
    public async Task WildcardAnswer_InAnNsec3OptOutZone_IsInsecure()
    {
        // RFC 5155 §9.2: the NSEC3 that covers the next closer name has opt-out, so an unsigned delegation could be
        // hiding there.
        var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3);
        network.Zone("example.test").OptOut = true;
        network.Zone("example.test").Add("*.wild 300 IN A 192.0.2.99");
        network.SignAll();

        var result = await Validate(network, "anything.wild.example.test");

        Assert.True(result.Status == DnssecStatus.Insecure, result.Reason);
        Assert.Contains("opt-out", result.Reason);
    }

    /// <summary>
    /// Verifies that a name matching a wildcard that lacks the type is insecure when the NSEC3 that covers the next closer
    /// name has opt-out, and secure without opt-out.
    /// </summary>
    [Theory]
    [InlineData(true, DnssecStatus.Insecure)]
    [InlineData(false, DnssecStatus.Secure)]
    public async Task WildcardNoData_InAnNsec3Zone_DependsOnOptOut(bool optOut, DnssecStatus expected)
    {
        // RFC 5155 §9.2 covers every closest encloser proof, so also the one of a wildcard NODATA answer (§8.7).
        var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3);
        network.Zone("example.test").OptOut = optOut;
        network.Zone("example.test").Add("*.wild 300 IN A 192.0.2.99");

        var result = await Validate(network.SignAll(), "anything.wild.example.test", RrType.AAAA);

        Assert.True(result.Status == expected, $"{result.Status}: {result.Reason}");
    }

    // ---- Insecure ----

    /// <summary>
    /// Verifies that a zone below an unsigned one is insecure even when its DS query fails: no DS there could make it
    /// secure.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailedDsQuery_BelowAnUnsignedZone_IsInsecure(bool silent)
    {
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("example.test"));
        network.Add(new TestSignedZone("sub.example.test")).Add("www 300 IN A 192.0.2.1");
        network.SignAll();
        var sub = DnsName.Parse("sub.example.test");
        if (silent)
        {
            network.Silent.Add((sub, RrType.DS));
        }
        else
        {
            network.Failures[sub] = 2;
        }

        var result = await Validate(network, "www.sub.example.test");

        Assert.True(result.Status == DnssecStatus.Insecure, $"{result.Status}: {result.Reason}");
        Assert.Contains("below the unsigned zone example.test", result.Reason);
    }

    /// <summary>
    /// Verifies that a failed DS query below a signed zone stays indeterminate, and that the reason names the query.
    /// </summary>
    [Fact]
    public async Task FailedDsQuery_BelowASignedZone_IsIndeterminate()
    {
        var network = WithUnsignedChild().SignAll();
        network.Silent.Add((DnsName.Parse("sub.example.test"), RrType.DS));

        var result = await Validate(network, "plain.sub.example.test");

        Assert.True(result.Status == DnssecStatus.Indeterminate, $"{result.Status}: {result.Reason}");
        Assert.Contains("DS records of sub.example.test", result.Reason);
    }

    /// <summary>Verifies that an unsigned zone with a proven missing DS is insecure, reported as information.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task UnsignedZone_IsInsecure_AndInfo(TestDenialKind denial)
    {
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)) { Denial = denial });
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)) { Denial = denial });
        network.Add(new TestSignedZone("example.test")).Add("www 300 IN A 192.0.2.10");
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Insecure, result.Status);
        Assert.Equal(Severity.Info, result.Severity);
        var finding = Single(result, FindingCode.DnssecInsecure);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.Contains("fine if you don't use DNSSEC", finding.Detail);
        Assert.Contains("The parent zone test proves there is no DS for example.test", result.Reason);
    }

    /// <summary>Verifies that a signed zone without a DS in its parent is insecure, with a warning.</summary>
    [Fact]
    public async Task SignedZoneWithoutDs_IsInsecure_AndWarns()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").PublishDs = false;
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Insecure, result.Status);
        Assert.Equal(Severity.Warning, Single(result, FindingCode.DnssecSignedWithoutDs).Severity);
    }

    /// <summary>Verifies that an unsigned delegation covered by NSEC3 opt-out is insecure.</summary>
    [Fact]
    public async Task Nsec3OptOutDelegation_IsInsecure()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("test").Denial = TestDenialKind.Nsec3;
        network.Zone("test").OptOut = true;
        network.Add(new TestSignedZone("plain.test")).Add("www 300 IN A 192.0.2.60");
        network.SignAll();

        var result = await Validate(network, "www.plain.test");

        Assert.True(result.Status == DnssecStatus.Insecure, result.Reason);
        Assert.Equal(DnssecStatus.Secure, (await Validate(network, "www.example.test")).Status);
    }

    // ---- Bogus ----

    /// <summary>Verifies that a corrupted signature is bogus, reported as an error that mentions SERVFAIL.</summary>
    [Fact]
    public async Task CorruptSignature_IsBogus()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        Corrupt(network.Zone("example.test"), "www.example.test", RrType.A);

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("doesn't verify", result.Reason);
        Assert.Equal(Severity.Error, Single(result, FindingCode.DnssecBogus).Severity);
        Assert.Contains("SERVFAIL", Single(result, FindingCode.DnssecBogus).Detail);
    }

    /// <summary>Verifies that expired signatures are bogus.</summary>
    [Fact]
    public async Task ExpiredSignatures_AreBogus()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Expiration = Now.AddDays(-1);
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("expired", result.Reason);
    }

    /// <summary>Verifies that signatures not valid yet are bogus, with a hint about the clock.</summary>
    [Fact]
    public async Task SignaturesFromTheFuture_AreBogus()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Inception = Now.AddDays(1);
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("clock", result.Reason);
    }

    /// <summary>Verifies that a DS that matches none of the zone's keys is bogus, and mentions the registrar.</summary>
    [Fact]
    public async Task DsMatchingNoKey_IsBogus()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        zone.PublishDs = false;
        zone.ExtraDs.Add(TestKey.Ecdsa(true).Ds(zone.Apex));
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("No DNSKEY of example.test matches its DS records", result.Reason);
        Assert.Contains("registrar", result.Reason);
        Assert.Equal(DnssecStatus.Bogus, result.Chain.Single(z => z.Zone == zone.Apex).Status);
    }

    /// <summary>Verifies that a DNSKEY set not signed by the key its DS points to is bogus.</summary>
    [Fact]
    public async Task DnskeySetSignedOnlyByTheZsk_IsBogus()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        var zone = network.Zone("example.test");
        RemoveSignatures(zone, "example.test", RrType.DNSKEY);
        zone.Signed.Add(zone.SignRrset(zone.Signed.Where(r => r.Type == RrType.DNSKEY).ToList(), zone.Keys.Single(k => !k.IsKsk)));

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("isn't signed by the key its DS points to", result.Reason);
    }

    /// <summary>Verifies that an unsigned RRset in a signed zone is bogus.</summary>
    [Fact]
    public async Task MissingSignature_InASignedZone_IsBogus()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        RemoveSignatures(network.Zone("example.test"), "www.example.test", RrType.A);

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("have no signature", result.Reason);
    }

    /// <summary>Verifies that an NXDOMAIN without NSEC or NSEC3 records is bogus.</summary>
    [Fact]
    public async Task NegativeAnswerWithoutProof_IsBogus()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        network.Tamper = m => new DnsMessage
        {
            IsResponse = true, Rcode = m.Rcode, QuestionName = m.QuestionName, QuestionType = m.QuestionType, Answer = m.Answer,
            Authority = m.Authority.Where(r => r.Type is RrType.SOA || (r.Type == RrType.RRSIG && r.AsRrsig().TypeCovered == RrType.SOA)).ToList(), HasEdns = true,
        };

        var result = await Validate(network, "nope.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("no NSEC or NSEC3 records", result.Reason);
    }

    /// <summary>Verifies that a parent that says there is no DS without proving it is bogus.</summary>
    [Fact]
    public async Task ParentClaimingNoDsWithoutProof_IsBogus()
    {
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("example.test")).Add("www 300 IN A 192.0.2.10");
        network.SignAll();
        network.Tamper = m => m.QuestionType == RrType.DS && m.QuestionName == DnsName.Parse("example.test")
            ? new DnsMessage
            {
                IsResponse = true, Rcode = m.Rcode, QuestionName = m.QuestionName, QuestionType = m.QuestionType, Answer = m.Answer,
                Authority = m.Authority.Where(r => r.Type != RrType.NSEC).ToList(), HasEdns = true,
            }
            : m;

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("says example.test has no DS, but doesn't prove it", result.Reason);
    }

    /// <summary>Verifies that a root that doesn't match the trust anchors is bogus.</summary>
    [Fact]
    public async Task WrongTrustAnchor_IsBogus()
    {
        var network = TestDnssecNetwork.Standard().SignAll();

        var result = await Validate(network, "www.example.test", anchors: [TestKey.Ecdsa(true).Ds(DnsName.Root)]);

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("trust anchors", result.Reason);
    }

    /// <summary>Verifies that data signed by a revoked key is bogus.</summary>
    [Fact]
    public async Task DataSignedByARevokedKey_IsBogus()
    {
        // RFC 5011 §2.1: a key with the REVOKE flag may only sign its own DNSKEY set, never data.
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Keys.Single(k => !k.IsKsk).Flags |= 0x80;
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains("isn't in the validated DNSKEY set", result.Reason);
    }

    /// <summary>
    /// Adds a 3-byte RRSIG (too short to parse) for the question name to the answer and authority sections of every
    /// response, and takes the SOA out of the authority section of responses to SOA queries, so the zone has to be
    /// found from the signer.
    /// </summary>
    private static void InjectMalformedSignatures(TestDnssecNetwork network) =>
        network.Tamper = m =>
        {
            var junk = new WireRecord(m.QuestionName, RrType.RRSIG, 1, 300, [0, 1, 2]);
            var soaQuery = m.QuestionType == RrType.SOA;
            return new DnsMessage
            {
                IsResponse = true, Rcode = m.Rcode, QuestionName = m.QuestionName, QuestionType = m.QuestionType, HasEdns = true,
                Answer = [.. m.Answer, junk],
                Authority = [.. m.Authority.Where(r => !(soaQuery && r.Type == RrType.SOA)), junk],
            };
        };

    /// <summary>Verifies that malformed RRSIGs are ignored, in an answer and in an NXDOMAIN.</summary>
    [Theory]
    [InlineData("www.example.test")]
    [InlineData("nope.example.test")]
    public async Task MalformedSignatures_AreIgnored(string name)
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        InjectMalformedSignatures(network);

        var result = await Validate(network, name);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal(DnsName.Parse("example.test"), result.NameZone!.Zone);
    }

    /// <summary>Verifies that malformed DNSKEY and DS records in signed sets are skipped.</summary>
    [Fact]
    public async Task MalformedKeyAndDs_InSignedSets_AreSkipped()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        zone.Data.Add(new WireRecord(zone.Apex, RrType.DNSKEY, 1, 3600, [1, 1, 3]));
        zone.ExtraDs.Add(new WireRecord(zone.Apex, RrType.DS, 1, 3600, [0, 1, 2]));
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal(2, result.NameZone!.Keys.Count);
    }

    /// <summary>Verifies that a malformed DNSKEY in an unsigned zone is skipped, and the valid one reported.</summary>
    [Fact]
    public async Task MalformedKey_InAnUnsignedZone_IsSkipped()
    {
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        var zone = network.Add(new TestSignedZone("example.test")).Add("www 300 IN A 192.0.2.10");
        var key = TestKey.Ecdsa(true);
        zone.Data.Add(key.Dnskey(zone.Apex));
        zone.Data.Add(new WireRecord(zone.Apex, RrType.DNSKEY, 1, 3600, [1, 1, 3]));
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Insecure, result.Status);
        Assert.Contains(key.KeyTag.ToString(System.Globalization.CultureInfo.InvariantCulture), Single(result, FindingCode.DnssecSignedWithoutDs).Detail);
    }

    /// <summary>Verifies that a malformed trust anchor makes the result indeterminate instead of throwing.</summary>
    [Fact]
    public async Task MalformedRecord_IsIndeterminate_NotAnException()
    {
        // The trust anchors are the one input that isn't parsed defensively: a malformed one reaches the check's last
        // resort.
        var network = TestDnssecNetwork.Standard().SignAll();

        var result = await Validate(network, "www.example.test", anchors: [new WireRecord(DnsName.Root, RrType.DS, 1, 0, [0, 1])]);

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.Contains("malformed", result.Reason);
    }

    // ---- Indeterminate ----

    /// <summary>Verifies that a resolver that strips signatures makes the result indeterminate, not bogus.</summary>
    [Fact]
    public async Task ResolverThatStripsSignatures_IsIndeterminate_NotBogus()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        network.StripSignatures = true;

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.Equal(Severity.Warning, Single(result, FindingCode.DnssecNoSignatures).Severity);
        Assert.DoesNotContain(result.Findings, f => f.Severity == Severity.Error);
    }

    /// <summary>Verifies that a SERVFAIL even with checking disabled is indeterminate.</summary>
    [Fact]
    public async Task ServerFailure_IsIndeterminate()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        network.Failures[DnsName.Parse("www.example.test")] = 2;

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.Contains("SERVFAIL even with checking disabled", result.Reason);
    }

    /// <summary>Verifies that reaching the query limit is indeterminate.</summary>
    [Fact]
    public async Task QueryLimit_IsIndeterminate()
    {
        var network = TestDnssecNetwork.Standard().SignAll();

        var result = await Validate(network, "www.example.test", limits: new DnssecLimits { MaxQueries = 3 });

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.Contains("more than 3 queries", result.Reason);
    }

    /// <summary>
    /// A source that answers from the network, except queries of the given types, which never return until the check
    /// is stopped.
    /// </summary>
    /// <param name="network">The network that answers.</param>
    /// <param name="types">The record types whose queries never return.</param>
    private sealed class StallingSource(TestDnssecNetwork network, params int[] types) : IDnssecSource
    {
        /// <inheritdoc />
        public string Description => network.Description;

        /// <inheritdoc />
        public async Task<WireResponse> QueryAsync(DnsName name, int type, CancellationToken cancellationToken)
        {
            if (types.Contains(type))
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return await network.QueryAsync(name, type, cancellationToken);
        }
    }

    /// <summary>Verifies that CDS, CDNSKEY and NSEC3PARAM queries that run out of time keep the status.</summary>
    [Fact]
    public async Task ZoneExtrasThatRunOutOfTime_KeepTheStatus()
    {
        // CDS, CDNSKEY and NSEC3PARAM are asked for after the status is decided (e.g. a middlebox drops those types).
        var network = TestDnssecNetwork.Standard().SignAll();
        var validator = new DnssecValidator(new StallingSource(network, RrType.CDS, RrType.CDNSKEY, RrType.NSEC3PARAM), network.Anchors,
            new DnssecLimits { MaxDuration = TimeSpan.FromSeconds(2) });

        var result = await validator.ValidateAsync(DnsName.Parse("www.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
    }

    /// <summary>Verifies that a failed query's response code is recorded, for the name or a zone on the way.</summary>
    [Fact]
    public async Task FailedQuery_IsRecorded_ForTheNameOrAZoneOnTheWay()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.DNSKEY));
        network.Failures[DnsName.Parse("nope.test")] = 5;

        var link = await Validate(network, "www.example.test");
        var name = await Validate(network, "nope.test");
        var secure = await Validate(TestDnssecNetwork.Standard().SignAll(), "www.example.test");

        Assert.Equal((DnssecStatus.Indeterminate, 0, -1), (link.Status, link.Rcode, link.FailedQueryRcode));
        Assert.Equal((DnssecStatus.Indeterminate, 5, 5), (name.Status, name.Rcode, name.FailedQueryRcode));
        Assert.Null(secure.FailedQueryRcode);
    }

    /// <summary>Verifies that no query is sent twice in one validation.</summary>
    [Fact]
    public async Task EachQueryIsSentOnce()
    {
        var network = TestDnssecNetwork.Standard().SignAll();

        await Validate(network, "www.example.test");

        Assert.Equal(network.Queries.Count, network.Queries.Distinct().Count());
    }

    // ---- Hygiene ----

    /// <summary>Verifies that an extra DS that matches no key leaves the result secure, with a warning.</summary>
    [Fact]
    public async Task StaleDs_StillSecure_ButWarns()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        zone.ExtraDs.Add(TestKey.Ecdsa(true).Ds(zone.Apex));
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal(Severity.Warning, Single(result, FindingCode.DnssecStaleDs).Severity);
    }

    /// <summary>Verifies that signatures that expire soon give a warning.</summary>
    [Fact]
    public async Task SignaturesExpiringSoon_Warn()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Expiration = Now.AddDays(1);
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnssecSignatureExpiring && f.Severity == Severity.Warning);
    }

    /// <summary>Verifies that the short-lived signatures of an online signer don't give an expiry warning.</summary>
    [Fact]
    public async Task ShortLivedSignaturesOfAnOnlineSigner_DontWarn()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Inception = Now.AddHours(-1);
        network.Zone("example.test").Expiration = Now.AddHours(36);
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.DoesNotContain(result.Findings, f => f.Code == FindingCode.DnssecSignatureExpiring);
    }

    /// <summary>Verifies that weak keys are reported for the queried zone, but not for the top-level domain.</summary>
    [Fact]
    public async Task TopLevelDomainKeys_AreNotReported()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zones.Remove(network.Zone("example.test"));
        network.Zones.Remove(network.Zone("test"));
        network.Add(new TestSignedZone("test", TestKey.Rsa(true, bits: 1024), TestKey.Rsa(false, bits: 1024)));
        network.Add(new TestSignedZone("example.test", TestKey.Rsa(true, bits: 1024), TestKey.Rsa(false, bits: 1024))).Add("www 300 IN A 192.0.2.10");
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal(2, result.Findings.Count(f => f.Code == FindingCode.DnssecWeakKey));
        Assert.All(result.Findings.Where(f => f.Code == FindingCode.DnssecWeakKey), f => Assert.StartsWith("example.test:", f.Title));
    }

    /// <summary>Verifies that NSEC3 iterations are a warning, and a salt information.</summary>
    [Fact]
    public async Task Nsec3Parameters_AreReported()
    {
        var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3);
        network.Zone("example.test").Iterations = 10;
        network.Zone("example.test").Salt = [0xAB, 0xCD];
        network.SignAll();

        var result = await Validate(network, "nope.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal(Severity.Warning, Single(result, FindingCode.DnssecNsec3Iterations).Severity);
        Assert.Equal(Severity.Info, Single(result, FindingCode.DnssecNsec3Salt).Severity);
        Assert.Equal(10, result.NameZone!.Nsec3!.Iterations);
    }

    /// <summary>Verifies that RSA/SHA-1 keys give a deprecated algorithm warning.</summary>
    [Fact]
    public async Task RsaSha1_IsDeprecated()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zones.Remove(network.Zone("example.test"));
        network.Add(new TestSignedZone("example.test", TestKey.Rsa(true, algorithm: 5), TestKey.Rsa(false, algorithm: 5))).Add("www 300 IN A 192.0.2.10");
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal(Severity.Warning, Single(result, FindingCode.DnssecDeprecatedAlgorithm).Severity);
    }

    /// <summary>Verifies that a zone with only SHA-1 DS records gets a warning.</summary>
    [Fact]
    public async Task Sha1OnlyDs_Warns()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").DsDigestTypes = [1];
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal(Severity.Warning, Single(result, FindingCode.DnssecSha1DsOnly).Severity);
    }

    /// <summary>Verifies that a key algorithm that doesn't sign every RRset gives a warning that names it.</summary>
    [Fact]
    public async Task AnAlgorithmThatDoesntSignEverything_Warns()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zones.Remove(network.Zone("example.test"));
        network.Add(new TestSignedZone("example.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false), TestKey.Rsa(false))).Add("www 300 IN A 192.0.2.10");
        network.SignAll();
        RemoveSignatures(network.Zone("example.test"), "www.example.test", RrType.A, algorithm: 8);

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnssecAlgorithmNotSigning && f.Detail.Contains("RSASHA256", StringComparison.Ordinal));
    }

    /// <summary>Verifies that a root key that isn't a trust anchor is reported as information.</summary>
    [Fact]
    public async Task UnknownRootKey_Info()
    {
        var network = TestDnssecNetwork.Standard();
        var anchors = network.Zone(".").Keys.Where(k => k.IsKsk).Select(k => k.Ds(DnsName.Root)).ToList();
        network.Zone(".").Keys.Add(TestKey.Ecdsa(true));
        network.SignAll();

        var result = await Validate(network, "www.example.test", anchors: anchors);

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal(Severity.Info, Single(result, FindingCode.DnssecUnknownRootKey).Severity);
    }

    /// <summary>Verifies that reasons are shown as sentences: capitalized and ending with a period.</summary>
    [Theory]
    [InlineData("the root keys match", "The root keys match.")]
    [InlineData("example.com publishes no keys.", "example.com publishes no keys.")]
    [InlineData("  ", "")]
    public void Reasons_AreShownAsSentences(string reason, string sentence) => Assert.Equal(sentence, DnssecReport.Sentence(reason));

    /// <summary>Verifies that the text report has every section.</summary>
    [Fact]
    public async Task ReportText_HasEverySection()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        var text = DnssecReport.ToText(await Validate(network, "nope.example.test"));

        Assert.StartsWith("CertCheck DNSSEC check: nope.example.test A", text);
        Assert.Contains("Data from: test resolver", text);
        Assert.Contains(". (root): Secure. The root keys match the trust anchors.", text);
        Assert.Contains("== Name doesn't exist (NXDOMAIN) ==", text);
        Assert.Contains(" NSEC ", text);
        Assert.Contains("== Findings ==", text);
    }

    /// <summary>Verifies that a CDS for a key the DS doesn't match yet is reported as a pending rollover.</summary>
    [Fact]
    public async Task CdsForAnotherKey_IsAPendingRollover()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        var next = TestKey.Ecdsa(true).Ds(zone.Apex);
        zone.Data.Add(new WireRecord(zone.Apex, RrType.CDS, 1, 300, next.Rdata));
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal(Severity.Info, Single(result, FindingCode.DnssecCdsPending).Severity);
        Assert.Single(result.NameZone!.Cds);
    }

    /// <summary>
    /// Returns the standard network with an unsigned zone, sub.example.test, below the signed example.test; the caller
    /// signs it.
    /// </summary>
    private static TestDnssecNetwork WithUnsignedChild()
    {
        var network = TestDnssecNetwork.Standard();
        network.Add(new TestSignedZone("sub.example.test")).Add("plain 300 IN A 192.0.2.9");
        return network;
    }

    /// <summary>
    /// Verifies that an NSEC record expanded from a wildcard is no proof that a name has no records: replayed for a name
    /// that exists, its signature verifies, but it only describes the wildcard (RFC 4035 §5.4, CVE-2017-15105).
    /// </summary>
    [Fact]
    public async Task NsecExpandedFromAWildcard_IsNotAProof()
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        zone.Add("* 300 IN TXT \"x\"");
        network.SignAll();
        var name = DnsName.Parse("www.example.test");
        List<WireRecord> authority =
        [
            .. SignedAt(zone, "example.test", RrType.SOA),
            .. SignedAt(zone, "*.example.test", RrType.NSEC).Select(r => new WireRecord(name, r.Type, r.Class, r.Ttl, r.Rdata)),
        ];
        network.Tamper = m => m.QuestionName == name && m.QuestionType == RrType.A
            ? new DnsMessage { IsResponse = true, QuestionName = m.QuestionName, QuestionType = m.QuestionType, Authority = authority, HasEdns = true }
            : m;

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Bogus, result.Status);
        Assert.Contains(result.Denial!.Signatures, s => s.State == SignatureState.Mismatch);
    }

    /// <summary>
    /// Verifies that a CNAME in an unsigned zone is insecure, not bogus, when it points into a signed zone above it or
    /// elsewhere.
    /// </summary>
    [Theory]
    [InlineData("www.example.test")]
    [InlineData("example.test")]
    [InlineData("x.other.test")]
    public async Task CnameFromAnUnsignedZoneIntoASignedOne_IsInsecure(string target)
    {
        var network = WithUnsignedChild();
        network.Zone("example.test").Add("@ 300 IN A 192.0.2.77");
        network.Zone("sub.example.test").Add($"www 300 IN CNAME {target}.");
        network.Add(new TestSignedZone("other.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false))).Add("x 300 IN A 192.0.2.50");

        var result = await Validate(network.SignAll(), "www.sub.example.test");

        Assert.True(result.Status == DnssecStatus.Insecure, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Verifies that a signed CNAME, from a wildcard or not, to a name in an unsigned zone without records of the type is
    /// insecure, not bogus.
    /// </summary>
    [Theory]
    [InlineData("*")]
    [InlineData("alias")]
    public async Task SignedCnameToANameWithoutRecordsInAnUnsignedZone_IsInsecure(string owner)
    {
        var network = WithUnsignedChild();
        network.Zone("example.test").Add($"{owner} 300 IN CNAME plain.sub.example.test.");

        var result = await Validate(network.SignAll(), "alias.example.test", RrType.AAAA);

        Assert.True(result.Status == DnssecStatus.Insecure, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Verifies that unsigned records are indeterminate, not bogus, when the query for the zone that holds them fails:
    /// they may be in an unsigned zone below the signed one.
    /// </summary>
    [Fact]
    public async Task UnsignedRecordsWhoseZoneCantBeFound_AreIndeterminate()
    {
        var network = WithUnsignedChild();
        network.Zone("sub.example.test").Add("@ 300 IN A 192.0.2.8");
        network.SignAll();
        network.Silent.Add((DnsName.Parse("sub.example.test"), RrType.SOA));

        var result = await Validate(network, "sub.example.test");

        Assert.True(result.Status == DnssecStatus.Indeterminate, $"{result.Status}: {result.Reason}");
        Assert.Contains("SOA", result.Reason);
        Assert.Equal(-1, result.FailedQueryRcode);
    }

    /// <summary>
    /// Verifies that a negative answer without an authority section is indeterminate, not bogus, when the query for the
    /// zone that holds the name fails too.
    /// </summary>
    [Fact]
    public async Task EmptyAnswerWhoseZoneCantBeFound_IsIndeterminate()
    {
        var network = WithUnsignedChild().SignAll();
        var name = DnsName.Parse("sub.example.test");
        network.Silent.Add((name, RrType.SOA));
        AnswerWith(network, "sub.example.test", []);

        var result = await Validate(network, "sub.example.test");

        Assert.True(result.Status == DnssecStatus.Indeterminate, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Verifies that a DS answer without records is indeterminate, not bogus, when the query for the parent zone fails
    /// too.
    /// </summary>
    [Fact]
    public async Task EmptyDsAnswerWhoseParentZoneCantBeFound_IsIndeterminate()
    {
        var network = WithUnsignedChild().SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.SOA));
        AnswerWith(network, "sub.example.test", [], RrType.DS);

        var result = await Validate(network, "plain.sub.example.test");

        Assert.True(result.Status == DnssecStatus.Indeterminate, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Verifies that a name with only unsigned delegations below it is insecure, not bogus, in a zone with opt-out: such
    /// a name has no NSEC3 record of its own there. Without opt-out it has one, which proves the answer.
    /// </summary>
    [Theory]
    [InlineData(true, DnssecStatus.Insecure)]
    [InlineData(false, DnssecStatus.Secure)]
    public async Task EmptyNonTerminalAboveAnUnsignedDelegation_DependsOnOptOut(bool optOut, DnssecStatus expected)
    {
        var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3);
        network.Zone("test").OptOut = optOut;
        network.Add(new TestSignedZone("shop.co.test"));

        var result = await Validate(network.SignAll(), "co.test");

        Assert.True(result.Status == expected, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Verifies that a proof of no DS records only makes a zone unsigned when it shows a delegation (RFC 6840 §4.4): for
    /// any other name of the signed zone, unsigned records are forged or come from a zone nobody delegated.
    /// </summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task NoDsAtANameThatIsntDelegated_IsBogus(TestDenialKind kind)
    {
        var network = TestDnssecNetwork.Standard(kind);
        network.SignAll();
        var stray = new TestSignedZone("www.example.test").Add("@ 300 IN A 203.0.113.66");
        stray.Sign([]);
        network.Zones.Add(stray);

        var result = await Validate(network, "www.example.test");

        Assert.True(result.Status == DnssecStatus.Bogus, $"{result.Status}: {result.Reason}");
        Assert.Contains("delegat", result.Reason);
    }

    /// <summary>
    /// Verifies that asking for the DS records of a name that isn't a delegation is still a proven negative answer.
    /// </summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task DsQueryForANameThatIsntDelegated_IsSecure(TestDenialKind kind)
    {
        var result = await Validate(TestDnssecNetwork.Standard(kind).SignAll(), "www.example.test", RrType.DS);

        Assert.True(result.Status == DnssecStatus.Secure, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Verifies that a SHA-1 DS is ignored next to a SHA-256 one that matches no key (RFC 4509 §3), and that the reason
    /// says so.
    /// </summary>
    [Fact]
    public async Task Sha1Ds_IsIgnored_WhenTheSha256DsMatchesNoKey()
    {
        var network = TestDnssecNetwork.Standard();
        AddDs(network.Zone("example.test"), rdata => rdata[^1] ^= 0xFF);

        var result = await Validate(network.SignAll(), "www.example.test");

        Assert.True(result.Status == DnssecStatus.Bogus, $"{result.Status}: {result.Reason}");
        Assert.Contains("SHA-1", result.Reason);
        Assert.DoesNotContain(result.Findings, f => f.Code == FindingCode.DnssecStaleDs);
    }

    /// <summary>
    /// Verifies that a SHA-1 DS still counts next to a SHA-256 one for an algorithm validators don't support.
    /// </summary>
    [Fact]
    public async Task Sha1Ds_IsUsed_WhenTheSha256DsHasAnUnsupportedAlgorithm()
    {
        var network = TestDnssecNetwork.Standard();
        AddDs(network.Zone("example.test"), rdata => rdata[2] = 200);

        var result = await Validate(network.SignAll(), "www.example.test");

        Assert.True(result.Status == DnssecStatus.Secure, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Gives <paramref name="zone"/> a SHA-1 DS that matches its key, and a SHA-256 one changed by
    /// <paramref name="change"/>.
    /// </summary>
    private static void AddDs(TestSignedZone zone, Action<byte[]> change)
    {
        zone.DsDigestTypes = [1];
        var rdata = zone.Keys.First(k => k.IsKsk).Ds(zone.Apex).Rdata.ToArray();
        change(rdata);
        zone.ExtraDs.Add(new WireRecord(zone.Apex, RrType.DS, 1, 3600, rdata));
    }

    /// <summary>Makes a network answer some queries without any record, not even the SOA of a negative answer.</summary>
    private static void AnswerEmpty(TestDnssecNetwork network, Func<DnsMessage, bool> which) => network.Tamper = m => which(m)
        ? new DnsMessage { IsResponse = true, QuestionName = m.QuestionName, QuestionType = m.QuestionType, HasEdns = true }
        : m;

    /// <summary>
    /// Verifies that records and negative answers in an unsigned zone are insecure, not bogus, when the zone's servers
    /// don't return its SOA: the parent's proof that there is no DS shows the zone cut.
    /// </summary>
    [Theory]
    [InlineData(RrType.A, false)]
    [InlineData(RrType.AAAA, false)]
    [InlineData(RrType.A, true)]
    [InlineData(RrType.AAAA, true)]
    public async Task UnsignedZoneWithoutSoa_IsInsecure(int type, bool optOut)
    {
        var network = TestDnssecNetwork.Standard(optOut ? TestDenialKind.Nsec3 : TestDenialKind.Nsec);
        network.Zone("example.test").OptOut = optOut;
        network.Add(new TestSignedZone("sub.example.test")).Add("plain 300 IN A 192.0.2.9");
        network.SignAll();
        AnswerEmpty(network, m => m.QuestionName.IsAtOrBelow(DnsName.Parse("sub.example.test")) && m.QuestionType is RrType.SOA or RrType.AAAA);

        var result = await Validate(network, "plain.sub.example.test", type);

        Assert.True(result.Status == DnssecStatus.Insecure, $"{result.Status}: {result.Reason}");
        Assert.Equal("sub.example.test", result.NameZone!.Zone.ToString());
    }

    /// <summary>
    /// Verifies that stripped signatures in a signed zone stay bogus when the SOA is missing too: whether the parent
    /// proves that the name isn't delegated, or leaves out the proof, or the name is in a signed zone further down.
    /// </summary>
    [Theory]
    [InlineData("www.example.test", false)]
    [InlineData("www.example.test", true)]
    [InlineData("host.signed.example.test", false)]
    public async Task StrippedSignaturesWithoutSoa_AreBogus(string name, bool withoutDsProof)
    {
        var network = TestDnssecNetwork.Standard();
        network.Add(new TestSignedZone("signed.example.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false))).Add("host 300 IN A 192.0.2.9");
        network.SignAll();
        var query = DnsName.Parse(name);
        RemoveSignatures(network.Zones.Where(z => query.IsBelow(z.Apex)).MaxBy(z => z.Apex.LabelCount)!, name, RrType.A);
        AnswerEmpty(network, m => m.QuestionName.IsAtOrBelow(query.Parent) && (m.QuestionType == RrType.SOA || (withoutDsProof && m.QuestionName == query && m.QuestionType == RrType.DS)));

        var result = await Validate(network, name);

        Assert.True(result.Status == DnssecStatus.Bogus, $"{result.Status}: {result.Reason}");
    }

    /// <summary>Validates like a system whose crypto policy disables SHA-1 signatures.</summary>
    private static Task<DnssecResult> ValidateWithoutSha1(TestDnssecNetwork network, string name) =>
        new DnssecValidator(network, network.Anchors)
        {
            Verifier = (algorithm, key, data, signature) =>
                DnssecCrypto.IsSha1Algorithm(algorithm) ? VerifyResult.Unsupported : DnssecCrypto.Verify(algorithm, key, data, signature),
        }.ValidateAsync(DnsName.Parse(name), RrType.A, Now, Ct);

    /// <summary>Returns the standard network with other keys for example.test, which has a www A record.</summary>
    private static TestDnssecNetwork WithKeys(params TestKey[] keys)
    {
        var network = TestDnssecNetwork.Standard();
        network.Zones.Remove(network.Zone("example.test"));
        network.Add(new TestSignedZone("example.test", keys)).Add("www 300 IN A 192.0.2.10");
        return network;
    }

    /// <summary>
    /// Verifies that an RSA/SHA-1 zone is indeterminate, not bogus, where OpenSSL can't verify SHA-1 signatures; expired
    /// signatures are a failure there too.
    /// </summary>
    [Theory]
    [InlineData(false, DnssecStatus.Indeterminate)]
    [InlineData(true, DnssecStatus.Bogus)]
    public async Task Sha1DisabledOnThisSystem_IsIndeterminate_UnlessExpired(bool expired, DnssecStatus expected)
    {
        var network = WithKeys(TestKey.Rsa(true, algorithm: 5), TestKey.Rsa(false, algorithm: 5));
        if (expired)
        {
            network.Zone("example.test").Inception = Now.AddDays(-30);
            network.Zone("example.test").Expiration = Now.AddDays(-1);
        }

        network.SignAll();

        var result = await ValidateWithoutSha1(network, "www.example.test");

        Assert.True(result.Status == expected, $"{result.Status}: {result.Reason}");
        Assert.Contains(expired ? "expired" : "RSASHA1, which OpenSSL can't verify on this computer", result.Reason);
    }

    /// <summary>
    /// Verifies that a zone with an RSA/SHA-1 and an ECDSA key set is judged by its ECDSA signatures where OpenSSL can't
    /// verify SHA-1 signatures: secure without a warning about the others, or bogus when they fail.
    /// </summary>
    [Theory]
    [InlineData(false, DnssecStatus.Secure)]
    [InlineData(true, DnssecStatus.Bogus)]
    public async Task Sha1DisabledOnThisSystem_OtherAlgorithmsDecide(bool corrupt, DnssecStatus expected)
    {
        var network = WithKeys(TestKey.Ecdsa(true), TestKey.Ecdsa(false), TestKey.Rsa(true, algorithm: 5), TestKey.Rsa(false, algorithm: 5)).SignAll();
        if (corrupt)
        {
            Corrupt(network.Zone("example.test"), "www.example.test", RrType.A);
        }

        var result = await ValidateWithoutSha1(network, "www.example.test");

        Assert.True(result.Status == expected, $"{result.Status}: {result.Reason}");
        Assert.DoesNotContain(result.Findings, f => f.Code == FindingCode.DnssecAlgorithmNotSigning);
    }

    /// <summary>
    /// Verifies that a CDNSKEY without a CDS is a pending rollover when no DS points to its key, and nothing to report
    /// when one does.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CdnskeyWithoutCds_ForAnotherKey_IsAPendingRollover(bool otherKey)
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        var key = otherKey ? TestKey.Ecdsa(true) : zone.Keys.Single(k => k.IsKsk);
        zone.Data.Add(new WireRecord(zone.Apex, RrType.CDNSKEY, 1, 300, key.Rdata));
        network.SignAll();

        var result = await Validate(network, "www.example.test");

        Assert.Equal(DnssecStatus.Secure, result.Status);
        if (otherKey)
        {
            Assert.Contains($"key {key.KeyTag} (CDNSKEY)", Single(result, FindingCode.DnssecCdsPending).Detail);
        }
        else
        {
            Assert.DoesNotContain(result.Findings, f => f.Code == FindingCode.DnssecCdsPending);
        }
    }

    /// <summary>
    /// Verifies that expiring signatures and NSEC3 settings of the root and a top-level domain aren't reported, not even
    /// for a name that the top-level domain itself says doesn't exist.
    /// </summary>
    [Theory]
    [InlineData("www.example.test")]
    [InlineData("nope.test")]
    public async Task RootAndTopLevelDomain_HaveNoFindings(string name)
    {
        var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3);
        network.Zone(".").Expiration = network.Zone("test").Expiration = Now.AddDays(1);
        network.Zone("test").Iterations = 5;
        network.Zone("test").Salt = [0xAB];
        network.SignAll();

        var result = await Validate(network, name);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal(FindingCode.DnssecSecure, Assert.Single(result.Findings).Code);
    }
}
