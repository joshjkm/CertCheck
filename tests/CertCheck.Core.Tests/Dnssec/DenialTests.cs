using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;
using static CertCheck.Core.Tests.Dnssec.RfcVectors;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>
/// Tests <see cref="Denial"/>, authenticated denial of existence, against the example responses of RFC 4035 (NSEC)
/// and RFC 5155 (NSEC3).
/// </summary>
public sealed class DenialTests
{
    /// <summary>Returns an RFC example zone's DNSKEY records and a time inside its signatures' validity.</summary>
    private static (List<WireRecord> Keys, DateTimeOffset Now) Keys(string rfc) =>
        (Zone(rfc).Select("example", RrType.DNSKEY), rfc == "rfc4035" ? Rfc4035Now : Rfc5155Now);

    /// <summary>
    /// Returns the NSEC or NSEC3 records in the response's authority section whose signatures verify, which in the RFC
    /// examples must be all of them.
    /// </summary>
    private static List<WireRecord> Proof(string rfc, RfcResponse response)
    {
        var (keys, now) = Keys(rfc);
        var candidates = response.Authority.Where(r => r.Type is RrType.NSEC or RrType.NSEC3 or RrType.RRSIG).ToList();
        var verified = Verified(candidates, keys, now);
        Assert.Equal(candidates.Count(r => r.Type is RrType.NSEC or RrType.NSEC3), verified.Count);
        return verified;
    }

    /// <summary>
    /// Returns genuine signed records of the RFC 4035 zone, which an attacker can replay in any answer: the
    /// <paramref name="type"/> records at <paramref name="owners"/>, with their RRSIGs.
    /// </summary>
    private static List<WireRecord> ZoneRecords(int type, params string[] owners)
    {
        var (keys, now) = Keys("rfc4035");
        var names = owners.Select(DnsName.Parse).ToList();
        var records = Zone("rfc4035").Where(r => names.Contains(r.Owner) && (r.Type == type || (r.Type == RrType.RRSIG && r.AsRrsig().TypeCovered == type))).ToList();
        Assert.Equal(owners.Length, Verified(records, keys, now).Select(r => r.Owner).Distinct().Count());
        return records;
    }

    /// <summary>Verifies that every signed RRset of the RFC 4035 and RFC 5155 example zones verifies.</summary>
    [Fact]
    public void ZoneSignatures_AllVerify_Rfc4035AndRfc5155()
    {
        foreach (var rfc in new[] { "rfc4035", "rfc5155" })
        {
            var zone = Zone(rfc);
            var (keys, now) = Keys(rfc);
            var rrsets = zone.Where(r => r.Type != RrType.RRSIG).GroupBy(r => (r.Owner, r.Type)).ToList();
            var signed = rrsets.Where(g => zone.Any(s => s.Type == RrType.RRSIG && s.Owner == g.Key.Owner && s.AsRrsig().TypeCovered == g.Key.Type)).ToList();

            Assert.NotEmpty(signed);
            Assert.Equal(signed.Count, Verified(zone, keys, now).GroupBy(r => (r.Owner, r.Type)).Count());
        }
    }

    /// <summary>Verifies that the RFC NXDOMAIN examples are proven, as opt-out for the RFC 5155 zone.</summary>
    [Theory]
    [InlineData("rfc4035", "B.2 ")]
    [InlineData("rfc5155", "B.1 ")]
    public void NameError_Proven(string rfc, string title)
    {
        var response = Response(rfc, title);
        Assert.Equal(3, response.Rcode);

        var result = Denial.NameError(response.Name, Example, Proof(rfc, response));

        // Every NSEC3 record of the RFC 5155 zone has the opt-out flag, so its NXDOMAIN proof only holds outside
        // unsigned delegations (validators such as Unbound treat it as insecure).
        Assert.Equal(rfc == "rfc4035" ? DenialOutcome.Proven : DenialOutcome.OptOut, result.Outcome);
        Assert.Equal(rfc == "rfc4035" ? "NSEC" : "NSEC3", result.Kind);
    }

    /// <summary>Verifies that the RFC NODATA examples (empty non-terminal and wildcard too) are proven.</summary>
    [Theory]
    [InlineData("rfc4035", "B.3 ")]
    [InlineData("rfc5155", "B.2 ")]
    [InlineData("rfc5155", "B.2.1")]
    [InlineData("rfc4035", "B.7 ")]
    [InlineData("rfc5155", "B.5 ")]
    public void NoData_Proven(string rfc, string title)
    {
        var response = Response(rfc, title);

        var result = Denial.NoData(response.Name, response.Type, Example, Proof(rfc, response));

        // B.5 of RFC 5155 is a wildcard NODATA answer: its closest encloser proof uses an opt-out NSEC3, so it isn't
        // secure (§9.2). The other examples have an NSEC3 for the name itself.
        Assert.True(result.Outcome == (title == "B.5 " ? DenialOutcome.OptOut : DenialOutcome.Proven), result.Reason);
    }

    /// <summary>Verifies that the RFC 5155 NODATA proof for the empty non-terminal y.w.example holds.</summary>
    [Fact]
    public void EmptyNonTerminal_SaysSo_Rfc5155()
    {
        var response = Response("rfc5155", "B.2.1");
        Assert.Equal(DnsName.Parse("y.w.example"), response.Name);

        Assert.Equal(DenialOutcome.Proven, Denial.NoData(response.Name, response.Type, Example, Proof("rfc5155", response)).Outcome);
    }

    /// <summary>Verifies that the RFC 4035 referral to b.example proves that the delegation has no DS.</summary>
    [Fact]
    public void UnsignedDelegation_NoDsProven_Rfc4035()
    {
        var response = Response("rfc4035", "B.5 ");
        var result = Denial.NoData(DnsName.Parse("b.example"), RrType.DS, Example, Proof("rfc4035", response));

        Assert.Equal(DenialOutcome.Proven, result.Outcome);
        Assert.Contains("delegation without DS", result.Reason);
    }

    /// <summary>Verifies that the RFC 5155 referral to c.example is an opt-out proof of no DS.</summary>
    [Fact]
    public void OptOutDelegation_Rfc5155()
    {
        var response = Response("rfc5155", "B.3 ");
        var result = Denial.NoData(DnsName.Parse("c.example"), RrType.DS, Example, Proof("rfc5155", response));

        Assert.Equal(DenialOutcome.OptOut, result.Outcome);
        Assert.Equal(12, result.Parameters!.Iterations);
    }

    /// <summary>Verifies that the RFC wildcard answers verify and are proven, as opt-out for RFC 5155.</summary>
    [Theory]
    [InlineData("rfc4035", "B.6 ")]
    [InlineData("rfc5155", "B.4 ")]
    public void WildcardExpansion_Proven(string rfc, string title)
    {
        var response = Response(rfc, title);
        var (keys, now) = Keys(rfc);
        var answerSig = response.Answer.First(r => r.Type == RrType.RRSIG && r.AsRrsig().TypeCovered == response.Type);
        var answer = response.Answer.Where(r => r.Type == response.Type).ToList();
        Assert.Equal(SignatureState.Valid, RrsigCheck.Check(answerSig, answer, keys, now, out _));

        var result = Denial.WildcardAnswer(response.Name, answerSig.AsRrsig().Labels, Example, Proof(rfc, response));

        // The NSEC3 covering the next closer name has the opt-out flag (all of the RFC 5155 zone's do), so the wildcard
        // answer is only proven insecurely (RFC 5155 §9.2).
        Assert.Equal(rfc == "rfc4035" ? DenialOutcome.Proven : DenialOutcome.OptOut, result.Outcome);
    }

    /// <summary>Verifies that a replayed wildcard answer is bogus when its NSEC shows a closer name exists.</summary>
    [Fact]
    public void WildcardAnswer_WhenACloserNameExists_IsBogus_Rfc4035()
    {
        // The genuine *.w.example MX records, replayed for q.x.w.example, verify as a wildcard expansion; the NSEC
        // x.w.example → x.y.w.example covers q.x.w.example, but it also shows that x.w.example exists, so the right
        // answer is NXDOMAIN.
        var (keys, now) = Keys("rfc4035");
        var name = DnsName.Parse("q.x.w.example");
        var replayed = ZoneRecords(RrType.MX, "*.w.example").Select(r => new WireRecord(name, r.Type, r.Class, r.Ttl, r.Rdata)).ToList();
        var signature = replayed.Single(r => r.Type == RrType.RRSIG);
        Assert.Equal(SignatureState.Valid, RrsigCheck.Check(signature, replayed.Where(r => r.Type == RrType.MX).ToList(), keys, now, out _));

        var result = Denial.WildcardAnswer(name, signature.AsRrsig().Labels, Example, ZoneRecords(RrType.NSEC, "x.w.example"));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
        Assert.Contains("x.w.example", result.Reason);
    }

    /// <summary>Verifies that the parent's NSEC at a delegation can't prove a wildcard answer below it.</summary>
    [Fact]
    public void WildcardAnswer_BelowADelegation_IsBogus_Rfc4035()
    {
        // a.example is a delegation: the parent's NSEC there (NS DS) covers x.a.example, but says nothing about the
        // child zone.
        var result = Denial.WildcardAnswer(DnsName.Parse("x.a.example"), 1, Example, ZoneRecords(RrType.NSEC, "a.example"));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
        Assert.Contains("delegation", result.Reason);
    }

    /// <summary>Verifies that an NXDOMAIN proof for an empty non-terminal (a name below exists) is bogus.</summary>
    [Fact]
    public void NameError_ForAnEmptyNonTerminal_IsBogus_Rfc4035()
    {
        // y.w.example has no records, but x.y.w.example exists: the NSEC x.w.example → x.y.w.example covers y.w.example
        // (and *.y.w.example), yet y.w.example exists.
        var result = Denial.NameError(DnsName.Parse("y.w.example"), Example, ZoneRecords(RrType.NSEC, "x.w.example"));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
        Assert.Contains("has names below it", result.Reason);
    }

    /// <summary>Verifies that the child zone's own NODATA proof for DS doesn't prove the parent has none.</summary>
    [Theory]
    [InlineData("rfc4035", "B.8 ")]
    [InlineData("rfc5155", "B.6 ")]
    public void DsNoDataFromTheZoneItself_IsNotAProofOfNoDs(string rfc, string title)
    {
        // The RFC example is a DS query answered by the zone's own server: valid there, but it says nothing about the
        // parent's DS.
        var response = Response(rfc, title);

        var result = Denial.NoData(response.Name, RrType.DS, Example, Proof(rfc, response));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
        Assert.Contains("comes from the zone itself", result.Reason);
    }

    /// <summary>Verifies that an NXDOMAIN proof without any one of its records is bogus.</summary>
    [Theory]
    [InlineData("rfc4035")]
    [InlineData("rfc5155")]
    public void NameError_WithAMissingRecord_IsBogus(string rfc)
    {
        var response = Response(rfc, rfc == "rfc4035" ? "B.2 " : "B.1 ");
        var proof = Proof(rfc, response);

        // Each record of the proof is needed: without any one of them the proof fails.
        foreach (var missing in proof)
        {
            var result = Denial.NameError(response.Name, Example, proof.Where(r => r != missing).ToList());
            Assert.True(result.Outcome == DenialOutcome.Bogus, $"Without {missing.Owner}: {result.Reason}");
        }
    }

    /// <summary>Verifies that a NODATA proof is bogus for a type that the NSEC record lists.</summary>
    [Fact]
    public void NoData_ForATypeTheRecordLists_IsBogus()
    {
        var response = Response("rfc4035", "B.3 ");

        var result = Denial.NoData(response.Name, RrType.A, Example, Proof("rfc4035", response));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
        Assert.Contains("says it has A records", result.Reason);
    }

    /// <summary>Verifies that an NXDOMAIN proof is bogus when an NSEC3 record shows that the name exists.</summary>
    [Fact]
    public void NameError_ForANameThatExists_IsBogus()
    {
        var response = Response("rfc5155", "B.2 "); // Proves that ns1.example exists and has no MX.

        var result = Denial.NameError(DnsName.Parse("ns1.example"), Example, Proof("rfc5155", response));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
        Assert.Contains("exists", result.Reason);
    }

    /// <summary>Verifies that the NSEC at an unsigned delegation can't prove that names below it don't exist.</summary>
    [Fact]
    public void BelowADelegation_NsecProvesNothing()
    {
        // b.example is an unsigned delegation; its NSEC (NS, no SOA) can't prove that names below it don't exist.
        var response = Response("rfc4035", "B.5 ");

        var result = Denial.NameError(DnsName.Parse("zz.b.example"), Example, Proof("rfc4035", response));

        Assert.Equal(DenialOutcome.Bogus, result.Outcome);
    }

    /// <summary>Verifies that an NXDOMAIN without NSEC or NSEC3 records is bogus.</summary>
    [Fact]
    public void NoRecords_IsBogus() =>
        Assert.Equal(DenialOutcome.Bogus, Denial.NameError(DnsName.Parse("x.example"), Example, []).Outcome);

    /// <summary>Verifies that an NSEC3 record with an unknown hash algorithm makes the proof indeterminate.</summary>
    [Fact]
    public void Nsec3WithAnUnknownHashAlgorithm_IsIndeterminate()
    {
        var record = ZoneText.Parse("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. NSEC3 7 0 0 - ( 2t7b4g4vsa5smi47k61mv5bv1a22bojr A )")[0];

        Assert.Equal(DenialOutcome.Indeterminate, Denial.NameError(DnsName.Parse("x.example"), Example, [record]).Outcome);
    }
}
