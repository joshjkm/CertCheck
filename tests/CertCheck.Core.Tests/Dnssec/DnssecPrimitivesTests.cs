using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>
/// Tests the DNSSEC building blocks (<see cref="DnsName"/>, record parsing and printing, <see cref="DnssecCrypto"/>,
/// <see cref="SerialTime"/> and <see cref="RrsigCheck"/>) against the examples published in the RFCs.
/// </summary>
public sealed class DnssecPrimitivesTests
{
    /// <summary>A time inside the validity of the RFC 6605 example signatures.</summary>
    private static readonly DateTimeOffset In2010 = new(2010, 8, 20, 0, 0, 0, TimeSpan.Zero);
    /// <summary>A time inside the validity of the RFC 8080 example signatures.</summary>
    private static readonly DateTimeOffset In2015 = new(2015, 8, 1, 0, 0, 0, TimeSpan.Zero);
    /// <summary>A recent time, inside the validity of the RFC 5702 example signatures (2000 to 2030).</summary>
    private static readonly DateTimeOffset In2026 = new(2026, 11, 25, 0, 0, 0, TimeSpan.Zero);

    // ---- Names ----

    /// <summary>Verifies that names sort in the canonical order of the RFC 4034 §6.1 example.</summary>
    [Fact]
    public void Names_SortInCanonicalOrder_Rfc4034Section61()
    {
        string[] ordered = ["example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example", "\\001.z.example", "*.z.example", "\\200.z.example"];
        var names = ordered.Select(DnsName.Parse).ToList();

        Assert.Equal(ordered, names.OrderByDescending(n => n.ToString()).Order().Select(n => n.ToString()));
    }

    /// <summary>Verifies that names parse, with escapes decoded, and print with their case and label count.</summary>
    [Theory]
    [InlineData("www.Example.COM.", "www.Example.COM", 3)]
    [InlineData(".", ".", 0)]
    [InlineData("a\\.b.example", "a\\.b.example", 2)]
    [InlineData("\\065.example", "A.example", 2)]
    public void Names_ParseAndPrint(string text, string printed, int labels)
    {
        var name = DnsName.Parse(text);
        Assert.Equal(printed, name.ToString());
        Assert.Equal(labels, name.LabelCount);
    }

    /// <summary>Verifies that malformed names throw a FormatException.</summary>
    [Theory]
    [InlineData("a..example")]
    [InlineData(".example")]
    [InlineData("bad\\")]
    [InlineData("bad\\999.example")]
    public void Names_Invalid_Throw(string text) => Assert.Throws<FormatException>(() => DnsName.Parse(text));

    /// <summary>Verifies that names compare case-insensitively and know their ancestors and canonical form.</summary>
    [Fact]
    public void Names_CompareCaseInsensitively_AndKnowAncestors()
    {
        var name = DnsName.Parse("WWW.Example.com");
        Assert.Equal(DnsName.Parse("www.example.COM"), name);
        Assert.Equal(DnsName.Parse("www.example.com").GetHashCode(), name.GetHashCode());
        Assert.True(name.IsBelow(DnsName.Parse("example.com")));
        Assert.True(name.IsAtOrBelow(DnsName.Root));
        Assert.False(DnsName.Parse("badexample.com").IsAtOrBelow(DnsName.Parse("example.com")));
        Assert.Equal("Example.com", name.Ancestor(2).ToString());
        Assert.Equal("*.Example.com", name.Ancestor(2).Prepend("*").ToString());
        Assert.Equal([3, 119, 119, 119, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0], name.ToCanonicalWire());
    }

    // ---- Key tags, DS digests, NSEC3 hashes ----

    /// <summary>Verifies that the key tag and SHA-1 DS digest match the RFC 4034 §5.4 example.</summary>
    [Fact]
    public void DsDigestAndKeyTag_Rfc4034Section54()
    {
        var records = ZoneText.Parse("""
            dskey.example.com. 86400 IN DNSKEY 256 3 5 ( AQOeiiR0GOMYkDshWoSKz9Xz
                fwJr1AYtsmx3TGkJaNXVbfi/ 2pHm822aJ5iI9BMzNXxeYCmZ DRD99WYwYqUSdjMmmAphXdvx
                egXd/M5+X7OrzKBaMbCVdFLU Uh6DhweJBjEVv5f2wwjM9Xzc nOf+EPbtG9DMBmADjFDc2w/r ljwvFw== )
            dskey.example.com. 86400 IN DS 60485 5 1 ( 2BB183AF5F22588179A53B0A 98631FAD1A292118 )
            """);
        var key = records[0];
        var ds = records[1].AsDs();

        Assert.Equal(60485, key.AsDnsKey().KeyTag);
        Assert.Equal(ds.Digest, DnssecCrypto.DsDigest(1, key.Owner, key.Rdata));
    }

    /// <summary>Verifies that the key tags and DS digests of the RFC 6605 and RFC 8080 keys match their DS.</summary>
    [Theory]
    [InlineData("example.net. 3600 IN DNSKEY 257 3 13 ( GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )",
        "example.net. 3600 IN DS 55648 13 2 ( b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17 )")]
    [InlineData("example.net. 3600 IN DNSKEY 257 3 14 ( xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40 )",
        "example.net. 3600 IN DS 10771 14 4 ( 72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6 )")]
    [InlineData("example.com. 3600 IN DNSKEY 257 3 15 ( l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= )",
        "example.com. 3600 IN DS 3613 15 2 ( 3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b )")]
    [InlineData("example.com. 3600 IN DNSKEY 257 3 16 ( 3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA )",
        "example.com. 3600 IN DS 9713 16 2 ( 6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7 )")]
    public void DsDigestsAndKeyTags_Rfc6605AndRfc8080(string dnskey, string dsText)
    {
        var key = ZoneText.Parse(dnskey)[0];
        var ds = ZoneText.Parse(dsText)[0].AsDs();

        Assert.Equal(ds.KeyTag, key.AsDnsKey().KeyTag);
        Assert.Equal(ds.Digest, DnssecCrypto.DsDigest(ds.DigestType, key.Owner, key.Rdata));
    }

    /// <summary>Verifies that NSEC3 hashes match the RFC 5155 Appendix A examples.</summary>
    [Theory]
    [InlineData("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom")]
    [InlineData("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl")]
    [InlineData("ai.example", "gjeqe526plbf1g8mklp59enfd789njgi")]
    [InlineData("ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr")]
    [InlineData("ns2.example", "q04jkcevqvmu85r014c7dkba38o0ji5r")]
    [InlineData("w.example", "k8udemvp1j2f7eg6jebps17vp3n8i58h")]
    [InlineData("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en")]
    [InlineData("x.w.example", "b4um86eghhds6nea196smvmlo4ors995")]
    [InlineData("y.w.example", "ji6neoaepv8b5o6k4ev33abha8ht9fgc")]
    [InlineData("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s")]
    [InlineData("xx.example", "t644ebqk9bibcna874givr6joj62mlhv")]
    [InlineData("2t7b4g4vsa5smi47k61mv5bv1a22bojr.example", "kohar7mbb8dc2ce8a9qvl8hon4k53uhi")]
    public void Nsec3Hashes_Rfc5155AppendixA(string name, string hash) =>
        Assert.Equal(hash, Base32Hex.Encode(DnssecCrypto.Nsec3Hash(DnsName.Parse(name), Convert.FromHexString("aabbccdd"), 12)));

    /// <summary>Verifies that signature times use serial number arithmetic across the 32-bit wrap in 2106.</summary>
    [Fact]
    public void SignatureTimes_UseSerialArithmetic_AcrossThe32BitWrap()
    {
        // 2106-02-07 06:28:15 UTC is the last second before the 32-bit counter wraps to 0.
        var beforeWrap = new DateTimeOffset(2106, 2, 7, 0, 0, 0, TimeSpan.Zero);
        var afterWrap = beforeWrap.AddDays(2);
        var expiration = SerialTime.FromDate(afterWrap);

        Assert.True(expiration < SerialTime.FromDate(beforeWrap));
        Assert.True(SerialTime.IsAfter(expiration, SerialTime.FromDate(beforeWrap)));
        Assert.False(SerialTime.IsAfter(SerialTime.FromDate(beforeWrap), expiration));
        Assert.Equal(afterWrap, SerialTime.ToDate(expiration, beforeWrap));
        Assert.Equal(In2026, SerialTime.ToDate(SerialTime.FromDate(In2026), In2026.AddDays(-30)));
    }

    /// <summary>Verifies that Base32hex encoding and decoding round-trip.</summary>
    [Fact]
    public void Base32Hex_RoundTrips() =>
        Assert.Equal(Convert.FromHexString("0123456789ABCDEF0123456789ABCDEF01234567"),
            Base32Hex.Decode(Base32Hex.Encode(Convert.FromHexString("0123456789ABCDEF0123456789ABCDEF01234567"))));

    // ---- Signatures ----

    /// <summary>
    /// Gets the RFC example signatures: the DNSKEY, the signed RRset, the RRSIG and a time inside its validity.
    /// </summary>
    public static TheoryData<string, string, string, DateTimeOffset> Signed => new()
    {
        {
            // RFC 5702 §6.1: RSA/SHA-256.
            "example.net. 3600 IN DNSKEY 256 3 8 ( AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk= )",
            "www.example.net. 3600 IN A 192.0.2.91",
            "www.example.net. 3600 IN RRSIG ( A 8 3 3600 20300101000000 20000101000000 9033 example.net. kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg== )",
            In2026
        },
        {
            // RFC 5702 §6.2: RSA/SHA-512.
            "example.net. 3600 IN DNSKEY 256 3 10 ( AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL )",
            "www.example.net. 3600 IN A 192.0.2.91",
            "www.example.net. 3600 IN RRSIG ( A 10 3 3600 20300101000000 20000101000000 3740 example.net. tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw= )",
            In2026
        },
        {
            // RFC 6605 §6.1: ECDSA P-256.
            "example.net. 3600 IN DNSKEY 257 3 13 ( GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )",
            "www.example.net. 3600 IN A 192.0.2.1",
            "www.example.net. 3600 IN RRSIG A 13 3 3600 ( 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )",
            In2010
        },
        {
            // RFC 6605 §6.2: ECDSA P-384.
            "example.net. 3600 IN DNSKEY 257 3 14 ( xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40 )",
            "www.example.net. 3600 IN A 192.0.2.1",
            "www.example.net. 3600 IN RRSIG A 14 3 3600 ( 20100909102025 20100812102025 10771 example.net. /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm )",
            In2010
        },
    };

    /// <summary>Verifies that the RFC example signatures verify with the key that made them.</summary>
    [Theory]
    [MemberData(nameof(Signed))]
    public void RfcSignatures_Verify(string dnskey, string data, string rrsig, DateTimeOffset now)
    {
        var key = ZoneText.Parse(dnskey);
        var rrset = ZoneText.Parse(data);
        var signature = ZoneText.Parse(rrsig)[0];

        Assert.Equal(SignatureState.Valid, RrsigCheck.Check(signature, rrset, key, now, out var used));
        Assert.Same(key[0], used);
    }

    /// <summary>Verifies that the RFC example signatures don't verify over changed data.</summary>
    [Theory]
    [MemberData(nameof(Signed))]
    public void RfcSignatures_ChangedData_DoNotVerify(string dnskey, string data, string rrsig, DateTimeOffset now)
    {
        var key = ZoneText.Parse(dnskey);
        var changed = ZoneText.Parse(data.Replace("192.0.2.", "192.0.3.", StringComparison.Ordinal).Replace("MX 10", "MX 20", StringComparison.Ordinal));

        Assert.Equal(SignatureState.BadSignature, RrsigCheck.Check(ZoneText.Parse(rrsig)[0], changed, key, now, out _));
    }

    /// <summary>Verifies that the RFC 8080 EdDSA signatures verify, though their RRSIGs are rejected.</summary>
    /// <remarks>
    /// RFC 8080 §6: the printed RRSIGs lack the algorithm (errata 4935) and were made with a label count of 3 for the
    /// two-label owner, which validators must reject; the signatures themselves verify over exactly that data.
    /// </remarks>
    [Theory]
    [InlineData("example.com. 3600 IN DNSKEY 257 3 15 ( l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= )",
        "example.com. 3600 IN RRSIG MX 15 3 3600 ( 1440021600 1438207200 3613 example.com. Edk+IB9KNNWg0HAjm7FazXyrd5m3Rk8zNZbvNpAcM+eysqcUOMIjWoevFkjH5GaMWeG96GUVZu6ECKOQmemHDg== )")]
    [InlineData("example.com. 3600 IN DNSKEY 257 3 16 ( 3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA )",
        "example.com. 3600 IN RRSIG MX 16 3 3600 ( 1440021600 1438207200 9713 example.com. Nmc0rgGKpr3GKYXcB1JmqqS4NYwhmechvJTqVzt3jR+Qy/lSLFoIk1L+9e39GPL+5tVzDPN3f9kAwiu8KCuPPjtl227ayaCZtRKZuJax7n9NuYlZJIusX0SOIOKBGzG+yWYtz1/jjbzl5GGkWvREUCUA )")]
    public void EdDsaSignatures_Rfc8080(string dnskey, string rrsig)
    {
        var key = ZoneText.Parse(dnskey)[0];
        var signature = ZoneText.Parse(rrsig)[0];
        var rrset = ZoneText.Parse("example.com. 3600 IN MX 10 mail.example.com.");
        var data = RrsigCheck.SignedData(signature.AsRrsig(), rrset);

        Assert.Equal(VerifyResult.Valid, DnssecCrypto.Verify(key.AsDnsKey().Algorithm, key.AsDnsKey().PublicKey, data, signature.AsRrsig().Signature));
        Assert.Equal(VerifyResult.Invalid, DnssecCrypto.Verify(key.AsDnsKey().Algorithm, key.AsDnsKey().PublicKey, [.. data, 0], signature.AsRrsig().Signature));
        Assert.Equal(SignatureState.Mismatch, RrsigCheck.Check(signature, rrset, [key], In2015, out _));
    }

    /// <summary>Verifies that a signature verifies whatever the case of the owner and signer names.</summary>
    [Fact]
    public void Signature_OwnerAndSignerAreCaseInsensitive()
    {
        var (key, _, _) = P256Example();
        var upper = ZoneText.Parse("WWW.Example.NET. 3600 IN A 192.0.2.1");
        var sig = ZoneText.Parse("WWW.Example.NET. 3600 IN RRSIG A 13 3 3600 ( 20100909100439 20100812100439 55648 EXAMPLE.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )");

        Assert.Equal(SignatureState.Valid, RrsigCheck.Check(sig[0], upper, key, In2010, out _));
    }

    /// <summary>Verifies that expired, not yet valid, keyless and mismatched signatures are told apart.</summary>
    [Fact]
    public void Signature_TimeWindowAndKeyChecks()
    {
        var (key, rrset, sig) = P256Example();

        Assert.Equal(SignatureState.Expired, RrsigCheck.Check(sig, rrset, key, In2026, out _));
        Assert.Equal(SignatureState.NotYetValid, RrsigCheck.Check(sig, rrset, key, new DateTimeOffset(2010, 8, 1, 0, 0, 0, TimeSpan.Zero), out _));
        Assert.Equal(SignatureState.KeyNotFound, RrsigCheck.Check(sig, rrset, [], In2010, out _));
        Assert.Equal(SignatureState.Mismatch, RrsigCheck.Check(sig, ZoneText.Parse("other.example.net. 3600 IN A 192.0.2.1"), key, In2010, out _));
        Assert.Equal(SignatureState.Mismatch, RrsigCheck.Check(sig, ZoneText.Parse("www.example.net. 3600 IN AAAA 2001:db8::1"), key, In2010, out _));
    }

    /// <summary>Verifies that a decremented TTL in the answer doesn't matter, as the original TTL is signed.</summary>
    [Fact]
    public void Signature_TtlInTheAnswerDoesNotMatter_TheOriginalTtlIsSigned()
    {
        var (key, _, sig) = P256Example();
        var decremented = ZoneText.Parse("www.example.net. 1234 IN A 192.0.2.1");

        Assert.Equal(SignatureState.Valid, RrsigCheck.Check(sig, decremented, key, In2010, out _));
    }

    /// <summary>Verifies that a DNSKEY without the zone key flag isn't used to verify signatures.</summary>
    [Fact]
    public void Signature_KeyWithoutTheZoneFlag_IsNotUsed()
    {
        var key = ZoneText.Parse("example.net. 3600 IN DNSKEY 1 3 13 ( GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )");
        var (_, rrset, sig) = P256Example();

        Assert.Equal(SignatureState.KeyNotFound, RrsigCheck.Check(sig, rrset, key, In2010, out _));
    }

    /// <summary>Verifies that a revoked key is only used for the signature over its own DNSKEY set.</summary>
    [Fact]
    public void Signature_RevokedKey_OnlySignsItsOwnKeySet()
    {
        // RFC 5011 §2.1: a key with the REVOKE flag is used for nothing but the signature over the DNSKEY set that
        // announces it.
        var key = TestKey.Ecdsa(true);
        key.Flags |= 0x80;
        var zone = new TestSignedZone("example.net", key);
        var keySet = new List<WireRecord> { key.Dnskey(zone.Apex) };
        var rrset = ZoneText.Parse("www.example.net. 3600 IN A 192.0.2.1");

        Assert.Equal(SignatureState.KeyNotFound, RrsigCheck.Check(zone.SignRrset(rrset, key), rrset, keySet, In2026, out _));
        Assert.Equal(SignatureState.Valid, RrsigCheck.Check(zone.SignRrset(keySet, key), keySet, keySet, In2026, out _));
    }

    /// <summary>Verifies that RSA/MD5, DSA and ECC-GOST signatures are reported as unsupported.</summary>
    [Theory]
    [InlineData(1, VerifyResult.Unsupported)]
    [InlineData(3, VerifyResult.Unsupported)]
    [InlineData(12, VerifyResult.Unsupported)]
    public void Verify_UnsupportedAlgorithms(int algorithm, VerifyResult expected) =>
        Assert.Equal(expected, DnssecCrypto.Verify(algorithm, new byte[64], [1, 2, 3], new byte[64]));

    /// <summary>Verifies that a malformed key or signature is invalid instead of throwing.</summary>
    [Fact]
    public void Verify_MalformedKeyOrSignature_IsInvalid()
    {
        Assert.Equal(VerifyResult.Invalid, DnssecCrypto.Verify(13, new byte[10], [1], new byte[64]));
        Assert.Equal(VerifyResult.Invalid, DnssecCrypto.Verify(13, new byte[64], [1], new byte[10]));
        Assert.Equal(VerifyResult.Invalid, DnssecCrypto.Verify(8, [], [1], new byte[64]));
    }

    /// <summary>Verifies that the key size of RSA and ECDSA keys is computed.</summary>
    [Theory]
    [InlineData(8, "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=", 512)]
    [InlineData(13, "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==", 256)]
    public void KeyBits(int algorithm, string key, int bits) => Assert.Equal(bits, DnssecCrypto.KeyBits(algorithm, Convert.FromBase64String(key)));

    /// <summary>Verifies that records print in zone-file format.</summary>
    [Fact]
    public void RecordText_IsZoneFileFormat()
    {
        var (key, rrset, sig) = P256Example();
        Assert.Equal("example.net. 3600 IN DNSKEY 257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==", key[0].ToString());
        Assert.Equal("www.example.net. 3600 IN A 192.0.2.1", rrset[0].ToString());
        Assert.StartsWith("www.example.net. 3600 IN RRSIG A 13 3 3600 20100909100439 20100812100439 55648 example.net. qx6w", sig.ToString());
        Assert.Equal("example.net. 3600 IN MX 10 mail.example.net.", ZoneText.Parse("example.net. 3600 IN MX 10 mail.example.net.")[0].ToString());
        Assert.Equal("1 1 12 AABBCCDD 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS SOA NSEC3PARAM RRSIG".Split(' ').Order(),
            ZoneText.Parse("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. NSEC3 1 1 12 aabbccdd ( 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS SOA NSEC3PARAM RRSIG )")[0]
                .DataText.Split(' ').Order());
    }

    /// <summary>Returns the RFC 6605 §6.1 ECDSA P-256 example: the key, the signed A RRset and its RRSIG.</summary>
    private static (List<WireRecord> Key, List<WireRecord> RRset, WireRecord Sig) P256Example() =>
    (
        ZoneText.Parse("example.net. 3600 IN DNSKEY 257 3 13 ( GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )"),
        ZoneText.Parse("www.example.net. 3600 IN A 192.0.2.1"),
        ZoneText.Parse("www.example.net. 3600 IN RRSIG A 13 3 3600 ( 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )")[0]
    );
}
