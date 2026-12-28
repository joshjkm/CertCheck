using System.Globalization;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CertCheck.Core.Revocation;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>The status an <see cref="OcspTestResponder"/> reports for a certificate.</summary>
public enum TestCertStatus
{
    /// <summary>The certificate isn't revoked.</summary>
    Good,
    /// <summary>The certificate is revoked.</summary>
    Revoked,
    /// <summary>The responder doesn't know the certificate.</summary>
    Unknown,
}

/// <summary>
/// An OCSP responder written with .NET's ASN.1 writer and signature generators (independent of OpenSSL), so
/// tests cross-check OpenSSL's request encoding and response validation against a second implementation.
/// </summary>
/// <param name="issuer">The CA whose certificates the responder answers for.</param>
public sealed class OcspTestResponder(TestCert issuer)
{
    /// <summary>The OID of SHA-1, a CertID hash algorithm.</summary>
    private const string Sha1Oid = "1.3.14.3.2.26";
    /// <summary>The OID of SHA-256, a CertID hash algorithm.</summary>
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    /// <summary>
    /// The configured status, revocation time and reason code of each certificate, by serial number in hex.
    /// </summary>
    private readonly Dictionary<string, (TestCertStatus Status, DateTimeOffset? RevokedAt, int? Reason)> _statuses = new(StringComparer.OrdinalIgnoreCase);
    private int _requests;

    /// <summary>Gets the CA whose certificates the responder answers for.</summary>
    public TestCert Issuer { get; } = issuer;

    /// <summary>
    /// Gets or sets the delegated responder certificate that signs responses, or null for the CA itself (the default).
    /// </summary>
    public TestCert? Signer { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether responses are signed with a new key unrelated to the CA, so their
    /// signature fails.
    /// </summary>
    public bool SignWithWrongKey { get; set; }

    /// <summary>
    /// Gets or sets the OCSPResponseStatus to return: 0 (successful, the default) for a real answer, or an error such
    /// as 3 (tryLater) or 6 (unauthorized).
    /// </summary>
    public int ResponseStatus { get; set; }

    /// <summary>Gets or sets the thisUpdate time of each answer, relative to now (default an hour ago).</summary>
    public TimeSpan ThisUpdateOffset { get; set; } = TimeSpan.FromHours(-1);

    /// <summary>
    /// Gets or sets the nextUpdate time of each answer, relative to now (default a week from now), or null to leave it
    /// out.
    /// </summary>
    public TimeSpan? NextUpdateOffset { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Gets or sets a certificate to answer about instead of the one requested, or null.</summary>
    public TestCert? AnswerFor { get; set; }

    /// <summary>Gets how many requests <see cref="Respond"/> has handled.</summary>
    public int RequestCount => _requests;

    /// <summary>Gets a value indicating whether the last successfully answered request had a nonce.</summary>
    public bool LastRequestHadNonce { get; private set; }

    /// <summary>Sets the status the responder reports for <paramref name="certificate"/>.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="status">The status to report.</param>
    /// <param name="revokedAt">The revocation time of a revoked certificate (default two days ago).</param>
    /// <param name="reason">The revocation reason, or null to leave it out.</param>
    /// <returns>This responder, so calls can be chained.</returns>
    public OcspTestResponder Set(TestCert certificate, TestCertStatus status, DateTimeOffset? revokedAt = null, X509RevocationReason? reason = null)
    {
        _statuses[Convert.ToHexString(certificate.Certificate.SerialNumberBytes.Span)] = (status, revokedAt, reason is null ? null : (int)reason);
        return this;
    }

    /// <summary>Handles a DER OCSP request, checking its CertIDs against an independent computation.</summary>
    /// <param name="requestDer">The DER OCSPRequest.</param>
    /// <returns>The DER OCSPResponse.</returns>
    /// <exception cref="InvalidOperationException">A CertID's issuer name or key hash is wrong.</exception>
    public byte[] Respond(byte[] requestDer)
    {
        Interlocked.Increment(ref _requests);
        if (ResponseStatus != 0)
        {
            return ErrorResponse(ResponseStatus);
        }

        var singles = new List<(string HashOid, byte[] Serial)>();
        var reader = new AsnReader(requestDer, AsnEncodingRules.DER).ReadSequence();
        var tbs = reader.ReadSequence();
        // Skip the optional version [0] and requestorName [1].
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue();
        }

        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 1)))
        {
            tbs.ReadEncodedValue();
        }

        var list = tbs.ReadSequence();
        while (list.HasData)
        {
            var request = list.ReadSequence();
            var certId = request.ReadSequence();
            var algorithm = certId.ReadSequence().ReadObjectIdentifier();
            var nameHash = certId.ReadOctetString();
            var keyHash = certId.ReadOctetString();
            var serial = certId.ReadIntegerBytes().ToArray();
            var (expectedName, expectedKey) = IssuerHashes(algorithm);
            if (!nameHash.SequenceEqual(expectedName) || !keyHash.SequenceEqual(expectedKey))
            {
                throw new InvalidOperationException("The OCSP request's CertID issuer hashes are wrong.");
            }

            singles.Add((algorithm, serial));
        }

        // The request extensions: look for the nonce (id-pkix-ocsp-nonce, 1.3.6.1.5.5.7.48.1.2).
        LastRequestHadNonce = tbs.HasData && Convert.ToHexString(tbs.ReadEncodedValue().Span).Contains("2B0601050507300102", StringComparison.Ordinal);

        if (AnswerFor is not null)
        {
            singles = singles.Select(s => (s.HashOid, AnswerFor.Certificate.SerialNumberBytes.ToArray())).ToList();
        }

        return BuildResponse(singles);
    }

    /// <summary>Creates a response for <paramref name="certificate"/> without a request (e.g. for stapling).</summary>
    /// <param name="certificate">The certificate to answer about.</param>
    /// <param name="hashOid">The OID of the CertID hash algorithm (default SHA-1).</param>
    /// <returns>The DER OCSPResponse.</returns>
    public byte[] CreateResponse(TestCert certificate, string hashOid = Sha1Oid) =>
        ResponseStatus != 0 ? ErrorResponse(ResponseStatus) : BuildResponse([(hashOid, certificate.Certificate.SerialNumberBytes.ToArray())]);

    /// <summary>
    /// Returns the issuer name and key hashes a CertID made with <paramref name="hashOid"/> must have.
    /// </summary>
    private (byte[] NameHash, byte[] KeyHash) IssuerHashes(string hashOid)
    {
        Func<byte[], byte[]> hash = hashOid switch
        {
            Sha1Oid => SHA1.HashData,
            Sha256Oid => SHA256.HashData,
            _ => throw new NotSupportedException(hashOid),
        };
        return (hash(Issuer.Certificate.SubjectName.RawData), hash(Issuer.Certificate.PublicKey.EncodedKeyValue.RawData));
    }

    /// <summary>
    /// Builds a successful OCSPResponse holding a signed BasicOCSPResponse (RFC 6960 §4.2.1) with one SingleResponse
    /// per requested certificate.
    /// </summary>
    private byte[] BuildResponse(List<(string HashOid, byte[] Serial)> singles)
    {
        var signer = Signer ?? Issuer;
        var now = DateTimeOffset.UtcNow;
        var thisUpdate = Truncate(now + ThisUpdateOffset);

        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            // responderID byKey [2]: SHA-1 of the signer's public key.
            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
            {
                tbs.WriteOctetString(SHA1.HashData(signer.Certificate.PublicKey.EncodedKeyValue.RawData));
            }

            tbs.WriteGeneralizedTime(Truncate(now), omitFractionalSeconds: true);
            using (tbs.PushSequence())
            {
                foreach (var (hashOid, serial) in singles)
                {
                    var (nameHash, keyHash) = IssuerHashes(hashOid);
                    using (tbs.PushSequence())
                    {
                        using (tbs.PushSequence())
                        {
                            using (tbs.PushSequence())
                            {
                                tbs.WriteObjectIdentifier(hashOid);
                                tbs.WriteNull();
                            }

                            tbs.WriteOctetString(nameHash);
                            tbs.WriteOctetString(keyHash);
                            tbs.WriteInteger(serial);
                        }

                        var entry = _statuses.TryGetValue(Convert.ToHexString(serial), out var known) ? known : (TestCertStatus.Unknown, null, null);
                        switch (entry.Status)
                        {
                            case TestCertStatus.Good:
                                tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0));
                                break;
                            case TestCertStatus.Revoked:
                                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, true)))
                                {
                                    tbs.WriteGeneralizedTime(Truncate(entry.RevokedAt ?? now.AddDays(-2)), omitFractionalSeconds: true);
                                    if (entry.Reason is { } reason)
                                    {
                                        using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                                        {
                                            tbs.WriteEnumeratedValue((X509RevocationReason)reason);
                                        }
                                    }
                                }

                                break;
                            default:
                                tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 2));
                                break;
                        }

                        tbs.WriteGeneralizedTime(thisUpdate, omitFractionalSeconds: true);
                        if (NextUpdateOffset is { } next)
                        {
                            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                            {
                                tbs.WriteGeneralizedTime(Truncate(now + next), omitFractionalSeconds: true);
                            }
                        }
                    }
                }
            }
        }

        var tbsDer = tbs.Encode();
        var signingKey = SignWithWrongKey ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : signer.Key;
        var generator = signingKey switch
        {
            RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            ECDsa ec => X509SignatureGenerator.CreateForECDsa(ec),
            _ => throw new NotSupportedException(),
        };

        var basic = new AsnWriter(AsnEncodingRules.DER);
        using (basic.PushSequence())
        {
            basic.WriteEncodedValue(tbsDer);
            basic.WriteEncodedValue(generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256));
            basic.WriteBitString(generator.SignData(tbsDer, HashAlgorithmName.SHA256));
            if (Signer is not null)
            {
                using (basic.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                using (basic.PushSequence())
                {
                    basic.WriteEncodedValue(Signer.Certificate.RawData);
                }
            }
        }

        var response = new AsnWriter(AsnEncodingRules.DER);
        using (response.PushSequence())
        {
            response.WriteEnumeratedValue(OcspResponseStatus.Successful);
            using (response.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (response.PushSequence())
            {
                response.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1"); // id-pkix-ocsp-basic
                response.WriteOctetString(basic.Encode());
            }
        }

        return response.Encode();
    }

    /// <summary>Builds an OCSPResponse with only an error status and no response bytes.</summary>
    private static byte[] ErrorResponse(int status)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEnumeratedValue((OcspResponseStatus)status);
        }

        return writer.Encode();
    }

    /// <summary>The OCSPResponseStatus values the responder writes itself.</summary>
    private enum OcspResponseStatus
    {
        /// <summary>The response has valid confirmations.</summary>
        Successful = 0,
    }

    /// <summary>Drops the fraction of a second, as the GeneralizedTime values are written without one.</summary>
    private static DateTimeOffset Truncate(DateTimeOffset value) =>
        new(value.Year, value.Month, value.Day, value.Hour, value.Minute, value.Second, TimeSpan.Zero);
}

/// <summary>Builds test CRLs, with .NET's <see cref="CertificateRevocationListBuilder"/> or encoded by hand.</summary>
public static class TestCrl
{
    /// <summary>
    /// Builds a CRL signed by <paramref name="issuer"/> with .NET's builder, listing each certificate as revoked three
    /// days ago.
    /// </summary>
    /// <param name="issuer">The CA that issues the CRL.</param>
    /// <param name="revoked">The certificates to list, each with its revocation reason or null.</param>
    /// <param name="thisUpdate">The issue time (default an hour ago).</param>
    /// <param name="nextUpdate">The time of the next update (default a week from now).</param>
    /// <param name="wrongKey">true to sign with a new key unrelated to the issuer, so the signature fails.</param>
    /// <param name="crlNumber">The CRL number.</param>
    /// <returns>The DER CRL.</returns>
    public static byte[] Build(TestCert issuer, IEnumerable<(TestCert Certificate, X509RevocationReason? Reason)> revoked,
        DateTimeOffset? thisUpdate = null, DateTimeOffset? nextUpdate = null, bool wrongKey = false, int crlNumber = 1)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var (certificate, reason) in revoked)
        {
            builder.AddEntry(certificate.Certificate, DateTimeOffset.UtcNow.AddDays(-3), reason);
        }

        var now = DateTimeOffset.UtcNow;
        var issued = thisUpdate ?? now.AddHours(-1);
        var next = nextUpdate ?? now.AddDays(7);
        if (!wrongKey)
        {
            return builder.Build(issuer.Certificate, new BigInteger(crlNumber), next, HashAlgorithmName.SHA256,
                issuer.Key is RSA ? RSASignaturePadding.Pkcs1 : null, issued);
        }

        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return builder.Build(issuer.Certificate.SubjectName, X509SignatureGenerator.CreateForECDsa(other), new BigInteger(crlNumber), next,
            HashAlgorithmName.SHA256, X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer.Certificate, true, false), issued);
    }

    /// <summary>Converts a DER CRL to PEM, ending with a newline.</summary>
    /// <param name="der">The DER CRL.</param>
    /// <returns>The PEM text.</returns>
    public static string ToPem(byte[] der) => PemEncoding.WriteString("X509 CRL", der) + "\n";

    /// <summary>
    /// Hand-encoded v2 CRL (RFC 5280 §5.1) for what .NET's builder can't make: delta CRLs (Delta CRL Indicator) and
    /// entries it refuses, such as the removeFromCRL reason used by delta CRLs to release a certificate hold.
    /// </summary>
    /// <param name="issuer">The CA that issues the CRL.</param>
    /// <param name="entries">
    /// The certificates to list, revoked a day ago, each with its reason code (any value, e.g. 8 for removeFromCRL) or
    /// null for none.
    /// </param>
    /// <param name="thisUpdate">The issue time (default an hour ago).</param>
    /// <param name="nextUpdate">The time of the next update (default a day from now).</param>
    /// <param name="crlNumber">The CRL number.</param>
    /// <param name="baseCrlNumber">
    /// When set, makes it a delta CRL whose Delta CRL Indicator names this base CRL number.
    /// </param>
    /// <param name="scope">When set, adds an Issuing Distribution Point limiting what the CRL covers.</param>
    /// <param name="criticalExtension">When set, adds a critical extension with this OID and a NULL value.</param>
    /// <param name="freshestCrlUrl">When set, adds a Freshest CRL extension with this delta CRL URL.</param>
    /// <returns>The DER CRL.</returns>
    public static byte[] BuildRaw(TestCert issuer, IEnumerable<(TestCert Certificate, int? Reason)> entries,
        DateTimeOffset? thisUpdate = null, DateTimeOffset? nextUpdate = null, int crlNumber = 1, int? baseCrlNumber = null,
        TestCrlScope? scope = null, string? criticalExtension = null, string? freshestCrlUrl = null)
    {
        var generator = issuer.Key switch
        {
            RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            ECDsa ec => X509SignatureGenerator.CreateForECDsa(ec),
            _ => throw new NotSupportedException(),
        };
        var algorithm = generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256);
        var now = DateTimeOffset.UtcNow;
        var revoked = entries.ToList();

        var tbs = new AsnWriter(AsnEncodingRules.DER);
        using (tbs.PushSequence())
        {
            tbs.WriteInteger(1); // v2
            tbs.WriteEncodedValue(algorithm);
            tbs.WriteEncodedValue(issuer.Certificate.SubjectName.RawData);
            tbs.WriteUtcTime(thisUpdate ?? now.AddHours(-1));
            tbs.WriteUtcTime(nextUpdate ?? now.AddDays(1));
            if (revoked.Count > 0)
            {
                using (tbs.PushSequence())
                {
                    foreach (var (certificate, reason) in revoked)
                    {
                        using (tbs.PushSequence())
                        {
                            tbs.WriteInteger(certificate.Certificate.SerialNumberBytes.Span);
                            tbs.WriteUtcTime(now.AddDays(-1));
                            if (reason is { } code)
                            {
                                using (tbs.PushSequence())
                                {
                                    var value = new AsnWriter(AsnEncodingRules.DER);
                                    value.WriteEnumeratedValue((X509RevocationReason)code);
                                    WriteExtension(tbs, "2.5.29.21", false, value); // reasonCode
                                }
                            }
                        }
                    }
                }
            }

            using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            using (tbs.PushSequence())
            {
                var number = new AsnWriter(AsnEncodingRules.DER);
                number.WriteInteger(crlNumber);
                WriteExtension(tbs, "2.5.29.20", false, number); // cRLNumber
                if (baseCrlNumber is { } baseNumber)
                {
                    var indicator = new AsnWriter(AsnEncodingRules.DER);
                    indicator.WriteInteger(baseNumber);
                    WriteExtension(tbs, "2.5.29.27", true, indicator); // deltaCRLIndicator
                }

                if (scope is not null)
                {
                    WriteExtension(tbs, "2.5.29.28", true, IssuingDistributionPoint(scope)); // issuingDistributionPoint
                }

                if (criticalExtension is not null)
                {
                    var empty = new AsnWriter(AsnEncodingRules.DER);
                    empty.WriteNull();
                    WriteExtension(tbs, criticalExtension, true, empty);
                }

                if (freshestCrlUrl is not null)
                {
                    WriteExtension(tbs, "2.5.29.46", false, DistributionPoints(freshestCrlUrl)); // freshestCRL
                }
            }
        }

        var tbsDer = tbs.Encode();
        var crl = new AsnWriter(AsnEncodingRules.DER);
        using (crl.PushSequence())
        {
            crl.WriteEncodedValue(tbsDer);
            crl.WriteEncodedValue(algorithm);
            crl.WriteBitString(generator.SignData(tbsDer, HashAlgorithmName.SHA256));
        }

        return crl.Encode();
    }

    /// <summary>Encodes RFC 5280 §4.2.1.13 CRLDistributionPoints with one point that has one URI.</summary>
    private static AsnWriter DistributionPoints(string uri)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) // distributionPoint
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) // fullName
        {
            writer.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
        }

        return writer;
    }

    /// <summary>
    /// Encodes the RFC 5280 §5.2.5 IssuingDistributionPoint for <paramref name="scope"/> (implicit tags; the CHOICE in
    /// [0] is explicitly tagged).
    /// </summary>
    private static AsnWriter IssuingDistributionPoint(TestCrlScope scope)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            if (scope.Uris is { Length: > 0 } uris)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) // distributionPoint
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true))) // fullName
                {
                    foreach (var uri in uris)
                    {
                        writer.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
                    }
                }
            }

            if (scope.OnlyUserCerts)
            {
                writer.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 1));
            }

            if (scope.OnlyCaCerts)
            {
                writer.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 2));
            }

            if (scope.OnlySomeReasons)
            {
                // ReasonFlags with keyCompromise (bit 1) and cACompromise (bit 2) set.
                writer.WriteBitString([0x60], 5, new Asn1Tag(TagClass.ContextSpecific, 3));
            }

            if (scope.OnlyAttributeCerts)
            {
                writer.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 5));
            }
        }

        return writer;
    }

    /// <summary>
    /// Writes an X.509 Extension: the OID, the critical flag when set, and <paramref name="value"/> in an OCTET STRING.
    /// </summary>
    private static void WriteExtension(AsnWriter writer, string oid, bool critical, AsnWriter value)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            if (critical)
            {
                writer.WriteBoolean(true);
            }

            writer.WriteOctetString(value.Encode());
        }
    }
}

/// <summary>What a test CRL's Issuing Distribution Point says it covers.</summary>
/// <param name="Uris">The distribution point URIs, or null for none.</param>
/// <param name="OnlyUserCerts">The onlyContainsUserCerts flag: the CRL covers only end-entity certificates.</param>
/// <param name="OnlyCaCerts">The onlyContainsCACerts flag: the CRL covers only CA certificates.</param>
/// <param name="OnlySomeReasons">
/// The onlySomeReasons field: the CRL covers only the keyCompromise and cACompromise reasons.
/// </param>
/// <param name="OnlyAttributeCerts">
/// The onlyContainsAttributeCerts flag: the CRL covers only attribute certificates.
/// </param>
public sealed record TestCrlScope(string[]? Uris = null, bool OnlyUserCerts = false, bool OnlyCaCerts = false, bool OnlySomeReasons = false,
    bool OnlyAttributeCerts = false);

/// <summary>An in-memory revocation transport that routes OCSP POSTs and CRL GETs by URL, and records them.</summary>
public sealed class FakeRevocationTransport : IRevocationTransport
{
    private readonly object _gate = new();

    /// <summary>
    /// Gets the OCSP handlers by responder URL; each takes the DER request and returns the DER response.
    /// </summary>
    public Dictionary<string, Func<byte[], byte[]>> Ocsp { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Gets the CRLs to serve, by URL.</summary>
    public Dictionary<string, byte[]> Crls { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Gets the requests made, in order, as <c>POST</c> or <c>GET</c> followed by the URL.</summary>
    public List<string> Requests { get; } = [];

    /// <summary>Routes OCSP requests for <paramref name="url"/> to <paramref name="responder"/>.</summary>
    /// <param name="url">The responder URL.</param>
    /// <param name="responder">The responder that answers.</param>
    /// <returns>This transport, so calls can be chained.</returns>
    public FakeRevocationTransport AddResponder(string url, OcspTestResponder responder)
    {
        Ocsp[Key(url)] = responder.Respond;
        return this;
    }

    /// <summary>Serves <paramref name="crl"/> at <paramref name="url"/>.</summary>
    /// <param name="url">The CRL URL.</param>
    /// <param name="crl">The CRL, DER or PEM.</param>
    /// <returns>This transport, so calls can be chained.</returns>
    public FakeRevocationTransport AddCrl(string url, byte[] crl)
    {
        Crls[Key(url)] = crl;
        return this;
    }

    /// <summary>
    /// Records the request and answers it with the handler for <paramref name="responder"/>. A URL without a handler
    /// fails with an <see cref="HttpRequestException"/>, as an unknown host would.
    /// </summary>
    /// <param name="responder">The responder URL.</param>
    /// <param name="request">The DER OCSP request.</param>
    /// <param name="cancellationToken">Not used.</param>
    /// <returns>The DER OCSP response.</returns>
    public Task<byte[]> PostOcspAsync(Uri responder, byte[] request, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            Requests.Add("POST " + responder.AbsoluteUri);
        }

        return Ocsp.TryGetValue(responder.AbsoluteUri, out var handler)
            ? Task.FromResult(handler(request))
            : Task.FromException<byte[]>(new HttpRequestException($"No such host is known. ({responder.Host}:{responder.Port})"));
    }

    /// <summary>
    /// Records the request and returns the CRL at <paramref name="location"/>. A URL without a CRL fails with an
    /// <see cref="HttpRequestException"/>, as a 404 would.
    /// </summary>
    /// <param name="location">The CRL URL.</param>
    /// <param name="cancellationToken">Not used.</param>
    /// <returns>The CRL.</returns>
    public Task<byte[]> GetCrlAsync(Uri location, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            Requests.Add("GET " + location.AbsoluteUri);
        }

        return Crls.TryGetValue(location.AbsoluteUri, out var data)
            ? Task.FromResult(data)
            : Task.FromException<byte[]>(new HttpRequestException("HTTP 404 Not Found"));
    }

    /// <summary>Normalizes a URL the way <see cref="Uri.AbsoluteUri"/> does, so lookups match.</summary>
    private static string Key(string url) => new Uri(url).AbsoluteUri;
}

/// <summary>
/// A PKI with revocation pointers, created once: root → issuing CA (with the root's CRL and OCSP URLs) → leaves whose
/// OCSP responder and CRL are served by a <see cref="FakeRevocationTransport"/>.
/// </summary>
public sealed class RevocationPki
{
    /// <summary>The URL of the root's CRL, which covers the issuing CA.</summary>
    public const string RootCrlUrl = "http://crl.test.invalid/root.crl";
    /// <summary>The URL of the root's OCSP responder, which answers for the issuing CA.</summary>
    public const string RootOcspUrl = "http://ocsp.test.invalid/root";
    /// <summary>The URL of the issuing CA's CRL, which covers the leaves.</summary>
    public const string IssuingCrlUrl = "http://crl.test.invalid/issuing.crl";
    /// <summary>The URL of the issuing CA's delta CRL, in <see cref="CrlOnlyLeaf"/>.</summary>
    public const string IssuingDeltaCrlUrl = "http://crl.test.invalid/issuing-delta.crl";
    /// <summary>The URL of the issuing CA's OCSP responder, which answers for the leaves.</summary>
    public const string IssuingOcspUrl = "http://ocsp.test.invalid/issuing";

    private static readonly Lazy<RevocationPki> LazyInstance = new(() => new RevocationPki());

    /// <summary>
    /// Initializes a new instance of the <see cref="RevocationPki"/> class, creating its certificates.
    /// </summary>
    private RevocationPki()
    {
        Root = TestPki.Root("CertCheck Revocation Root CA");
        Intermediate = TestPki.Intermediate(Root, "CertCheck Revocation Issuing CA", ocspUrl: RootOcspUrl, crlUrl: RootCrlUrl);
        Leaf = TestPki.Leaf(Intermediate, "good.example.test", ocspUrl: IssuingOcspUrl, crlUrl: IssuingCrlUrl);
        RevokedLeaf = TestPki.Leaf(Intermediate, "revoked.example.test", ocspUrl: IssuingOcspUrl, crlUrl: IssuingCrlUrl);
        CrlOnlyLeaf = TestPki.Leaf(Intermediate, "crl-only.example.test", crlUrl: IssuingCrlUrl, deltaCrlUrl: IssuingDeltaCrlUrl);
        NoInfoLeaf = TestPki.Leaf(Intermediate, "no-info.example.test");
    }

    /// <summary>Gets the shared PKI, created on first use.</summary>
    public static RevocationPki Instance => LazyInstance.Value;

    /// <summary>Gets the self-signed root CA.</summary>
    public TestCert Root { get; }
    /// <summary>Gets the issuing CA, with the root's OCSP and CRL URLs.</summary>
    public TestCert Intermediate { get; }
    /// <summary>Gets the certificate for good.example.test, with OCSP and CRL URLs.</summary>
    public TestCert Leaf { get; }
    /// <summary>Gets the certificate for revoked.example.test, with OCSP and CRL URLs.</summary>
    public TestCert RevokedLeaf { get; }
    /// <summary>Gets the certificate for crl-only.example.test, with CRL and delta CRL URLs but no OCSP URL.</summary>
    public TestCert CrlOnlyLeaf { get; }
    /// <summary>Gets the certificate for no-info.example.test, without OCSP or CRL URLs.</summary>
    public TestCert NoInfoLeaf { get; }

    /// <summary>Creates a trust store holding only <see cref="Root"/>.</summary>
    /// <returns>A new trust store.</returns>
    public InMemoryTrustStore TrustStore() => new([Root.ToOssl()], "Revocation test trust store");

    /// <summary>
    /// Creates a transport where <see cref="Leaf"/> and the intermediate are good and <see cref="RevokedLeaf"/> is
    /// revoked for key compromise, over both OCSP and CRL.
    /// </summary>
    /// <param name="issuingResponder">The issuing CA's OCSP responder, which answers for the leaves.</param>
    /// <param name="rootResponder">The root's OCSP responder, which answers for the intermediate.</param>
    /// <returns>The transport.</returns>
    public FakeRevocationTransport HealthyTransport(out OcspTestResponder issuingResponder, out OcspTestResponder rootResponder)
    {
        issuingResponder = new OcspTestResponder(Intermediate)
            .Set(Leaf, TestCertStatus.Good)
            .Set(RevokedLeaf, TestCertStatus.Revoked, DateTimeOffset.UtcNow.AddDays(-2), X509RevocationReason.KeyCompromise);
        rootResponder = new OcspTestResponder(Root).Set(Intermediate, TestCertStatus.Good);
        return new FakeRevocationTransport()
            .AddResponder(IssuingOcspUrl, issuingResponder)
            .AddResponder(RootOcspUrl, rootResponder)
            .AddCrl(IssuingCrlUrl, TestCrl.Build(Intermediate, [(RevokedLeaf, X509RevocationReason.KeyCompromise)]))
            .AddCrl(RootCrlUrl, TestCrl.Build(Root, []));
    }
}

/// <summary>A tiny HTTP/1.1 server on 127.0.0.1 for testing the real HTTP revocation transport.</summary>
public sealed class MiniHttpServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Func<RecordedRequest, (int Status, string ContentType, byte[] Body)> _handler;

    /// <summary>
    /// Initializes a new instance of the <see cref="MiniHttpServer"/> class, listening on a free port.
    /// </summary>
    /// <param name="handler">Returns the status code, content type and body to answer each request with.</param>
    public MiniHttpServer(Func<RecordedRequest, (int Status, string ContentType, byte[] Body)> handler)
    {
        _handler = handler;
        _listener.Start();
        ServerThread.Start("MiniHttpServer accept", AcceptLoop);
    }

    /// <summary>Gets the server's base URL, e.g. <c>http://127.0.0.1:50123</c>.</summary>
    public string BaseUrl => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    /// <summary>Gets the requests received, in order; the server locks the list while it adds to it.</summary>
    public List<RecordedRequest> Requests { get; } = [];

    /// <summary>
    /// Accepts connections until the server stops (<see cref="Dispose"/> stops the listener, which ends the wait),
    /// serving each on its own thread (see <see cref="ServerThread"/>).
    /// </summary>
    private void AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = _listener.AcceptSocket();
            }
            catch (Exception)
            {
                return;
            }

            ServerThread.Start("MiniHttpServer connection", () => Serve(socket));
        }
    }

    /// <summary>
    /// Reads one request (the head and a Content-Length body), records it, and writes the handler's response.
    /// </summary>
    private void Serve(Socket socket)
    {
        using (socket)
        using (var stream = new NetworkStream(socket))
        {
            try
            {
                var header = new List<byte>();
                while (header.Count < 4 || !header.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray()))
                {
                    var b = stream.ReadByte();
                    if (b < 0)
                    {
                        return;
                    }

                    header.Add((byte)b);
                }

                var lines = Encoding.ASCII.GetString(header.ToArray()).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                var requestLine = lines[0].Split(' ');
                var headers = lines.Skip(1).Select(l => l.Split(':', 2)).ToDictionary(p => p[0].Trim(), p => p[1].Trim(), StringComparer.OrdinalIgnoreCase);
                var body = new byte[headers.TryGetValue("Content-Length", out var length) ? int.Parse(length, CultureInfo.InvariantCulture) : 0];
                stream.ReadExactly(body);
                var request = new RecordedRequest(requestLine[0], requestLine[1], headers, body);
                lock (Requests)
                {
                    Requests.Add(request);
                }

                var (status, contentType, content) = _handler(request);
                var head = $"HTTP/1.1 {status} {(status == 200 ? "OK" : "Error")}\r\nContent-Type: {contentType}\r\nContent-Length: {content.Length}\r\nConnection: close\r\n\r\n";
                stream.Write(Encoding.ASCII.GetBytes(head));
                stream.Write(content);
            }
            catch (Exception)
            {
                // The client went away.
            }
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}

/// <summary>A request received by a <see cref="MiniHttpServer"/>.</summary>
/// <param name="Method">The request method.</param>
/// <param name="Path">The request target.</param>
/// <param name="Headers">The headers, by case-insensitive name.</param>
/// <param name="Body">The body.</param>
public sealed record RecordedRequest(string Method, string Path, IReadOnlyDictionary<string, string> Headers, byte[] Body);
