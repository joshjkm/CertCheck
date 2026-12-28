using System.Buffers.Binary;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>The outcome of checking one RRSIG against an RRset.</summary>
public enum SignatureState
{
    /// <summary>The signature verifies with a key of the signer and is within its validity period.</summary>
    Valid,

    /// <summary>
    /// The signature doesn't verify with the key it names: the data or the key differ from what was signed.
    /// </summary>
    BadSignature,

    /// <summary>The signature's validity period has ended.</summary>
    Expired,

    /// <summary>The signature's validity period hasn't started (often because a clock is wrong somewhere).</summary>
    NotYetValid,

    /// <summary>No DNSKEY of the signer has the key tag and algorithm the signature names.</summary>
    KeyNotFound,

    /// <summary>The algorithm isn't one validators support.</summary>
    UnsupportedAlgorithm,

    /// <summary>The RRSIG doesn't fit the RRset (owner, type, signer or label count).</summary>
    Mismatch,
}

/// <summary>
/// Checks RRSIG records (RFC 4035 §5.3) over the canonical form of an RRset (RFC 4034 §3.1.8.1 and §6).
/// </summary>
public static class RrsigCheck
{
    /// <summary>
    /// Checks <paramref name="rrsig"/> against <paramref name="rrset"/> with the signer's <paramref name="dnskeys"/>.
    /// The time window is checked first; a signature outside it is reported as such even when it would verify. A key
    /// with the REVOKE flag only verifies signatures over the DNSKEY set.
    /// </summary>
    /// <param name="rrsig">The RRSIG record.</param>
    /// <param name="rrset">The RRset the signature should cover.</param>
    /// <param name="dnskeys">The signer's DNSKEY records to try.</param>
    /// <param name="now">The time to check the validity period at.</param>
    /// <param name="key">
    /// The key that verified the signature, when the result is <see cref="SignatureState.Valid"/>.
    /// </param>
    /// <returns>The outcome of the check.</returns>
    public static SignatureState Check(WireRecord rrsig, IReadOnlyList<WireRecord> rrset, IReadOnlyList<WireRecord> dnskeys, DateTimeOffset now,
        out WireRecord? key) => Check(rrsig, rrset, dnskeys, now, DnssecCrypto.Verify, out key);

    /// <summary>
    /// Checks a signature as the public overload does, with <paramref name="verifier"/> for the cryptography.
    /// </summary>
    internal static SignatureState Check(WireRecord rrsig, IReadOnlyList<WireRecord> rrset, IReadOnlyList<WireRecord> dnskeys, DateTimeOffset now,
        SignatureVerifier verifier, out WireRecord? key)
    {
        key = null;
        if (rrset.Count == 0 || rrsig.Type != RrType.RRSIG)
        {
            return SignatureState.Mismatch;
        }

        RrsigData sig;
        try
        {
            sig = rrsig.AsRrsig();
        }
        catch (FormatException)
        {
            return SignatureState.Mismatch;
        }

        var owner = rrset[0].Owner;
        var ownerLabels = owner.LabelCount - (owner.IsWildcard ? 1 : 0);
        if (sig.TypeCovered != rrset[0].Type || rrsig.Owner != owner || !owner.IsAtOrBelow(sig.Signer) || sig.Labels > ownerLabels ||
            rrset.Any(r => r.Owner != owner || r.Type != rrset[0].Type || r.Class != rrset[0].Class))
        {
            return SignatureState.Mismatch;
        }

        var nowSerial = SerialTime.FromDate(now);
        if (SerialTime.IsAfter(nowSerial, sig.Expiration))
        {
            return SignatureState.Expired;
        }

        if (SerialTime.IsAfter(sig.Inception, nowSerial))
        {
            return SignatureState.NotYetValid;
        }

        // A revoked key (RFC 5011 §2.1) is used for nothing but its signature over the DNSKEY set that announces the
        // revocation.
        var candidates = dnskeys
            .Where(k => k.Type == RrType.DNSKEY && k.Owner == sig.Signer)
            .Select(k => (Record: k, Data: TryKey(k)))
            .Where(k => k.Data is { Protocol: 3, IsZoneKey: true } data && data.KeyTag == sig.KeyTag && data.Algorithm == sig.Algorithm &&
                        (!data.IsRevoked || sig.TypeCovered == RrType.DNSKEY))
            .ToList();
        if (candidates.Count == 0)
        {
            return DnssecCrypto.IsSupportedAlgorithm(sig.Algorithm) ? SignatureState.KeyNotFound : SignatureState.UnsupportedAlgorithm;
        }

        var data = SignedData(sig, rrset);
        var unsupported = 0;
        foreach (var candidate in candidates)
        {
            switch (verifier(sig.Algorithm, candidate.Data!.PublicKey, data, sig.Signature))
            {
                case VerifyResult.Valid:
                    key = candidate.Record;
                    return SignatureState.Valid;
                case VerifyResult.Unsupported:
                    unsupported++;
                    break;
            }
        }

        return unsupported == candidates.Count ? SignatureState.UnsupportedAlgorithm : SignatureState.BadSignature;
    }

    /// <summary>
    /// Builds the data an RRSIG signs: its RDATA without the signature, then the RRset in canonical form and order,
    /// each record with the original TTL and the owner rebuilt as a wildcard when the signature came from one (RFC 4035
    /// §5.3.2).
    /// </summary>
    /// <param name="sig">The parsed RRSIG.</param>
    /// <param name="rrset">The RRset it covers.</param>
    /// <returns>The signed data.</returns>
    public static byte[] SignedData(RrsigData sig, IReadOnlyList<WireRecord> rrset)
    {
        var owner = rrset[0].Owner;
        var ownerLabels = owner.LabelCount - (owner.IsWildcard ? 1 : 0);
        var signedOwner = sig.Labels < ownerLabels ? owner.Ancestor(sig.Labels).Prepend("*") : owner;
        var ownerWire = signedOwner.ToCanonicalWire();

        var records = rrset.Select(r => r.CanonicalRdata())
            .Distinct(ByteArrayComparer.Instance)
            .Order(ByteArrayComparer.Instance)
            .ToList();
        var output = new List<byte>(sig.SignedPrefix.Length + records.Sum(r => ownerWire.Length + 10 + r.Length));
        output.AddRange(sig.SignedPrefix);
        Span<byte> fixedPart = stackalloc byte[10];
        foreach (var rdata in records)
        {
            output.AddRange(ownerWire);
            BinaryPrimitives.WriteUInt16BigEndian(fixedPart, (ushort)rrset[0].Type);
            BinaryPrimitives.WriteUInt16BigEndian(fixedPart[2..], (ushort)rrset[0].Class);
            BinaryPrimitives.WriteUInt32BigEndian(fixedPart[4..], sig.OriginalTtl);
            BinaryPrimitives.WriteUInt16BigEndian(fixedPart[8..], (ushort)rdata.Length);
            output.AddRange(fixedPart.ToArray());
            output.AddRange(rdata);
        }

        return output.ToArray();
    }

    /// <summary>Parses DNSKEY data, returning null when it is malformed.</summary>
    private static DnsKeyData? TryKey(WireRecord record)
    {
        try
        {
            return record.AsDnsKey();
        }
        catch (FormatException)
        {
            return null;
        }
    }
}

/// <summary>Compares byte arrays as unsigned octet strings (canonical RR ordering, RFC 4034 §6.3).</summary>
internal sealed class ByteArrayComparer : IComparer<byte[]>, IEqualityComparer<byte[]>
{
    /// <summary>The shared instance.</summary>
    public static readonly ByteArrayComparer Instance = new();

    /// <inheritdoc />
    public int Compare(byte[]? x, byte[]? y) => x is null || y is null ? Comparer<object>.Default.Compare(x, y) : x.AsSpan().SequenceCompareTo(y);

    /// <inheritdoc />
    public bool Equals(byte[]? x, byte[]? y) => x is null ? y is null : y is not null && x.AsSpan().SequenceEqual(y);

    /// <inheritdoc />
    public int GetHashCode(byte[] obj)
    {
        var hash = new HashCode();
        hash.AddBytes(obj);
        return hash.ToHashCode();
    }
}
