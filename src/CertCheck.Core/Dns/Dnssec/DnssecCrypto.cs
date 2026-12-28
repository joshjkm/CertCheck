using System.Globalization;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>The outcome of checking one signature.</summary>
public enum VerifyResult
{
    /// <summary>The signature verifies with the key.</summary>
    Valid,

    /// <summary>The signature doesn't match the data and key, or the key or signature is malformed.</summary>
    Invalid,

    /// <summary>The algorithm isn't one that CertCheck (or this OpenSSL) can verify.</summary>
    Unsupported,
}

/// <summary>Verifies one signature, as <see cref="DnssecCrypto.Verify"/> does.</summary>
/// <param name="algorithm">The DNSSEC algorithm number.</param>
/// <param name="publicKey">The public key field of the DNSKEY.</param>
/// <param name="data">The signed data.</param>
/// <param name="signature">The signature field of the RRSIG.</param>
/// <returns>Whether the signature verifies.</returns>
internal delegate VerifyResult SignatureVerifier(int algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

/// <summary>
/// DNSSEC cryptography through OpenSSL: signature verification for the algorithms in use (RFC 8624), DS digests, key
/// tags (RFC 4034 Appendix B) and NSEC3 hashes (RFC 5155 §5).
/// </summary>
public static unsafe class DnssecCrypto
{
    /// <summary>
    /// Returns whether CertCheck validates signatures made with a signing algorithm (RSA/SHA-1 is validated but flagged
    /// as deprecated).
    /// </summary>
    /// <param name="algorithm">The DNSSEC algorithm number.</param>
    /// <returns>True for algorithms 5, 7, 8, 10, 13, 14, 15 and 16.</returns>
    public static bool IsSupportedAlgorithm(int algorithm) => algorithm is 5 or 7 or 8 or 10 or 13 or 14 or 15 or 16;

    /// <summary>Returns whether CertCheck validates DS records with a digest type.</summary>
    /// <param name="digestType">The DS digest type.</param>
    /// <returns>True for SHA-1 (1), SHA-256 (2) and SHA-384 (4).</returns>
    public static bool IsSupportedDigest(int digestType) => digestType is 1 or 2 or 4;

    /// <summary>
    /// Returns whether an algorithm is one of the deprecated SHA-1 based ones (RFC 8624 §3.1), which some validators no
    /// longer accept.
    /// </summary>
    /// <param name="algorithm">The DNSSEC algorithm number.</param>
    /// <returns>True for RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7).</returns>
    public static bool IsSha1Algorithm(int algorithm) => algorithm is 5 or 7;

    /// <summary>
    /// Returns the mnemonic of a DNSSEC algorithm, e.g. "ECDSAP256SHA256", or "algorithm n" for an unknown one.
    /// </summary>
    /// <param name="algorithm">The DNSSEC algorithm number.</param>
    /// <returns>The display name.</returns>
    public static string AlgorithmName(int algorithm) => algorithm switch
    {
        1 => "RSAMD5",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        _ => $"algorithm {algorithm.ToString(CultureInfo.InvariantCulture)}",
    };

    /// <summary>Returns the name of a DS digest type, e.g. "SHA-256", or "digest type n" for an unknown one.</summary>
    /// <param name="digestType">The DS digest type.</param>
    /// <returns>The display name.</returns>
    public static string DigestName(int digestType) => digestType switch
    {
        1 => "SHA-1",
        2 => "SHA-256",
        3 => "GOST R 34.11-94",
        4 => "SHA-384",
        _ => $"digest type {digestType.ToString(CultureInfo.InvariantCulture)}",
    };

    /// <summary>Computes the key tag of a DNSKEY from its record data (RFC 4034 Appendix B).</summary>
    /// <param name="dnskeyRdata">The DNSKEY record data.</param>
    /// <returns>The 16-bit key tag.</returns>
    public static int KeyTag(ReadOnlySpan<byte> dnskeyRdata)
    {
        if (dnskeyRdata.Length >= 4 && dnskeyRdata[3] == 1)
        {
            // RSA/MD5 (Appendix B.1): the most significant 16 of the least significant 24 bits of the modulus.
            return dnskeyRdata.Length >= 7 ? (dnskeyRdata[^3] << 8) | dnskeyRdata[^2] : 0;
        }

        long accumulator = 0;
        for (var i = 0; i < dnskeyRdata.Length; i++)
        {
            accumulator += (i & 1) != 0 ? dnskeyRdata[i] : dnskeyRdata[i] << 8;
        }

        accumulator += (accumulator >> 16) & 0xFFFF;
        return (int)(accumulator & 0xFFFF);
    }

    /// <summary>
    /// Computes the DS digest of a DNSKEY (RFC 4034 §5.1.4): the digest of the owner name in canonical form followed by
    /// the DNSKEY RDATA.
    /// </summary>
    /// <param name="digestType">The DS digest type.</param>
    /// <param name="owner">The owner name of the DNSKEY.</param>
    /// <param name="dnskeyRdata">The DNSKEY record data.</param>
    /// <returns>The digest, or null for an unsupported digest type.</returns>
    public static byte[]? DsDigest(int digestType, DnsName owner, ReadOnlySpan<byte> dnskeyRdata)
    {
        var data = new byte[owner.WireLength + dnskeyRdata.Length];
        owner.ToCanonicalWire().CopyTo(data, 0);
        dnskeyRdata.CopyTo(data.AsSpan(owner.WireLength));
        return Hash(digestType, data);
    }

    /// <summary>Hashes data with the algorithm of a DS digest type: SHA-1 (1), SHA-256 (2) or SHA-384 (4).</summary>
    /// <param name="digestType">The DS digest type.</param>
    /// <param name="data">The data to hash.</param>
    /// <returns>The hash, or null for another digest type.</returns>
    public static byte[]? Hash(int digestType, ReadOnlySpan<byte> data)
    {
        OpenSsl.EnsureAvailable();
        var md = digestType switch
        {
            1 => LibCrypto.EVP_sha1(),
            2 => LibCrypto.EVP_sha256(),
            4 => LibCrypto.EVP_sha384(),
            _ => 0,
        };
        return md == 0 ? null : OsslNative.Digest(data, md);
    }

    /// <summary>
    /// Computes the NSEC3 hash of a name (RFC 5155 §5): SHA-1 of the canonical name and the salt, then of the hash and
    /// the salt once more for each extra iteration.
    /// </summary>
    /// <param name="name">The name to hash.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="iterations">The number of extra iterations.</param>
    /// <returns>The 20-byte hash.</returns>
    public static byte[] Nsec3Hash(DnsName name, ReadOnlySpan<byte> salt, int iterations)
    {
        OpenSsl.EnsureAvailable();
        var sha1 = LibCrypto.EVP_sha1();
        var buffer = new byte[Math.Max(name.WireLength, 20) + salt.Length];
        var owner = name.ToCanonicalWire();
        owner.CopyTo(buffer, 0);
        salt.CopyTo(buffer.AsSpan(owner.Length));
        var hash = OsslNative.Digest(buffer.AsSpan(0, owner.Length + salt.Length), sha1);
        for (var i = 0; i < iterations; i++)
        {
            hash.CopyTo(buffer, 0);
            salt.CopyTo(buffer.AsSpan(hash.Length));
            hash = OsslNative.Digest(buffer.AsSpan(0, hash.Length + salt.Length), sha1);
        }

        return hash;
    }

    /// <summary>Returns the key size in bits: the RSA modulus length, or the curve size for ECDSA and EdDSA.</summary>
    /// <param name="algorithm">The DNSSEC algorithm number.</param>
    /// <param name="publicKey">The public key field of the DNSKEY.</param>
    /// <returns>The size in bits, or 0 when the key is malformed or the algorithm unknown.</returns>
    public static int KeyBits(int algorithm, ReadOnlySpan<byte> publicKey) => algorithm switch
    {
        5 or 7 or 8 or 10 => RsaParts(publicKey) is { } rsa ? BitLength(rsa.Modulus) : 0,
        13 => 256,
        14 => 384,
        15 => 256,
        16 => 456,
        _ => 0,
    };

    /// <summary>Verifies a DNSSEC signature over <paramref name="data"/> with a DNSKEY's public key.</summary>
    /// <param name="algorithm">The DNSSEC algorithm number.</param>
    /// <param name="publicKey">The public key field of the DNSKEY.</param>
    /// <param name="data">The signed data (see <see cref="RrsigCheck.SignedData"/>).</param>
    /// <param name="signature">The signature field of the RRSIG.</param>
    /// <returns>
    /// Whether the signature verifies; <see cref="VerifyResult.Unsupported"/> when the algorithm can't be checked here.
    /// </returns>
    public static VerifyResult Verify(int algorithm, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (!IsSupportedAlgorithm(algorithm))
        {
            return VerifyResult.Unsupported;
        }

        OpenSsl.EnsureAvailable();
        var spki = SubjectPublicKeyInfo(algorithm, publicKey);
        var signatureBytes = algorithm is 13 or 14 ? EcdsaSignature(signature, algorithm == 13 ? 32 : 48) : signature.ToArray();
        if (spki is null || signatureBytes is null)
        {
            return VerifyResult.Invalid;
        }

        var digest = algorithm switch
        {
            5 or 7 => "SHA1",
            8 or 13 => "SHA256",
            10 => "SHA512",
            14 => "SHA384",
            _ => null, // EdDSA hashes internally.
        };
        var context = LibCrypto.EVP_MD_CTX_new();
        try
        {
            fixed (byte* keyBytes = spki)
            {
                var cursor = keyBytes;
                using var key = LibCrypto.d2i_PUBKEY(0, &cursor, new CLong(spki.Length));
                if (key.IsInvalid || context == 0)
                {
                    return VerifyResult.Invalid;
                }

                if (LibCrypto.EVP_DigestVerifyInit_ex(context, 0, digest, 0, 0, key, 0) != 1)
                {
                    // For example, SHA-1 signatures disabled by this system's crypto policy.
                    return VerifyResult.Unsupported;
                }

                fixed (byte* sig = signatureBytes)
                fixed (byte* message = data)
                {
                    return LibCrypto.EVP_DigestVerify(context, sig, (nuint)signatureBytes.Length, message, (nuint)data.Length) == 1
                        ? VerifyResult.Valid
                        : VerifyResult.Invalid;
                }
            }
        }
        finally
        {
            if (context != 0)
            {
                LibCrypto.EVP_MD_CTX_free(context);
            }

            LibCrypto.ERR_clear_error();
        }
    }

    /// <summary>
    /// Converts a DNSKEY public key (in the RFC 3110, RFC 6605 or RFC 8080 format) to a DER SubjectPublicKeyInfo.
    /// </summary>
    /// <param name="algorithm">The DNSSEC algorithm number.</param>
    /// <param name="publicKey">The public key field of the DNSKEY.</param>
    /// <returns>The DER encoding, or null when the key is malformed or the algorithm unknown.</returns>
    internal static byte[]? SubjectPublicKeyInfo(int algorithm, ReadOnlySpan<byte> publicKey)
    {
        switch (algorithm)
        {
            case 5 or 7 or 8 or 10:
                if (RsaParts(publicKey) is not { } rsa)
                {
                    return null;
                }

                var rsaKey = Der.Sequence(Der.Integer(rsa.Modulus), Der.Integer(rsa.Exponent));
                return Der.Sequence(Der.Sequence(Der.Oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]), [0x05, 0x00]), Der.BitString(rsaKey));
            case 13 or 14:
                var size = algorithm == 13 ? 64 : 96;
                if (publicKey.Length != size)
                {
                    return null;
                }

                byte[] curve = algorithm == 13 ? [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] : [0x2B, 0x81, 0x04, 0x00, 0x22];
                return Der.Sequence(Der.Sequence(Der.Oid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]), Der.Oid(curve)),
                    Der.BitString([0x04, .. publicKey]));
            case 15 or 16:
                if (publicKey.Length != (algorithm == 15 ? 32 : 57))
                {
                    return null;
                }

                return Der.Sequence(Der.Sequence(Der.Oid([0x2B, 0x65, algorithm == 15 ? (byte)0x70 : (byte)0x71])), Der.BitString(publicKey.ToArray()));
            default:
                return null;
        }
    }

    /// <summary>
    /// Splits an RSA public key in the RFC 3110 format: the exponent length (one byte, or a zero byte then two bytes),
    /// the exponent, then the modulus. Returns null when the key is malformed.
    /// </summary>
    private static (byte[] Exponent, byte[] Modulus)? RsaParts(ReadOnlySpan<byte> key)
    {
        if (key.Length < 3)
        {
            return null;
        }

        var (length, start) = key[0] != 0 ? (key[0], 1) : ((key[1] << 8) | key[2], 3);
        if (length == 0 || start + length >= key.Length)
        {
            return null;
        }

        return (key.Slice(start, length).ToArray(), key[(start + length)..].ToArray());
    }

    /// <summary>
    /// Converts DNSSEC's r‖s ECDSA signature (RFC 6605 §4) to the DER form that OpenSSL expects; returns null when the
    /// length is wrong.
    /// </summary>
    private static byte[]? EcdsaSignature(ReadOnlySpan<byte> signature, int half) =>
        signature.Length == 2 * half ? Der.Sequence(Der.Integer(signature[..half].ToArray()), Der.Integer(signature[half..].ToArray())) : null;

    /// <summary>Returns the number of significant bits in an unsigned big-endian integer.</summary>
    private static int BitLength(byte[] value)
    {
        var start = 0;
        while (start < value.Length && value[start] == 0)
        {
            start++;
        }

        if (start == value.Length)
        {
            return 0;
        }

        var bits = (value.Length - start - 1) * 8;
        for (var top = value[start]; top != 0; top >>= 1)
        {
            bits++;
        }

        return bits;
    }

    /// <summary>The few DER encodings that the key and signature conversions need.</summary>
    private static class Der
    {
        /// <summary>Encodes a SEQUENCE of items that are already encoded.</summary>
        /// <param name="items">The encoded items, in order.</param>
        /// <returns>The DER encoding.</returns>
        public static byte[] Sequence(params byte[][] items) => Tlv(0x30, items.SelectMany(i => i).ToArray());

        /// <summary>Encodes an OBJECT IDENTIFIER from its encoded content.</summary>
        /// <param name="body">The encoded arcs.</param>
        /// <returns>The DER encoding.</returns>
        public static byte[] Oid(byte[] body) => Tlv(0x06, body);

        /// <summary>Encodes a BIT STRING with no unused bits.</summary>
        /// <param name="content">The bits, as bytes.</param>
        /// <returns>The DER encoding.</returns>
        public static byte[] BitString(byte[] content) => Tlv(0x03, [0x00, .. content]);

        /// <summary>Encodes a non-negative INTEGER from unsigned big-endian bytes.</summary>
        /// <param name="value">The value, unsigned big-endian; leading zeros are allowed.</param>
        /// <returns>The DER encoding.</returns>
        public static byte[] Integer(byte[] value)
        {
            var start = 0;
            while (start < value.Length - 1 && value[start] == 0)
            {
                start++;
            }

            var trimmed = value.Length == 0 ? [0] : value[start..];
            return Tlv(0x02, (trimmed[0] & 0x80) != 0 ? [0x00, .. trimmed] : trimmed);
        }

        /// <summary>Encodes a tag, the definite length of the content, and the content.</summary>
        private static byte[] Tlv(byte tag, byte[] content)
        {
            byte[] length = content.Length switch
            {
                < 0x80 => [(byte)content.Length],
                < 0x100 => [0x81, (byte)content.Length],
                < 0x10000 => [0x82, (byte)(content.Length >> 8), (byte)content.Length],
                _ => [0x83, (byte)(content.Length >> 16), (byte)(content.Length >> 8), (byte)content.Length],
            };
            return [tag, .. length, .. content];
        }
    }
}
