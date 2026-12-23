using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace CertCheck.Core.Interop;

/// <summary>Shared helpers built on top of the raw libcrypto bindings.</summary>
internal static unsafe class OsslNative
{
    /// <summary>Hashes data with an OpenSSL digest.</summary>
    /// <param name="data">The data to hash.</param>
    /// <param name="md">The digest, e.g. from <see cref="LibCrypto.EVP_sha256"/>.</param>
    /// <returns>The digest bytes.</returns>
    /// <exception cref="OpenSslException">The digest could not be computed.</exception>
    internal static byte[] Digest(ReadOnlySpan<byte> data, nint md)
    {
        Span<byte> output = stackalloc byte[64];
        uint length = 0;
        fixed (byte* input = data)
        fixed (byte* o = output)
        {
            if (LibCrypto.EVP_Digest(input, (nuint)data.Length, o, &length, md, 0) != 1)
            {
                throw OpenSslException.FromErrorQueue("Digest failed");
            }
        }

        return output[..(int)length].ToArray();
    }

    /// <summary>Returns the MD5 of the ASCII bytes of <paramref name="text"/> as lower-case hex.</summary>
    /// <param name="text">The text to hash.</param>
    /// <returns>The hex digest, or null when MD5 is unavailable.</returns>
    internal static string? TryMd5Hex(string text)
    {
        try
        {
            var md5 = LibCrypto.EVP_md5();
            if (md5 == 0)
            {
                return null;
            }

            return Convert.ToHexStringLower(Digest(Encoding.ASCII.GetBytes(text), md5));
        }
        catch (OpenSslException)
        {
            // MD5 may be unavailable (e.g. FIPS provider only). It is informational, so ignore.
            return null;
        }
    }

    /// <summary>Formats bytes as colon-separated upper-case hex, e.g. "AB:CD:01".</summary>
    /// <param name="data">The bytes.</param>
    /// <returns>The hex text; empty for no bytes.</returns>
    internal static string ColonHex(ReadOnlySpan<byte> data) =>
        data.IsEmpty ? string.Empty : string.Join(":", data.ToArray().Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));

    /// <summary>Copies the raw bytes of an ASN.1 string.</summary>
    /// <param name="asn1String">The <c>ASN1_STRING*</c>; zero is allowed.</param>
    /// <returns>The bytes; empty for a zero pointer or an empty string.</returns>
    internal static byte[] Asn1StringBytes(nint asn1String)
    {
        if (asn1String == 0)
        {
            return [];
        }

        var length = LibCrypto.ASN1_STRING_length(asn1String);
        var data = LibCrypto.ASN1_STRING_get0_data(asn1String);
        if (length <= 0 || data == 0)
        {
            return [];
        }

        return new ReadOnlySpan<byte>((void*)data, length).ToArray();
    }

    /// <summary>Converts an ASN.1 string of any type (e.g. a BMPString) to text.</summary>
    /// <param name="asn1String">The <c>ASN1_STRING*</c>.</param>
    /// <returns>The text, or an empty string when it cannot be converted.</returns>
    internal static string Asn1StringToUtf8(nint asn1String)
    {
        nint output = 0;
        var length = LibCrypto.ASN1_STRING_to_UTF8(&output, asn1String);
        if (length < 0 || output == 0)
        {
            LibCrypto.ERR_clear_error();
            return string.Empty;
        }

        try
        {
            return Encoding.UTF8.GetString(new ReadOnlySpan<byte>((void*)output, length));
        }
        finally
        {
            MemoryBio.OpenSslFree(output);
        }
    }

    /// <summary>Converts an ASN.1 time to UTC; a leap second (60) is clamped to 59.</summary>
    /// <param name="asn1Time">The <c>ASN1_TIME*</c>; zero is allowed.</param>
    /// <returns>
    /// The time, or <see cref="DateTimeOffset.MinValue"/> when it is zero, unreadable or out of range.
    /// </returns>
    internal static DateTimeOffset Asn1TimeToDateTime(nint asn1Time)
    {
        // struct tm starts with int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year; the rest is platform specific,
        // and 128 bytes leaves room for any layout.
        var tm = stackalloc byte[128];
        new Span<byte>(tm, 128).Clear();
        if (asn1Time == 0 || LibCrypto.ASN1_TIME_to_tm(asn1Time, tm) != 1)
        {
            LibCrypto.ERR_clear_error();
            return DateTimeOffset.MinValue;
        }

        var fields = (int*)tm;
        try
        {
            return new DateTimeOffset(fields[5] + 1900, fields[4] + 1, fields[3], fields[2], fields[1],
                Math.Min(fields[0], 59), TimeSpan.Zero);
        }
        catch (ArgumentOutOfRangeException)
        {
            return DateTimeOffset.MinValue;
        }
    }

    /// <summary>Formats a BIGNUM as upper-case hex, freeing the string OpenSSL allocates for it.</summary>
    /// <param name="bn">The BIGNUM.</param>
    /// <returns>The hex text, with a leading '-' when negative; empty on failure.</returns>
    internal static string BignumToHex(nint bn)
    {
        var hex = LibCrypto.BN_bn2hex(bn);
        try
        {
            return MemoryBio.PtrToString(hex) ?? string.Empty;
        }
        finally
        {
            MemoryBio.OpenSslFree(hex);
        }
    }

    /// <summary>
    /// Returns the short name of an ASN.1 object (e.g. "CN"), or its dotted OID when OpenSSL has no name for it.
    /// </summary>
    /// <param name="asn1Object">The <c>ASN1_OBJECT*</c>.</param>
    /// <returns>The short name or OID, or "?" when neither is available.</returns>
    internal static string ObjectShortName(nint asn1Object)
    {
        var nid = LibCrypto.OBJ_obj2nid(asn1Object);
        if (nid != 0)
        {
            var sn = MemoryBio.PtrToString(LibCrypto.OBJ_nid2sn(nid));
            if (!string.IsNullOrEmpty(sn))
            {
                return sn;
            }
        }

        var buffer = stackalloc byte[128];
        var written = LibCrypto.OBJ_obj2txt(buffer, 128, asn1Object, 1);
        return written > 0 ? Marshal.PtrToStringUTF8((nint)buffer) ?? "?" : "?";
    }

    /// <summary>Returns the long name of a NID, e.g. "sha256WithRSAEncryption".</summary>
    /// <param name="nid">The NID.</param>
    /// <returns>The long name; "unknown" for NID 0, and "nid N" when OpenSSL has no name for it.</returns>
    internal static string NidLongName(int nid) =>
        nid == 0 ? "unknown" : MemoryBio.PtrToString(LibCrypto.OBJ_nid2ln(nid)) ?? $"nid {nid}";

    /// <summary>Reads the attribute/value pairs of an X509_NAME in order.</summary>
    /// <param name="name">The <c>X509_NAME*</c>; zero is allowed.</param>
    /// <returns>The pairs, keyed by short name, e.g. ("CN", "www.example.com"); empty for a zero pointer.</returns>
    internal static List<KeyValuePair<string, string>> NameParts(nint name)
    {
        var parts = new List<KeyValuePair<string, string>>();
        if (name == 0)
        {
            return parts;
        }

        var count = LibCrypto.X509_NAME_entry_count(name);
        for (var i = 0; i < count; i++)
        {
            var entry = LibCrypto.X509_NAME_get_entry(name, i);
            if (entry == 0)
            {
                continue;
            }

            var key = ObjectShortName(LibCrypto.X509_NAME_ENTRY_get_object(entry));
            var value = Asn1StringToUtf8(LibCrypto.X509_NAME_ENTRY_get_data(entry));
            parts.Add(new KeyValuePair<string, string>(key, value));
        }

        return parts;
    }

    /// <summary>
    /// Formats an X509_NAME on one line in OpenSSL's format, e.g. "C = US, O = Example, CN = www.example.com", with
    /// UTF-8 values left readable.
    /// </summary>
    /// <param name="name">The <c>X509_NAME*</c>; zero is allowed.</param>
    /// <returns>The formatted name; empty for a zero pointer or when it cannot be printed.</returns>
    internal static string NameToString(nint name) =>
        name == 0
            ? string.Empty
            : MemoryBio.Capture(bio => LibCrypto.X509_NAME_print_ex(bio, name, 0, new CULong((nuint)LibCrypto.XN_FLAG_ONELINE_UTF8))).Trim();

    /// <summary>DER-encodes the SubjectPublicKeyInfo of a key.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The DER bytes.</returns>
    /// <exception cref="OpenSslException">The key could not be encoded.</exception>
    internal static byte[] PublicKeyDer(EvpPkeyHandle key)
    {
        var length = LibCrypto.i2d_PUBKEY(key, null);
        if (length <= 0)
        {
            throw OpenSslException.FromErrorQueue("Unable to encode public key");
        }

        var buffer = new byte[length];
        fixed (byte* p = buffer)
        {
            var cursor = p;
            LibCrypto.i2d_PUBKEY(key, &cursor);
        }

        return buffer;
    }
}
