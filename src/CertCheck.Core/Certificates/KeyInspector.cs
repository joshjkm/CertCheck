using CertCheck.Core.Interop;

namespace CertCheck.Core.Certificates;

/// <summary>Reads the algorithm, size and fingerprint details of an OpenSSL key.</summary>
internal static unsafe class KeyInspector
{
    /// <summary>OpenSSL key type id of RSA (<c>EVP_PKEY_RSA</c>).</summary>
    private const int EVP_PKEY_RSA = 6;
    /// <summary>OpenSSL key type id of RSA-PSS (<c>EVP_PKEY_RSA_PSS</c>).</summary>
    private const int EVP_PKEY_RSA_PSS = 912;
    /// <summary>OpenSSL key type id of EC (<c>EVP_PKEY_EC</c>).</summary>
    private const int EVP_PKEY_EC = 408;

    /// <summary>
    /// Describes a public or private key: algorithm, size, EC curve, RSA modulus and the SHA-256 of its
    /// SubjectPublicKeyInfo.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <returns>The key details.</returns>
    /// <exception cref="OpenSslException">The public key could not be encoded or hashed.</exception>
    internal static KeyDetails Describe(EvpPkeyHandle key)
    {
        var baseId = LibCrypto.EVP_PKEY_get_base_id(key);
        var algorithm = MemoryBio.PtrToString(LibCrypto.EVP_PKEY_get0_type_name(key)) ?? baseId switch
        {
            EVP_PKEY_RSA => "RSA",
            EVP_PKEY_EC => "EC",
            _ => $"Key type {baseId}",
        };

        if (algorithm.Equals("rsaEncryption", StringComparison.OrdinalIgnoreCase))
        {
            algorithm = "RSA";
        }

        var bits = LibCrypto.EVP_PKEY_get_bits(key);
        string? curve = null;
        string? modulus = null;
        string? modulusMd5 = null;

        if (baseId is EVP_PKEY_RSA or EVP_PKEY_RSA_PSS || algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase))
        {
            nint bn = 0;
            if (LibCrypto.EVP_PKEY_get_bn_param(key, "n", &bn) == 1 && bn != 0)
            {
                try
                {
                    modulus = OsslNative.BignumToHex(bn);
                    modulusMd5 = OsslNative.TryMd5Hex($"Modulus={modulus}\n");
                }
                finally
                {
                    LibCrypto.BN_free(bn);
                }
            }
        }
        else if (baseId == EVP_PKEY_EC || algorithm == "EC")
        {
            curve = FriendlyCurveName(ReadUtf8Param(key, "group"));
        }

        LibCrypto.ERR_clear_error();
        var spkiHash = Convert.ToHexStringLower(OsslNative.Digest(OsslNative.PublicKeyDer(key), LibCrypto.EVP_sha256()));
        return new KeyDetails(algorithm, bits, curve, modulus, modulusMd5, spkiHash);
    }

    /// <summary>
    /// Reads a UTF-8 string parameter of a key, e.g. "group" for the EC curve name; null when the key has no such
    /// parameter.
    /// </summary>
    private static string? ReadUtf8Param(EvpPkeyHandle key, string name)
    {
        var buffer = stackalloc byte[80];
        nuint length = 0;
        if (LibCrypto.EVP_PKEY_get_utf8_string_param(key, name, buffer, 80, &length) != 1)
        {
            LibCrypto.ERR_clear_error();
            return null;
        }

        return System.Text.Encoding.UTF8.GetString(buffer, (int)length);
    }

    /// <summary>Maps an OpenSSL curve name to its NIST name, e.g. prime256v1 to P-256.</summary>
    /// <param name="group">The OpenSSL curve (group) name, or null.</param>
    /// <returns>The NIST name; other names unchanged; null for null.</returns>
    internal static string? FriendlyCurveName(string? group) => group switch
    {
        null => null,
        "prime256v1" or "secp256r1" => "P-256",
        "secp384r1" => "P-384",
        "secp521r1" => "P-521",
        _ => group,
    };
}
