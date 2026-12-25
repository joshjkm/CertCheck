using System.Text;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Certificates;

/// <summary>Key algorithms offered for new keys.</summary>
public enum KeyAlgorithm
{
    /// <summary>RSA with a 2048-bit modulus.</summary>
    Rsa2048,
    /// <summary>RSA with a 3072-bit modulus.</summary>
    Rsa3072,
    /// <summary>RSA with a 4096-bit modulus.</summary>
    Rsa4096,
    /// <summary>ECDSA on the NIST P-256 curve (prime256v1).</summary>
    EcdsaP256,
    /// <summary>ECDSA on the NIST P-384 curve (secp384r1).</summary>
    EcdsaP384,
}

/// <summary>Thrown when a private key is encrypted and no (or a wrong) passphrase was supplied.</summary>
/// <param name="message">The error message.</param>
/// <param name="passphraseWasSupplied">Whether a passphrase was supplied, so it was wrong rather than missing.</param>
public sealed class PassphraseRequiredException(string message, bool passphraseWasSupplied) : Exception(message)
{
    /// <summary>
    /// Gets a value indicating whether a passphrase was supplied, so it was wrong rather than missing.
    /// </summary>
    public bool PassphraseWasSupplied { get; } = passphraseWasSupplied;
}

/// <summary>A private key backed by an OpenSSL <c>EVP_PKEY*</c>.</summary>
public sealed class OsslPrivateKey : IDisposable
{
    private readonly EvpPkeyHandle _handle;
    private readonly Lazy<KeyDetails> _details;

    /// <summary>Initializes a new instance that owns <paramref name="handle"/>.</summary>
    /// <param name="handle">The key handle.</param>
    private OsslPrivateKey(EvpPkeyHandle handle)
    {
        _handle = handle;
        _details = new Lazy<KeyDetails>(() => KeyInspector.Describe(_handle));
    }

    /// <summary>Gets the native key handle, owned by this instance.</summary>
    internal EvpPkeyHandle Handle => _handle;

    /// <summary>Gets the key details, computed on first use.</summary>
    public KeyDetails Details => _details.Value;

    /// <summary>
    /// Reads a PEM private key (PKCS#8, encrypted PKCS#8, or traditional RSA/EC, optionally encrypted).
    /// </summary>
    /// <param name="pem">Text containing a PEM private key block.</param>
    /// <param name="passphrase">The passphrase of an encrypted key, or null.</param>
    /// <returns>The key, which the caller disposes.</returns>
    /// <exception cref="FormatException">
    /// The text contains no private key block, an OpenSSH format key, or a key encrypted with an unsupported cipher.
    /// </exception>
    /// <exception cref="PassphraseRequiredException">
    /// The key is encrypted and the passphrase is missing or wrong.
    /// </exception>
    /// <exception cref="OpenSslException">The key could not be read.</exception>
    public static unsafe OsslPrivateKey FromPem(string pem, string? passphrase = null)
    {
        OpenSsl.EnsureAvailable();
        var block = PemParser.Parse(pem).FirstOrDefault(b => b.Kind is PemKind.PrivateKey or PemKind.EncryptedPrivateKey)
                    ?? throw new FormatException("No PEM private key block (-----BEGIN PRIVATE KEY-----) was found.");

        if (block.Label == "OPENSSH PRIVATE KEY")
        {
            throw new FormatException("OpenSSH format keys are not supported. Convert with: ssh-keygen -p -m PEM -f <keyfile>");
        }

        var encrypted = block.Kind == PemKind.EncryptedPrivateKey;
        if (encrypted && string.IsNullOrEmpty(passphrase))
        {
            throw new PassphraseRequiredException("The private key is encrypted. Enter its passphrase to unlock it.", false);
        }

        LibCrypto.ERR_clear_error();
        using var bio = MemoryBio.FromString(block.Pem);

        // Always pass a passphrase buffer (possibly empty) so OpenSSL never falls back to prompting on a console.
        var passBytes = Encoding.UTF8.GetBytes((passphrase ?? string.Empty) + "\0");
        EvpPkeyHandle handle;
        fixed (byte* pass = passBytes)
        {
            handle = LibCrypto.PEM_read_bio_PrivateKey(bio, 0, 0, pass);
        }

        if (handle.IsInvalid)
        {
            var errors = OpenSslException.DrainErrors();
            var exception = new OpenSslException("The private key could not be read", errors);
            if (encrypted && exception.IsUnsupportedCipher)
            {
                throw new FormatException("The private key is encrypted with a cipher that is not supported, e.g. an old one such as DES or RC2; " +
                                          "its passphrase was not checked. Convert the key with: openssl pkcs8 -topk8 -v2 aes-256-cbc -provider legacy " +
                                          "-provider default -in <keyfile> -out <newkeyfile>");
            }

            if (encrypted || exception.IsLikelyBadPassword)
            {
                throw new PassphraseRequiredException(
                    encrypted ? "The passphrase for the private key is incorrect." : "The private key is encrypted. Enter its passphrase.",
                    !string.IsNullOrEmpty(passphrase));
            }

            throw exception;
        }

        return new OsslPrivateKey(handle);
    }

    /// <summary>Generates a new key pair using OpenSSL.</summary>
    /// <param name="algorithm">The algorithm and size of the key.</param>
    /// <returns>The key, which the caller disposes.</returns>
    /// <exception cref="OpenSslException">Key generation failed.</exception>
    public static unsafe OsslPrivateKey Generate(KeyAlgorithm algorithm)
    {
        OpenSsl.EnsureAvailable();
        LibCrypto.ERR_clear_error();
        var isRsa = algorithm is KeyAlgorithm.Rsa2048 or KeyAlgorithm.Rsa3072 or KeyAlgorithm.Rsa4096;
        using var ctx = LibCrypto.EVP_PKEY_CTX_new_from_name(0, isRsa ? "RSA" : "EC", 0);
        if (ctx.IsInvalid || LibCrypto.EVP_PKEY_keygen_init(ctx) != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to initialize key generation");
        }

        var configured = algorithm switch
        {
            KeyAlgorithm.Rsa2048 => LibCrypto.EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048),
            KeyAlgorithm.Rsa3072 => LibCrypto.EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072),
            KeyAlgorithm.Rsa4096 => LibCrypto.EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096),
            KeyAlgorithm.EcdsaP256 => LibCrypto.EVP_PKEY_CTX_set_group_name(ctx, "prime256v1"),
            KeyAlgorithm.EcdsaP384 => LibCrypto.EVP_PKEY_CTX_set_group_name(ctx, "secp384r1"),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
        };

        if (configured != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to configure key generation");
        }

        nint key = 0;
        if (LibCrypto.EVP_PKEY_generate(ctx, &key) != 1 || key == 0)
        {
            throw OpenSslException.FromErrorQueue("Key generation failed");
        }

        return new OsslPrivateKey(new EvpPkeyHandle(key, ownsHandle: true));
    }

    /// <summary>Checks that the private and public halves of the key are mathematically consistent.</summary>
    /// <returns>True if consistent, false if corrupt, null if the check is not supported for this key type.</returns>
    public bool? CheckConsistency()
    {
        LibCrypto.ERR_clear_error();
        using var ctx = LibCrypto.EVP_PKEY_CTX_new_from_pkey(0, _handle, 0);
        if (ctx.IsInvalid)
        {
            LibCrypto.ERR_clear_error();
            return null;
        }

        var result = LibCrypto.EVP_PKEY_pairwise_check(ctx);
        LibCrypto.ERR_clear_error();
        return result switch
        {
            1 => true,
            -2 => null,
            _ => false,
        };
    }

    /// <summary>Writes the key as PKCS#8 PEM, encrypted with AES-256-CBC when a passphrase is given.</summary>
    /// <param name="passphrase">The passphrase, or null or empty for an unencrypted key.</param>
    /// <returns>The PEM text, with LF line endings.</returns>
    /// <exception cref="OpenSslException">The key could not be written.</exception>
    public unsafe string ToPem(string? passphrase = null)
    {
        LibCrypto.ERR_clear_error();
        using var bio = MemoryBio.Create();
        int result;
        if (string.IsNullOrEmpty(passphrase))
        {
            result = LibCrypto.PEM_write_bio_PrivateKey(bio, _handle, 0, 0, 0, 0, 0);
        }
        else
        {
            var bytes = Encoding.UTF8.GetBytes(passphrase);
            fixed (byte* p = bytes)
            {
                result = LibCrypto.PEM_write_bio_PKCS8PrivateKey(bio, _handle, LibCrypto.EVP_aes_256_cbc(), p, bytes.Length, 0, 0);
            }
        }

        if (result != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to write private key");
        }

        return MemoryBio.ReadAllText(bio).Replace("\r\n", "\n");
    }

    /// <summary>Frees the native key.</summary>
    public void Dispose() => _handle.Dispose();
}
