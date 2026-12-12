using System.Text;

namespace CertCheck.Core.Interop;

/// <summary>Helpers around OpenSSL memory BIOs.</summary>
internal static unsafe class MemoryBio
{
    /// <summary>Creates an empty memory BIO.</summary>
    /// <returns>An owning handle to the BIO.</returns>
    /// <exception cref="OpenSslException">The BIO could not be allocated.</exception>
    internal static BioHandle Create()
    {
        var bio = LibCrypto.BIO_new(LibCrypto.BIO_s_mem());
        if (bio.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to allocate memory BIO");
        }

        return bio;
    }

    /// <summary>Creates a memory BIO containing a copy of <paramref name="data"/>.</summary>
    /// <param name="data">The bytes to copy into the BIO.</param>
    /// <returns>An owning handle to the BIO.</returns>
    /// <exception cref="OpenSslException">The BIO could not be allocated or written.</exception>
    internal static BioHandle FromBytes(ReadOnlySpan<byte> data)
    {
        var bio = Create();
        if (!data.IsEmpty)
        {
            fixed (byte* p = data)
            {
                if (LibCrypto.BIO_write(bio, p, data.Length) != data.Length)
                {
                    bio.Dispose();
                    throw OpenSslException.FromErrorQueue("Unable to write to memory BIO");
                }
            }
        }

        return bio;
    }

    /// <summary>Creates a memory BIO containing the UTF-8 encoding of <paramref name="text"/>.</summary>
    /// <param name="text">The text to copy into the BIO.</param>
    /// <returns>An owning handle to the BIO.</returns>
    /// <exception cref="OpenSslException">The BIO could not be allocated or written.</exception>
    internal static BioHandle FromString(string text) => FromBytes(Encoding.UTF8.GetBytes(text));

    /// <summary>Reads all pending bytes from a BIO.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <returns>The bytes read; empty when nothing is pending.</returns>
    internal static byte[] ReadAll(BioHandle bio)
    {
        var pending = (int)LibCrypto.BIO_ctrl_pending(bio);
        if (pending <= 0)
        {
            return [];
        }

        var buffer = new byte[pending];
        fixed (byte* p = buffer)
        {
            var read = LibCrypto.BIO_read(bio, p, pending);
            return read == pending ? buffer : buffer[..Math.Max(read, 0)];
        }
    }

    /// <summary>Reads all pending bytes from a BIO as UTF-8 text.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <returns>The text read; empty when nothing is pending.</returns>
    internal static string ReadAllText(BioHandle bio) => Encoding.UTF8.GetString(ReadAll(bio));

    /// <summary>Runs a "print to BIO" style OpenSSL call and returns the produced text.</summary>
    /// <param name="print">
    /// The call, given a new memory BIO; returns OpenSSL's result, where 0 or less means failure.
    /// </param>
    /// <returns>The printed text, or an empty string when the call failed (its errors are cleared).</returns>
    internal static string Capture(Func<BioHandle, int> print)
    {
        using var bio = Create();
        var result = print(bio);
        if (result <= 0)
        {
            LibCrypto.ERR_clear_error();
            return string.Empty;
        }

        return ReadAllText(bio);
    }

    /// <summary>Reads a NUL-terminated UTF-8 string owned by OpenSSL, without freeing it.</summary>
    /// <param name="value">The string pointer.</param>
    /// <returns>The string, or null when <paramref name="value"/> is zero.</returns>
    internal static string? PtrToString(nint value) =>
        value == 0 ? null : System.Runtime.InteropServices.Marshal.PtrToStringUTF8(value);

    /// <summary>Frees memory allocated by OpenSSL (the OPENSSL_free macro).</summary>
    /// <param name="pointer">The memory to free; zero is ignored.</param>
    internal static void OpenSslFree(nint pointer)
    {
        if (pointer != 0)
        {
            LibCrypto.CRYPTO_free(pointer, 0, 0);
        }
    }
}
