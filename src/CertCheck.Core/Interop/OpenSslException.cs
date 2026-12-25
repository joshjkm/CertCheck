using System.Runtime.InteropServices;
using System.Text;

namespace CertCheck.Core.Interop;

/// <summary>An error raised by OpenSSL, including the drained thread-local OpenSSL error queue.</summary>
public sealed class OpenSslException : Exception
{
    /// <summary>Initializes a new instance with a description and the OpenSSL errors that explain it.</summary>
    /// <param name="message">The high-level description of what failed.</param>
    /// <param name="openSslErrors">The error strings drained from the OpenSSL error queue, or null for none.</param>
    public OpenSslException(string message, IReadOnlyList<string>? openSslErrors = null)
        : base(BuildMessage(message, openSslErrors))
    {
        Summary = message;
        OpenSslErrors = openSslErrors ?? [];
    }

    /// <summary>Gets the high-level description, without OpenSSL's error queue details.</summary>
    public string Summary { get; }

    /// <summary>Gets the raw error strings from the OpenSSL error queue, most recent last.</summary>
    public IReadOnlyList<string> OpenSslErrors { get; }

    /// <summary>Gets a value indicating whether the OpenSSL errors indicate a wrong or missing passphrase.</summary>
    public bool IsLikelyBadPassword => OpenSslErrors.Any(e =>
        e.Contains("bad decrypt", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("wrong password", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("mac verify failure", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("bad password read", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("interrupted or cancelled", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Gets a value indicating whether the OpenSSL errors say that the data is encrypted with a cipher OpenSSL doesn't
    /// have, or has only in its legacy provider (e.g. DES or RC2). "DECODER routines::unsupported" is not one of them: a
    /// wrong passphrase can cause it. Check this before <see cref="IsLikelyBadPassword"/>, which can also be true: for a
    /// traditional key, OpenSSL adds "bad decrypt" when it doesn't have the cipher.
    /// </summary>
    public bool IsUnsupportedCipher => OpenSslErrors.Any(e =>
        e.Contains("digital envelope routines::unsupported", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("unknown cipher", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("unsupported cipher", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("unknown pbe algorithm", StringComparison.OrdinalIgnoreCase) ||
        e.Contains("unsupported encryption", StringComparison.OrdinalIgnoreCase));

    /// <summary>Creates an exception for a failed OpenSSL call, draining this thread's error queue into it.</summary>
    /// <param name="message">The high-level description of what failed.</param>
    /// <returns>The exception, for the caller to throw.</returns>
    internal static OpenSslException FromErrorQueue(string message) => new(message, DrainErrors());

    /// <summary>Removes and returns all pending errors on this thread's OpenSSL error queue.</summary>
    /// <returns>The error strings, oldest first; at most 32.</returns>
    internal static unsafe List<string> DrainErrors()
    {
        var errors = new List<string>();
        Span<byte> buffer = stackalloc byte[512];
        for (var i = 0; i < 32; i++)
        {
            var code = LibCrypto.ERR_get_error();
            if (code.Value == 0)
            {
                break;
            }

            fixed (byte* p = buffer)
            {
                LibCrypto.ERR_error_string_n(code, p, (nuint)buffer.Length);
                errors.Add(Marshal.PtrToStringUTF8((nint)p) ?? $"error 0x{code.Value:X}");
            }
        }

        return errors;
    }

    /// <summary>
    /// Builds the exception message: the description, then the simplified OpenSSL errors in parentheses.
    /// </summary>
    private static string BuildMessage(string message, IReadOnlyList<string>? errors)
    {
        if (errors is null || errors.Count == 0)
        {
            return message;
        }

        var builder = new StringBuilder(message);
        builder.Append(" (OpenSSL: ");
        builder.Append(string.Join("; ", errors.Select(Simplify)));
        builder.Append(')');
        return builder.ToString();
    }

    /// <summary>Turns "error:1E08010C:DECODER routines::unsupported" into "DECODER routines: unsupported".</summary>
    /// <param name="error">An error string from the OpenSSL error queue.</param>
    /// <returns>The shortened text, or <paramref name="error"/> unchanged when it is not in OpenSSL's format.</returns>
    internal static string Simplify(string error)
    {
        var parts = error.Split(':');
        if (parts.Length >= 5 && parts[0] == "error")
        {
            var tail = string.Join(":", parts.Skip(4)).Trim(':', ' ');
            var library = parts[2];
            return string.IsNullOrEmpty(tail) ? library : $"{library}: {tail}";
        }

        return error;
    }
}
