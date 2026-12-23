using System.Runtime.InteropServices;

namespace CertCheck.Core.Interop;

/// <summary>Base class for OpenSSL object handles. A zero pointer is invalid.</summary>
internal abstract class OsslHandle : SafeHandle
{
    /// <summary>
    /// Initializes a new, invalid, owning handle; the P/Invoke marshaller sets the pointer of a returned handle.
    /// </summary>
    protected OsslHandle()
        : base(0, ownsHandle: true)
    {
    }

    /// <summary>Initializes a new handle that wraps an existing pointer.</summary>
    /// <param name="existing">The OpenSSL object pointer.</param>
    /// <param name="ownsHandle">
    /// Whether disposing the handle frees the object; false for a pointer whose lifetime another object manages.
    /// </param>
    protected OsslHandle(nint existing, bool ownsHandle)
        : base(0, ownsHandle)
    {
        SetHandle(existing);
    }

    /// <inheritdoc />
    public override bool IsInvalid => handle == 0;
}

/// <summary>Handle to an OpenSSL <c>BIO*</c>, freed with <c>BIO_free</c>.</summary>
internal sealed class BioHandle : OsslHandle
{
    /// <summary>Initializes a new, invalid handle; used by the P/Invoke marshaller.</summary>
    public BioHandle()
    {
    }

    /// <summary>Initializes a new handle that wraps an existing <c>BIO*</c>.</summary>
    /// <param name="existing">The BIO.</param>
    /// <param name="ownsHandle">
    /// Whether disposing the handle frees the BIO; false when, e.g., a TLS connection owns it.
    /// </param>
    internal BioHandle(nint existing, bool ownsHandle)
        : base(existing, ownsHandle)
    {
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        _ = LibCrypto.BIO_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>X509*</c> (a reference-counted certificate), released with <c>X509_free</c>.
/// </summary>
internal sealed class X509Handle : OsslHandle
{
    /// <summary>Initializes a new, invalid handle; used by the P/Invoke marshaller.</summary>
    public X509Handle()
    {
    }

    /// <summary>Initializes a new handle that wraps an existing <c>X509*</c>.</summary>
    /// <param name="existing">The certificate.</param>
    /// <param name="ownsHandle">Whether disposing the handle releases a reference the caller has handed over.</param>
    internal X509Handle(nint existing, bool ownsHandle)
        : base(existing, ownsHandle)
    {
    }

    /// <summary>Takes an additional reference on a borrowed X509* and returns an owning handle.</summary>
    /// <param name="borrowed">A certificate pointer borrowed from another OpenSSL object.</param>
    /// <returns>
    /// A handle that owns the new reference, so the certificate outlives the object it was borrowed from.
    /// </returns>
    /// <exception cref="OpenSslException">
    /// <paramref name="borrowed"/> is zero or the reference could not be taken.
    /// </exception>
    internal static X509Handle UpRef(nint borrowed)
    {
        if (borrowed == 0 || LibCrypto.X509_up_ref(borrowed) != 1)
        {
            throw OpenSslException.FromErrorQueue("Unable to reference certificate");
        }

        return new X509Handle(borrowed, ownsHandle: true);
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.X509_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>EVP_PKEY*</c> (a reference-counted key), released with <c>EVP_PKEY_free</c>.
/// </summary>
internal sealed class EvpPkeyHandle : OsslHandle
{
    /// <summary>Initializes a new, invalid handle; used by the P/Invoke marshaller.</summary>
    public EvpPkeyHandle()
    {
    }

    /// <summary>Initializes a new handle that wraps an existing <c>EVP_PKEY*</c>.</summary>
    /// <param name="existing">The key.</param>
    /// <param name="ownsHandle">Whether disposing the handle releases a reference the caller has handed over.</param>
    internal EvpPkeyHandle(nint existing, bool ownsHandle)
        : base(existing, ownsHandle)
    {
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.EVP_PKEY_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>EVP_PKEY_CTX*</c> (a key operation context), freed with <c>EVP_PKEY_CTX_free</c>.
/// </summary>
internal sealed class EvpPkeyCtxHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.EVP_PKEY_CTX_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>X509_REQ*</c> (a certificate signing request), freed with <c>X509_REQ_free</c>.
/// </summary>
internal sealed class X509ReqHandle : OsslHandle
{
    /// <summary>Initializes a new, invalid handle; used by the P/Invoke marshaller.</summary>
    public X509ReqHandle()
    {
    }

    /// <summary>Initializes a new handle that wraps an existing <c>X509_REQ*</c>.</summary>
    /// <param name="existing">The request.</param>
    /// <param name="ownsHandle">Whether disposing the handle frees the request.</param>
    internal X509ReqHandle(nint existing, bool ownsHandle)
        : base(existing, ownsHandle)
    {
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.X509_REQ_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>X509_STORE*</c> (a set of trusted certificates), freed with <c>X509_STORE_free</c>.
/// </summary>
internal sealed class X509StoreHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.X509_STORE_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>X509_STORE_CTX*</c> (a chain verification context), freed with <c>X509_STORE_CTX_free</c>.
/// </summary>
internal sealed class X509StoreCtxHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.X509_STORE_CTX_free(handle);
        return true;
    }
}

/// <summary>Handle to an OpenSSL <c>PKCS12*</c> (a PFX structure), freed with <c>PKCS12_free</c>.</summary>
internal sealed class Pkcs12Handle : OsslHandle
{
    /// <summary>Initializes a new, invalid handle; used by the P/Invoke marshaller.</summary>
    public Pkcs12Handle()
    {
    }

    /// <summary>Initializes a new handle that wraps an existing <c>PKCS12*</c>.</summary>
    /// <param name="existing">The PKCS#12 structure.</param>
    /// <param name="ownsHandle">Whether disposing the handle frees the structure.</param>
    internal Pkcs12Handle(nint existing, bool ownsHandle)
        : base(existing, ownsHandle)
    {
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.PKCS12_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>OCSP_CERTID*</c>, freed with <c>OCSP_CERTID_free</c>. Once <c>OCSP_request_add0_id</c> has
/// given it to a request, the request owns it and the handle must be marked invalid.
/// </summary>
internal sealed class OcspCertIdHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.OCSP_CERTID_free(handle);
        return true;
    }
}

/// <summary>Handle to an OpenSSL <c>OCSP_REQUEST*</c>, freed with <c>OCSP_REQUEST_free</c>.</summary>
internal sealed class OcspRequestHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.OCSP_REQUEST_free(handle);
        return true;
    }
}

/// <summary>Handle to an OpenSSL <c>OCSP_RESPONSE*</c>, freed with <c>OCSP_RESPONSE_free</c>.</summary>
internal sealed class OcspResponseHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.OCSP_RESPONSE_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>OCSP_BASICRESP*</c> (an OCSP basic response), freed with <c>OCSP_BASICRESP_free</c>.
/// </summary>
internal sealed class OcspBasicResponseHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.OCSP_BASICRESP_free(handle);
        return true;
    }
}

/// <summary>Handle to an OpenSSL <c>X509_CRL*</c>, freed with <c>X509_CRL_free</c>.</summary>
internal sealed class X509CrlHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.X509_CRL_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>SSL_CTX*</c> (a TLS context), released with <c>SSL_CTX_free</c>; each connection created
/// from it holds its own reference.
/// </summary>
internal sealed class SslCtxHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibSsl.SSL_CTX_free(handle);
        return true;
    }
}

/// <summary>
/// Handle to an OpenSSL <c>SSL*</c> (a TLS connection), freed with <c>SSL_free</c>, which also frees its BIOs.
/// </summary>
internal sealed class SslHandle : OsslHandle
{
    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibSsl.SSL_free(handle);
        return true;
    }
}

/// <summary>
/// An OPENSSL_STACK that only holds borrowed element pointers. Disposing frees the stack container,
/// never the elements.
/// </summary>
internal sealed class BorrowedStack : OsslHandle
{
    /// <summary>Initializes a new, invalid handle; used by the P/Invoke marshaller.</summary>
    public BorrowedStack()
    {
    }

    /// <summary>Creates an empty stack.</summary>
    /// <returns>An owning handle to the stack.</returns>
    /// <exception cref="OpenSslException">The stack could not be allocated.</exception>
    internal static BorrowedStack Create()
    {
        var stack = LibCrypto.OPENSSL_sk_new_null();
        if (stack.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to allocate stack");
        }

        return stack;
    }

    /// <summary>
    /// Appends the pointer of <paramref name="element"/> without taking a reference, so the element must stay alive
    /// while the stack is in use.
    /// </summary>
    /// <param name="element">The handle whose pointer to append.</param>
    /// <exception cref="OpenSslException">The element could not be added.</exception>
    internal void Push(SafeHandle element)
    {
        if (LibCrypto.OPENSSL_sk_push(this, element.DangerousGetHandle()) <= 0)
        {
            throw OpenSslException.FromErrorQueue("Unable to add item to stack");
        }
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle()
    {
        LibCrypto.OPENSSL_sk_free(handle);
        return true;
    }
}
