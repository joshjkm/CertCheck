using System.Runtime.InteropServices;

namespace CertCheck.Core.Interop;

/// <summary>P/Invoke declarations for OpenSSL libssl (3.0+ / 4.x).</summary>
internal static unsafe partial class LibSsl
{
    /// <summary>Logical library name that <see cref="NativeLibraryResolver"/> maps to the libssl it loaded.</summary>
    private const string Lib = NativeLibraryResolver.SslLibraryName;

    /// <summary><see cref="SSL_get_error"/> result: the operation succeeded.</summary>
    internal const int SSL_ERROR_NONE = 0;
    /// <summary>
    /// <see cref="SSL_get_error"/> result: a protocol or library error; the details are on the error queue.
    /// </summary>
    internal const int SSL_ERROR_SSL = 1;
    /// <summary>
    /// <see cref="SSL_get_error"/> result: more data must arrive from the network before the call can continue.
    /// </summary>
    internal const int SSL_ERROR_WANT_READ = 2;
    /// <summary>
    /// <see cref="SSL_get_error"/> result: pending data must be sent to the network before the call can continue.
    /// </summary>
    internal const int SSL_ERROR_WANT_WRITE = 3;
    /// <summary><see cref="SSL_get_error"/> result: an I/O error or an unexpected end of the connection.</summary>
    internal const int SSL_ERROR_SYSCALL = 5;
    /// <summary>
    /// <see cref="SSL_get_error"/> result: the peer closed the TLS connection cleanly (close_notify).
    /// </summary>
    internal const int SSL_ERROR_ZERO_RETURN = 6;

    /// <summary>
    /// Verification mode that accepts any peer certificate, so the handshake completes and the chain can be analyzed
    /// separately.
    /// </summary>
    internal const int SSL_VERIFY_NONE = 0;

    /// <summary>
    /// <c>SSL_ctrl</c> command behind <c>SSL_set_tlsext_host_name</c>: sets the SNI host name (the string is copied).
    /// </summary>
    internal const int SSL_CTRL_SET_TLSEXT_HOSTNAME = 55;
    /// <summary>
    /// <c>SSL_ctrl</c> command behind <c>SSL_set_tlsext_status_type</c>: asks the server to staple an OCSP response.
    /// </summary>
    internal const int SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE = 65;
    /// <summary>
    /// <c>SSL_ctrl</c> command behind <c>SSL_get_tlsext_status_ocsp_resp</c>: returns the stapled OCSP response,
    /// borrowed from the connection.
    /// </summary>
    internal const int SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP = 70;
    /// <summary>
    /// <c>SSL_ctrl</c> command behind <c>SSL_set_tlsext_status_ocsp_resp</c> (server side): sets the OCSP response to
    /// staple. OpenSSL takes ownership of the buffer, which must come from <c>OPENSSL_malloc</c>.
    /// </summary>
    internal const int SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP = 71;
    /// <summary>
    /// <c>SSL_CTX_callback_ctrl</c> command behind <c>SSL_CTX_set_tlsext_status_cb</c>: sets the OCSP status callback.
    /// </summary>
    internal const int SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB = 63;
    /// <summary>
    /// <c>SSL_CTX_ctrl</c> command behind <c>SSL_CTX_set_tlsext_status_arg</c>: sets the argument passed to the OCSP
    /// status callback.
    /// </summary>
    internal const int SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG = 64;
    /// <summary>OCSP status callback result (server side): send the stapled response.</summary>
    internal const int SSL_TLSEXT_ERR_OK = 0;
    /// <summary>OCSP status callback result (server side): don't staple a response.</summary>
    internal const int SSL_TLSEXT_ERR_NOACK = 3;
    /// <summary>
    /// <c>SSL_CTX_ctrl</c> command behind <c>SSL_CTX_add0_chain_cert</c> and <c>SSL_CTX_add1_chain_cert</c>: adds an
    /// intermediate certificate to send. With a <c>larg</c> of 1 the context takes its own reference.
    /// </summary>
    internal const int SSL_CTRL_CHAIN_CERT = 89;
    /// <summary>
    /// <c>SSL_CTX_ctrl</c> command behind <c>SSL_CTX_set_min_proto_version</c>; 0 means the lowest supported version.
    /// </summary>
    internal const int SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
    /// <summary>
    /// <c>SSL_CTX_ctrl</c> command behind <c>SSL_CTX_set_max_proto_version</c>; 0 means the highest supported version.
    /// </summary>
    internal const int SSL_CTRL_SET_MAX_PROTO_VERSION = 124;
    /// <summary>SNI name type for a DNS host name.</summary>
    internal const int TLSEXT_NAMETYPE_host_name = 0;
    /// <summary>Certificate status request type for OCSP.</summary>
    internal const int TLSEXT_STATUSTYPE_ocsp = 1;

    /// <summary>Protocol version number of TLS 1.0.</summary>
    internal const int TLS1_VERSION = 0x0301;
    /// <summary>Protocol version number of TLS 1.1.</summary>
    internal const int TLS1_1_VERSION = 0x0302;
    /// <summary>Protocol version number of TLS 1.2.</summary>
    internal const int TLS1_2_VERSION = 0x0303;
    /// <summary>Protocol version number of TLS 1.3.</summary>
    internal const int TLS1_3_VERSION = 0x0304;

    /// <summary>
    /// Option that allows connecting to servers without RFC 5746 secure renegotiation support, which OpenSSL 3 refuses
    /// by default.
    /// </summary>
    internal const ulong SSL_OP_LEGACY_SERVER_CONNECT = 1UL << 2;
    /// <summary>
    /// Option that treats a connection closed without close_notify as a clean end of data instead of an error.
    /// </summary>
    internal const ulong SSL_OP_IGNORE_UNEXPECTED_EOF = 1UL << 7;

    /// <summary>Returns the version-flexible TLS client method.</summary>
    /// <returns>A static method table; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint TLS_client_method();
    /// <summary>Returns the version-flexible TLS server method.</summary>
    /// <returns>A static method table; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint TLS_server_method();
    /// <summary>Creates a TLS context, which holds the settings shared by its connections.</summary>
    /// <param name="method">The method, e.g. from <see cref="TLS_client_method"/>.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial SslCtxHandle SSL_CTX_new(nint method);
    /// <summary>
    /// Releases one reference to a TLS context, freeing it with the last one; each connection holds one.
    /// </summary>
    /// <param name="ctx">The context; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void SSL_CTX_free(nint ctx);
    /// <summary>
    /// Performs a control operation on a TLS context; most <c>SSL_CTX_set_*</c> macros expand to this.
    /// </summary>
    /// <param name="ctx">The context.</param>
    /// <param name="cmd">The command, e.g. <see cref="SSL_CTRL_SET_MIN_PROTO_VERSION"/>.</param>
    /// <param name="larg">The command's integer argument.</param>
    /// <param name="parg">The command's pointer argument.</param>
    /// <returns>A command-specific result, typically 1 on success.</returns>
    [LibraryImport(Lib)] internal static partial CLong SSL_CTX_ctrl(SslCtxHandle ctx, int cmd, CLong larg, nint parg);
    /// <summary>Adds option bits to a TLS context.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="options">The options, e.g. <see cref="SSL_OP_LEGACY_SERVER_CONNECT"/>.</param>
    /// <returns>The context's options after the change.</returns>
    [LibraryImport(Lib)] internal static partial ulong SSL_CTX_set_options(SslCtxHandle ctx, ulong options);
    /// <summary>Sets how the peer certificate is verified during the handshake.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="mode"><see cref="SSL_VERIFY_NONE"/> or other <c>SSL_VERIFY_*</c> bits.</param>
    /// <param name="callback">The verification callback; zero for none.</param>
    [LibraryImport(Lib)] internal static partial void SSL_CTX_set_verify(SslCtxHandle ctx, int mode, nint callback);
    /// <summary>
    /// Sets the cipher suites a context offers for TLS 1.2 and earlier, in OpenSSL cipher-string syntax, e.g.
    /// "ALL:@SECLEVEL=0".
    /// </summary>
    /// <param name="ctx">The context.</param>
    /// <param name="ciphers">The cipher string.</param>
    /// <returns>1 when at least one cipher was selected, 0 otherwise.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int SSL_CTX_set_cipher_list(SslCtxHandle ctx, string ciphers);
    /// <summary>
    /// Sets the security level of a context; 0 permits weak keys, ciphers and protocol versions, so old servers can
    /// still be tested.
    /// </summary>
    /// <param name="ctx">The context.</param>
    /// <param name="level">The security level, 0 to 5.</param>
    [LibraryImport(Lib)] internal static partial void SSL_CTX_set_security_level(SslCtxHandle ctx, int level);
    /// <summary>Sets the certificate a context presents; the context takes its own reference.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="x">The certificate.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int SSL_CTX_use_certificate(SslCtxHandle ctx, X509Handle x);
    /// <summary>Sets the private key for the context's certificate; the context takes its own reference.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="key">The private key.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int SSL_CTX_use_PrivateKey(SslCtxHandle ctx, EvpPkeyHandle key);

    /// <summary>
    /// Creates a TLS connection from a context; the connection takes its own reference to the context.
    /// </summary>
    /// <param name="ctx">The context.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial SslHandle SSL_new(SslCtxHandle ctx);
    /// <summary>Frees a TLS connection, including the BIOs set with <see cref="SSL_set_bio"/>.</summary>
    /// <param name="ssl">The connection; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void SSL_free(nint ssl);
    /// <summary>
    /// Sets the BIOs a connection reads network data from and writes network data to. The connection takes ownership of
    /// both, so the caller must not free them.
    /// </summary>
    /// <param name="ssl">The connection.</param>
    /// <param name="readBio">The BIO the connection reads received network data from.</param>
    /// <param name="writeBio">The BIO the connection writes network data to be sent into.</param>
    [LibraryImport(Lib)] internal static partial void SSL_set_bio(SslHandle ssl, nint readBio, nint writeBio);
    /// <summary>Puts a connection in client mode.</summary>
    /// <param name="ssl">The connection.</param>
    [LibraryImport(Lib)] internal static partial void SSL_set_connect_state(SslHandle ssl);
    /// <summary>Puts a connection in server mode.</summary>
    /// <param name="ssl">The connection.</param>
    [LibraryImport(Lib)] internal static partial void SSL_set_accept_state(SslHandle ssl);
    /// <summary>
    /// Performs or continues the TLS handshake; with memory BIOs it returns whenever network I/O is needed.
    /// </summary>
    /// <param name="ssl">The connection.</param>
    /// <returns>
    /// 1 when the handshake has completed; otherwise 0 or negative, and <see cref="SSL_get_error"/> says why.
    /// </returns>
    [LibraryImport(Lib)] internal static partial int SSL_do_handshake(SslHandle ssl);
    /// <summary>Classifies the result of an I/O call on a connection.</summary>
    /// <param name="ssl">The connection.</param>
    /// <param name="result">The return value of that call.</param>
    /// <returns>An <c>SSL_ERROR_*</c> code, e.g. <see cref="SSL_ERROR_WANT_READ"/>.</returns>
    [LibraryImport(Lib)] internal static partial int SSL_get_error(SslHandle ssl, int result);
    /// <summary>
    /// Performs a control operation on a connection; most <c>SSL_set_*</c> and <c>SSL_get_*</c> macros expand to this.
    /// </summary>
    /// <param name="ssl">The connection.</param>
    /// <param name="cmd">The command, e.g. <see cref="SSL_CTRL_SET_TLSEXT_HOSTNAME"/>.</param>
    /// <param name="larg">The command's integer argument.</param>
    /// <param name="parg">The command's pointer argument.</param>
    /// <returns>A command-specific result.</returns>
    [LibraryImport(Lib)] internal static partial CLong SSL_ctrl(SslHandle ssl, int cmd, CLong larg, nint parg);

    // Server-side OCSP stapling, used by the test TLS server.
    /// <summary>
    /// Sets a callback on a TLS context; the <c>SSL_CTX_set_tlsext_status_cb</c> macro expands to this.
    /// </summary>
    /// <param name="ctx">The context.</param>
    /// <param name="cmd">The command, e.g. <see cref="SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB"/>.</param>
    /// <param name="callback">The function pointer of the callback.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial CLong SSL_CTX_callback_ctrl(SslCtxHandle ctx, int cmd, nint callback);
    /// <summary>
    /// <see cref="SSL_ctrl"/> for a raw <c>SSL*</c>, as a callback receives it; the
    /// <c>SSL_set_tlsext_status_ocsp_resp</c> macro expands to this.
    /// </summary>
    /// <param name="ssl">The connection.</param>
    /// <param name="cmd">The command, e.g. <see cref="SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP"/>.</param>
    /// <param name="larg">The command's integer argument.</param>
    /// <param name="parg">The command's pointer argument.</param>
    /// <returns>A command-specific result.</returns>
    [LibraryImport(Lib, EntryPoint = "SSL_ctrl")] internal static partial CLong SSL_ctrl_raw(nint ssl, int cmd, CLong larg, nint parg);
    /// <summary>Returns the certificate chain the peer sent.</summary>
    /// <param name="ssl">The connection.</param>
    /// <returns>
    /// A <c>STACK_OF(X509)*</c> borrowed from the connection, or zero. On the client side it starts with the peer's own
    /// certificate.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint SSL_get_peer_cert_chain(SslHandle ssl);
    /// <summary>Returns the negotiated protocol version as text, e.g. "TLSv1.3".</summary>
    /// <param name="ssl">The connection.</param>
    /// <returns>A static string owned by OpenSSL.</returns>
    [LibraryImport(Lib)] internal static partial nint SSL_get_version(SslHandle ssl);
    /// <summary>Returns the negotiated cipher suite.</summary>
    /// <param name="ssl">The connection.</param>
    /// <returns>An <c>SSL_CIPHER*</c> owned by OpenSSL, or zero before the handshake.</returns>
    [LibraryImport(Lib)] internal static partial nint SSL_get_current_cipher(SslHandle ssl);
    /// <summary>
    /// Returns the OpenSSL name of a cipher suite, e.g. "ECDHE-RSA-AES128-GCM-SHA256" or "TLS_AES_128_GCM_SHA256".
    /// </summary>
    /// <param name="cipher">The <c>SSL_CIPHER*</c>.</param>
    /// <returns>A static string owned by OpenSSL.</returns>
    [LibraryImport(Lib)] internal static partial nint SSL_CIPHER_get_name(nint cipher);
    /// <summary>Sends a close_notify alert to start closing the TLS connection.</summary>
    /// <param name="ssl">The connection.</param>
    /// <returns>
    /// 0 when close_notify was sent but the peer's hasn't arrived yet, 1 when the shutdown is complete, negative on
    /// error.
    /// </returns>
    [LibraryImport(Lib)] internal static partial int SSL_shutdown(SslHandle ssl);

    // Application data (HTTP requests over TLS).
    /// <summary>Reads decrypted application data from a connection.</summary>
    /// <param name="ssl">The connection.</param>
    /// <param name="buffer">The buffer that receives the data.</param>
    /// <param name="length">The size of <paramref name="buffer"/> in bytes.</param>
    /// <returns>The number of bytes read; otherwise 0 or negative, and <see cref="SSL_get_error"/> says why.</returns>
    [LibraryImport(Lib)] internal static partial int SSL_read(SslHandle ssl, byte* buffer, int length);
    /// <summary>Encrypts and writes application data to a connection.</summary>
    /// <param name="ssl">The connection.</param>
    /// <param name="buffer">The data.</param>
    /// <param name="length">The number of bytes to write.</param>
    /// <returns>
    /// The number of bytes written; otherwise 0 or negative, and <see cref="SSL_get_error"/> says why.
    /// </returns>
    [LibraryImport(Lib)] internal static partial int SSL_write(SslHandle ssl, byte* buffer, int length);
}
