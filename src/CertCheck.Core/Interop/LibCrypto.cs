using System.Runtime.InteropServices;

namespace CertCheck.Core.Interop;

/// <summary>
/// P/Invoke declarations for OpenSSL libcrypto (3.0+ API surface, also present in 4.x).
/// </summary>
/// <remarks>
/// Only non-deprecated, exported functions are bound (never macros), so the same binding works across versions. A
/// function that returns a SafeHandle subclass returns a new object or reference that the handle frees; a borrowed
/// pointer is only valid while the object it came from is alive and must not be freed.
/// </remarks>
internal static unsafe partial class LibCrypto
{
    /// <summary>
    /// Logical library name that <see cref="NativeLibraryResolver"/> maps to the libcrypto it loaded.
    /// </summary>
    private const string Lib = NativeLibraryResolver.CryptoLibraryName;

    // ---- Constants ----
    /// <summary><c>OpenSSL_version</c> selector for the version text, e.g. "OpenSSL 3.5.0 8 Apr 2025".</summary>
    internal const int OPENSSL_VERSION = 0;
    /// <summary><c>BIO_ctrl</c> command that resets a BIO; a memory BIO discards its data.</summary>
    internal const int BIO_CTRL_RESET = 1;
    /// <summary>
    /// <c>BIO_ctrl</c> command behind the <c>BIO_set_mem_eof_return</c> macro: the value a read from an empty memory
    /// BIO returns (-1 makes it report "retry" instead of end of file).
    /// </summary>
    internal const int BIO_C_SET_BUF_MEM_EOF_RETURN = 130;
    /// <summary>Value encoding for <c>X509_NAME_add_entry_by_txt</c>: the bytes are UTF-8.</summary>
    internal const int MBSTRING_UTF8 = 0x1000;

    /// <summary>NID of the commonName (CN) attribute.</summary>
    internal const int NID_commonName = 13;
    /// <summary>NID of the Key Usage extension.</summary>
    internal const int NID_key_usage = 83;
    /// <summary>NID of the Subject Alternative Name extension.</summary>
    internal const int NID_subject_alt_name = 85;
    /// <summary>NID of the Basic Constraints extension.</summary>
    internal const int NID_basic_constraints = 87;
    /// <summary>NID of the Certificate Policies extension.</summary>
    internal const int NID_certificate_policies = 89;
    /// <summary>NID of the Authority Key Identifier extension.</summary>
    internal const int NID_authority_key_identifier = 90;
    /// <summary>NID of the CRL Distribution Points extension.</summary>
    internal const int NID_crl_distribution_points = 103;
    /// <summary>NID of the Extended Key Usage extension.</summary>
    internal const int NID_ext_key_usage = 126;
    /// <summary>NID of the Authority Information Access extension.</summary>
    internal const int NID_info_access = 177;
    /// <summary>NID of the AES-256-CBC cipher, used for modern PKCS#12 encryption.</summary>
    internal const int NID_aes_256_cbc = 427;
    /// <summary>NID of pbeWithSHAAnd3-KeyTripleDES-CBC, the legacy PKCS#12 encryption.</summary>
    internal const int NID_pbe_WithSHA1And3_Key_TripleDES_CBC = 146;
    /// <summary>NID of the CRL Number extension.</summary>
    internal const int NID_crl_number = 88;
    /// <summary>NID of the Delta CRL Indicator extension.</summary>
    internal const int NID_delta_crl = 140;
    /// <summary>NID of the CRL entry Reason Code extension.</summary>
    internal const int NID_crl_reason = 141;
    /// <summary>NID of the Freshest CRL (delta CRL distribution points) extension.</summary>
    internal const int NID_freshest_crl = 857;
    /// <summary>NID of the Issuing Distribution Point CRL extension.</summary>
    internal const int NID_issuing_distribution_point = 770;

    /// <summary>Certificate verification result code for success.</summary>
    internal const int X509_V_OK = 0;
    /// <summary>Purpose for <c>X509_STORE_CTX_set_purpose</c>: a TLS server certificate.</summary>
    internal const int X509_PURPOSE_SSL_SERVER = 2;
    /// <summary>
    /// Verification flag that accepts a chain ending at any trusted certificate, not only a self-signed root.
    /// </summary>
    internal const ulong X509_V_FLAG_PARTIAL_CHAIN = 0x80000;

    /// <summary>
    /// Returned by <c>X509_get_key_usage</c> and <c>X509_get_extended_key_usage</c> when the certificate has no such
    /// extension, so its use is unrestricted.
    /// </summary>
    internal const uint UINT32_MAX = uint.MaxValue;
    /// <summary>Key usage bit for keyCertSign (the key may sign certificates).</summary>
    internal const uint KU_KEY_CERT_SIGN = 0x0004;
    /// <summary>Extended key usage bit for serverAuth (TLS server authentication).</summary>
    internal const uint XKU_SSL_SERVER = 0x1;

    /// <summary>
    /// <c>XN_FLAG_ONELINE</c> without <c>ASN1_STRFLGS_ESC_MSB</c>, so UTF-8 names print as readable text instead of
    /// escaped bytes.
    /// </summary>
    internal const ulong XN_FLAG_ONELINE_UTF8 = 0x82031B;

    // ---- Version / error queue ----
    /// <summary>
    /// Returns the version number of the loaded library (<c>OPENSSL_VERSION_NUMBER</c>, 0xMNN00PP0L).
    /// </summary>
    /// <returns>The version number.</returns>
    [LibraryImport(Lib)] internal static partial CULong OpenSSL_version_num();
    /// <summary>Returns a version string of the loaded library.</summary>
    /// <param name="type">Which string, e.g. <see cref="OPENSSL_VERSION"/>.</param>
    /// <returns>A static string owned by OpenSSL; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint OpenSSL_version(int type);
    /// <summary>Removes and returns the earliest error code from this thread's error queue.</summary>
    /// <returns>The error code, or 0 when the queue is empty.</returns>
    [LibraryImport(Lib)] internal static partial CULong ERR_get_error();
    /// <summary>Formats an error code as human-readable text, truncated to fit the buffer.</summary>
    /// <param name="e">The error code.</param>
    /// <param name="buf">The buffer that receives the NUL-terminated text.</param>
    /// <param name="len">The size of <paramref name="buf"/> in bytes.</param>
    [LibraryImport(Lib)] internal static partial void ERR_error_string_n(CULong e, byte* buf, nuint len);
    /// <summary>Empties this thread's error queue.</summary>
    [LibraryImport(Lib)] internal static partial void ERR_clear_error();
    /// <summary>Frees memory allocated by OpenSSL; the function behind the <c>OPENSSL_free</c> macro.</summary>
    /// <param name="ptr">The memory to free; zero is ignored.</param>
    /// <param name="file">Source file name for OpenSSL's memory debugging, or zero.</param>
    /// <param name="line">Source line number for OpenSSL's memory debugging, or zero.</param>
    [LibraryImport(Lib)] internal static partial void CRYPTO_free(nint ptr, nint file, int line);
    /// <summary>
    /// Allocates memory from OpenSSL's allocator (the <c>OPENSSL_malloc</c> macro), for a buffer whose ownership passes
    /// to OpenSSL, which later frees it.
    /// </summary>
    /// <param name="size">The number of bytes to allocate.</param>
    /// <param name="file">Source file name for OpenSSL's memory debugging, or zero.</param>
    /// <param name="line">Source line number for OpenSSL's memory debugging, or zero.</param>
    /// <returns>
    /// The memory, or zero on failure; freed with <see cref="CRYPTO_free"/> unless ownership has passed to OpenSSL.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint CRYPTO_malloc(nuint size, nint file, int line);

    // ---- BIO ----
    /// <summary>Returns the memory BIO method.</summary>
    /// <returns>A static method table; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint BIO_s_mem();
    /// <summary>Creates a BIO of the given type.</summary>
    /// <param name="method">The BIO method, e.g. from <see cref="BIO_s_mem"/>.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial BioHandle BIO_new(nint method);
    /// <summary>
    /// Creates a BIO and returns the raw pointer, for a BIO whose ownership passes to OpenSSL (e.g. with
    /// <c>SSL_set_bio</c>).
    /// </summary>
    /// <param name="method">The BIO method, e.g. from <see cref="BIO_s_mem"/>.</param>
    /// <returns>
    /// The BIO, or zero on failure; the caller frees it with <see cref="BIO_free"/> until ownership has passed to
    /// OpenSSL.
    /// </returns>
    [LibraryImport(Lib, EntryPoint = "BIO_new")] internal static partial nint BIO_new_unowned(nint method);
    /// <summary>Frees a BIO.</summary>
    /// <param name="bio">The BIO.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int BIO_free(nint bio);
    /// <summary>Reads up to <paramref name="length"/> bytes from a BIO.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <param name="data">The buffer that receives the bytes.</param>
    /// <param name="length">The size of <paramref name="data"/> in bytes.</param>
    /// <returns>The number of bytes read; 0 or negative when no data is available or on error.</returns>
    [LibraryImport(Lib)] internal static partial int BIO_read(BioHandle bio, byte* data, int length);
    /// <summary>Writes bytes to a BIO.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="data">The bytes to write.</param>
    /// <param name="length">The number of bytes to write.</param>
    /// <returns>The number of bytes written; 0 or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int BIO_write(BioHandle bio, byte* data, int length);
    /// <summary>Performs a control operation on a BIO; most <c>BIO_*</c> macros expand to this.</summary>
    /// <param name="bio">The BIO.</param>
    /// <param name="cmd">The command, e.g. <see cref="BIO_C_SET_BUF_MEM_EOF_RETURN"/>.</param>
    /// <param name="larg">The command's integer argument.</param>
    /// <param name="parg">The command's pointer argument.</param>
    /// <returns>A command-specific result.</returns>
    [LibraryImport(Lib)] internal static partial CLong BIO_ctrl(BioHandle bio, int cmd, CLong larg, nint parg);
    /// <summary>Returns the number of bytes waiting to be read from a BIO.</summary>
    /// <param name="bio">The BIO.</param>
    /// <returns>The number of pending bytes.</returns>
    [LibraryImport(Lib)] internal static partial nuint BIO_ctrl_pending(BioHandle bio);

    // ---- PEM / DER ----
    /// <summary>Reads one PEM certificate from a BIO.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <param name="x">Zero, so a new object is allocated.</param>
    /// <param name="cb">Passphrase callback; zero for OpenSSL's default callback.</param>
    /// <param name="passphrase">
    /// The NUL-terminated passphrase the default callback uses for a block with encryption headers. With zero, the
    /// default callback prompts on the console, so a buffer (possibly empty) is always passed.
    /// </param>
    /// <returns>An owning handle, invalid when no certificate could be read.</returns>
    [LibraryImport(Lib)] internal static partial X509Handle PEM_read_bio_X509(BioHandle bio, nint x, nint cb, byte* passphrase);
    /// <summary>Reads one PEM certificate signing request from a BIO.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <param name="x">Zero, so a new object is allocated.</param>
    /// <param name="cb">Passphrase callback; zero for none.</param>
    /// <param name="u">Callback argument; zero for none.</param>
    /// <returns>An owning handle, invalid when no request could be read.</returns>
    [LibraryImport(Lib)] internal static partial X509ReqHandle PEM_read_bio_X509_REQ(BioHandle bio, nint x, nint cb, nint u);
    /// <summary>Reads a PEM private key (PKCS#8 or traditional format, optionally encrypted) from a BIO.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <param name="x">Zero, so a new object is allocated.</param>
    /// <param name="cb">Passphrase callback; zero for OpenSSL's default callback.</param>
    /// <param name="passphrase">
    /// The NUL-terminated passphrase the default callback uses. With zero, the default callback prompts on the console,
    /// so a buffer (possibly empty) is always passed.
    /// </param>
    /// <returns>An owning handle, invalid when the key could not be read or decrypted.</returns>
    [LibraryImport(Lib)] internal static partial EvpPkeyHandle PEM_read_bio_PrivateKey(BioHandle bio, nint x, nint cb, byte* passphrase);
    /// <summary>Writes a certificate to a BIO as PEM.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="x">The certificate.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int PEM_write_bio_X509(BioHandle bio, X509Handle x);
    /// <summary>Writes a certificate signing request to a BIO as PEM.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="x">The request.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int PEM_write_bio_X509_REQ(BioHandle bio, X509ReqHandle x);
    /// <summary>Writes a private key to a BIO as PKCS#8 PEM, unencrypted when no cipher is given.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="key">The key.</param>
    /// <param name="cipher">The encryption cipher; zero for none.</param>
    /// <param name="kstr">The passphrase bytes; zero for none.</param>
    /// <param name="klen">The passphrase length in bytes.</param>
    /// <param name="cb">Passphrase callback; zero for none.</param>
    /// <param name="u">Callback argument; zero for none.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int PEM_write_bio_PrivateKey(BioHandle bio, EvpPkeyHandle key, nint cipher, nint kstr, int klen, nint cb, nint u);
    /// <summary>Writes a private key to a BIO as PKCS#8 PEM, encrypted when a cipher is given.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="key">The key.</param>
    /// <param name="cipher">The encryption cipher, e.g. from <see cref="EVP_aes_256_cbc"/>; zero for none.</param>
    /// <param name="kstr">The passphrase bytes (not NUL-terminated).</param>
    /// <param name="klen">The passphrase length in bytes.</param>
    /// <param name="cb">Passphrase callback; zero for none.</param>
    /// <param name="u">Callback argument; zero for none.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int PEM_write_bio_PKCS8PrivateKey(BioHandle bio, EvpPkeyHandle key, nint cipher, byte* kstr, int klen, nint cb, nint u);
    /// <summary>Returns the AES-256-CBC cipher.</summary>
    /// <returns>A static cipher object; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_aes_256_cbc();
    /// <summary>Decodes a DER certificate.</summary>
    /// <param name="a">Zero, so a new object is allocated.</param>
    /// <param name="input">Pointer to the read cursor, which is advanced past the bytes consumed.</param>
    /// <param name="length">The number of bytes available.</param>
    /// <returns>An owning handle, invalid when the data is not a certificate.</returns>
    [LibraryImport(Lib)] internal static partial X509Handle d2i_X509(nint a, byte** input, CLong length);
    /// <summary>DER-encodes a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <param name="output">
    /// Null to only compute the length; otherwise a pointer to the write cursor, which is advanced past the bytes
    /// written.
    /// </param>
    /// <returns>The encoded length, or 0 or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int i2d_X509(X509Handle x, byte** output);
    /// <summary>DER-encodes the public half of a key as a SubjectPublicKeyInfo.</summary>
    /// <param name="key">The key.</param>
    /// <param name="output">
    /// Null to only compute the length; otherwise a pointer to the write cursor, which is advanced past the bytes
    /// written.
    /// </param>
    /// <returns>The encoded length, or 0 or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int i2d_PUBKEY(EvpPkeyHandle key, byte** output);
    /// <summary>Decodes a DER SubjectPublicKeyInfo into a public key.</summary>
    /// <param name="a">Zero, so a new object is allocated.</param>
    /// <param name="input">Pointer to the read cursor, which is advanced past the bytes consumed.</param>
    /// <param name="length">The number of bytes available.</param>
    /// <returns>An owning handle, invalid when the data is not a supported public key.</returns>
    [LibraryImport(Lib)] internal static partial EvpPkeyHandle d2i_PUBKEY(nint a, byte** input, CLong length);
    /// <summary>
    /// Decodes a bare DER public key of a given type, e.g. a PKCS#1 RSAPublicKey without the SubjectPublicKeyInfo
    /// wrapper.
    /// </summary>
    /// <param name="type">The key type, e.g. 6 (<c>EVP_PKEY_RSA</c>).</param>
    /// <param name="a">Zero, so a new object is allocated.</param>
    /// <param name="input">Pointer to the read cursor, which is advanced past the bytes consumed.</param>
    /// <param name="length">The number of bytes available.</param>
    /// <returns>An owning handle, invalid when the data is not a key of that type.</returns>
    [LibraryImport(Lib)] internal static partial EvpPkeyHandle d2i_PublicKey(int type, nint a, byte** input, CLong length);

    // ---- X509 ----
    /// <summary>Releases one reference to a certificate, freeing it with the last one.</summary>
    /// <param name="x">The certificate; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void X509_free(nint x);
    /// <summary>Adds a reference to a certificate; each reference is released with <see cref="X509_free"/>.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_up_ref(nint x);
    /// <summary>Returns the subject name of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>X509_NAME*</c> borrowed from the certificate.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get_subject_name(X509Handle x);
    /// <summary>Returns the issuer name of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>X509_NAME*</c> borrowed from the certificate.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get_issuer_name(X509Handle x);
    /// <summary>Returns the version field of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>The zero-based version: 0 for v1, 2 for v3.</returns>
    [LibraryImport(Lib)] internal static partial CLong X509_get_version(X509Handle x);
    /// <summary>Returns the start of a certificate's validity period (notBefore).</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>ASN1_TIME*</c> borrowed from the certificate.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get0_notBefore(X509Handle x);
    /// <summary>Returns the end of a certificate's validity period (notAfter).</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>ASN1_TIME*</c> borrowed from the certificate.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get0_notAfter(X509Handle x);
    /// <summary>Returns the serial number of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>ASN1_INTEGER*</c> borrowed from the certificate.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get0_serialNumber(X509Handle x);
    /// <summary>Returns the public key of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An owning handle holding a new reference, invalid when the key cannot be decoded.</returns>
    [LibraryImport(Lib)] internal static partial EvpPkeyHandle X509_get_pubkey(X509Handle x);
    /// <summary>Checks that a private key matches the public key of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <param name="key">The private key.</param>
    /// <returns>1 when they match, 0 otherwise.</returns>
    [LibraryImport(Lib)] internal static partial int X509_check_private_key(X509Handle x, EvpPkeyHandle key);
    /// <summary>Verifies the signature of a certificate with a public key.</summary>
    /// <param name="x">The certificate.</param>
    /// <param name="key">The public key of the presumed issuer.</param>
    /// <returns>1 when the signature is valid, 0 when it is not, negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int X509_verify(X509Handle x, EvpPkeyHandle key);
    /// <summary>
    /// Determines whether a certificate is self-signed: same subject and issuer, matching key identifiers, and a key of
    /// the signature algorithm's type.
    /// </summary>
    /// <param name="x">The certificate.</param>
    /// <param name="verifySignature">1 to verify the signature too, 0 not to.</param>
    /// <returns>1 when it is self-signed, 0 when it is not, negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int X509_self_signed(X509Handle x, int verifySignature);
    /// <summary>
    /// Checks whether <paramref name="issuer"/> could have issued <paramref name="subject"/>: names, key identifiers
    /// and key usage. The signature is not checked.
    /// </summary>
    /// <param name="issuer">The candidate issuer certificate.</param>
    /// <param name="subject">The issued certificate.</param>
    /// <returns><see cref="X509_V_OK"/> when it could, otherwise an <c>X509_V_ERR_*</c> code.</returns>
    [LibraryImport(Lib)] internal static partial int X509_check_issued(X509Handle issuer, X509Handle subject);
    /// <summary>Reports whether a certificate is a CA certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>
    /// 0 when it is not a CA; otherwise a non-zero code saying why it is one (1 for Basic Constraints cA=TRUE).
    /// </returns>
    [LibraryImport(Lib)] internal static partial int X509_check_ca(X509Handle x);
    /// <summary>Returns the Basic Constraints path length limit (pathLenConstraint) of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>The limit, or -1 when there is none.</returns>
    [LibraryImport(Lib)] internal static partial CLong X509_get_pathlen(X509Handle x);
    /// <summary>Returns the key usage bits of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>The <c>KU_*</c> bits, or <see cref="UINT32_MAX"/> when there is no Key Usage extension.</returns>
    [LibraryImport(Lib)] internal static partial uint X509_get_key_usage(X509Handle x);
    /// <summary>Returns the extended key usage bits of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>
    /// The <c>XKU_*</c> bits, or <see cref="UINT32_MAX"/> when there is no Extended Key Usage extension.
    /// </returns>
    [LibraryImport(Lib)] internal static partial uint X509_get_extended_key_usage(X509Handle x);
    /// <summary>Returns the Subject Key Identifier of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>ASN1_OCTET_STRING*</c> borrowed from the certificate, or zero when absent.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get0_subject_key_id(X509Handle x);
    /// <summary>Returns the key identifier in the Authority Key Identifier extension of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>An <c>ASN1_OCTET_STRING*</c> borrowed from the certificate, or zero when absent.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get0_authority_key_id(X509Handle x);
    /// <summary>Finds the next extension of a certificate with a given NID.</summary>
    /// <param name="x">The certificate.</param>
    /// <param name="nid">The extension NID, e.g. <see cref="NID_subject_alt_name"/>.</param>
    /// <param name="lastPosition">The index to search after; -1 to start at the beginning.</param>
    /// <returns>The extension index, or negative when not found.</returns>
    [LibraryImport(Lib)] internal static partial int X509_get_ext_by_NID(X509Handle x, int nid, int lastPosition);
    /// <summary>Returns the extension of a certificate at an index.</summary>
    /// <param name="x">The certificate.</param>
    /// <param name="location">The extension index.</param>
    /// <returns>An <c>X509_EXTENSION*</c> borrowed from the certificate, or zero when out of range.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_get_ext(X509Handle x, int location);
    /// <summary>Prints the value of an extension as text to a BIO, as <c>openssl x509 -text</c> shows it.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="extension">The <c>X509_EXTENSION*</c>.</param>
    /// <param name="flags">How to print an unsupported extension; 0 for the default.</param>
    /// <param name="indent">The number of spaces to indent by.</param>
    /// <returns>1 on success, 0 when the extension could not be printed.</returns>
    [LibraryImport(Lib)] internal static partial int X509V3_EXT_print(BioHandle bio, nint extension, CULong flags, int indent);
    /// <summary>Decodes the value of an extension of a type OpenSSL knows.</summary>
    /// <param name="extension">The <c>X509_EXTENSION*</c>.</param>
    /// <returns>
    /// The decoded value, whose type depends on the extension (a <c>GENERAL_NAMES*</c> for Subject Alternative Name) and
    /// which the caller frees; zero when it can't be decoded.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint X509V3_EXT_d2i(nint extension);
    /// <summary>Prints one general name to a BIO, e.g. <c>DNS:www.example.com</c>.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="name">The <c>GENERAL_NAME*</c>.</param>
    /// <returns>1 on success.</returns>
    [LibraryImport(Lib)] internal static partial int GENERAL_NAME_print(BioHandle bio, nint name);
    /// <summary>Frees a list of general names and its elements.</summary>
    /// <param name="names">The <c>GENERAL_NAMES*</c>; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void GENERAL_NAMES_free(nint names);
    /// <summary>Returns the NID of the signature algorithm of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <returns>The NID, or 0 (<c>NID_undef</c>) when unknown.</returns>
    [LibraryImport(Lib)] internal static partial int X509_get_signature_nid(X509Handle x);
    /// <summary>
    /// Returns the details of a certificate's signature, including the digest of an RSA-PSS signature, which is a
    /// parameter of its algorithm.
    /// </summary>
    /// <param name="x">The certificate.</param>
    /// <param name="digestNid">Receives the digest's NID, or 0 (<c>NID_undef</c>) when there is none.</param>
    /// <param name="keyNid">Receives the NID of the key algorithm; may be null.</param>
    /// <param name="securityBits">Receives the security strength in bits; may be null.</param>
    /// <param name="flags">Receives the <c>X509_SIG_INFO_*</c> flags; may be null.</param>
    /// <returns>1 when the details are valid, 0 otherwise.</returns>
    [LibraryImport(Lib)] internal static partial int X509_get_signature_info(X509Handle x, int* digestNid, int* keyNid, int* securityBits, uint* flags);
    /// <summary>Computes a digest (fingerprint) of the DER encoding of a certificate.</summary>
    /// <param name="x">The certificate.</param>
    /// <param name="md">The digest, e.g. from <see cref="EVP_sha256"/>.</param>
    /// <param name="output">The buffer for the digest, at least 64 bytes (<c>EVP_MAX_MD_SIZE</c>).</param>
    /// <param name="length">Receives the digest length in bytes.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_digest(X509Handle x, nint md, byte* output, uint* length);
    /// <summary>
    /// Checks whether a certificate matches a DNS host name with RFC 6125 rules: dNSName SANs with wildcards, and the
    /// subject CN only when there are no dNSName SANs.
    /// </summary>
    /// <param name="x">The certificate.</param>
    /// <param name="name">The host name, in A-label (punycode) form.</param>
    /// <param name="nameLength">
    /// The length of <paramref name="name"/> in bytes; 0 to use its NUL-terminated length.
    /// </param>
    /// <param name="flags"><c>X509_CHECK_FLAG_*</c> options; 0 for the defaults.</param>
    /// <param name="peerName">
    /// Zero, or a pointer that receives a copy of the matched name, which the caller frees.
    /// </param>
    /// <returns>1 on a match, 0 on no match, negative on error.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int X509_check_host(X509Handle x, string name, nuint nameLength, uint flags, nint peerName);
    /// <summary>
    /// Checks whether a certificate has an iPAddress SAN equal to an IPv4 or IPv6 address in text form.
    /// </summary>
    /// <param name="x">The certificate.</param>
    /// <param name="address">The address, without brackets.</param>
    /// <param name="flags"><c>X509_CHECK_FLAG_*</c> options; 0 for the defaults.</param>
    /// <returns>1 on a match, 0 on no match, negative on error (e.g. a malformed address).</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int X509_check_ip_asc(X509Handle x, string address, uint flags);

    // ---- X509_NAME / ASN.1 ----
    /// <summary>Prints a distinguished name to a BIO.</summary>
    /// <param name="bio">The BIO to write to.</param>
    /// <param name="name">The <c>X509_NAME*</c>.</param>
    /// <param name="indent">The number of spaces to indent by.</param>
    /// <param name="flags"><c>XN_FLAG_*</c> format flags, e.g. <see cref="XN_FLAG_ONELINE_UTF8"/>.</param>
    /// <returns>The number of bytes written, or -1 on error.</returns>
    [LibraryImport(Lib)] internal static partial int X509_NAME_print_ex(BioHandle bio, nint name, int indent, CULong flags);
    /// <summary>Returns the number of attributes in a distinguished name.</summary>
    /// <param name="name">The <c>X509_NAME*</c>.</param>
    /// <returns>The number of attributes.</returns>
    [LibraryImport(Lib)] internal static partial int X509_NAME_entry_count(nint name);
    /// <summary>Returns the attribute of a distinguished name at an index.</summary>
    /// <param name="name">The <c>X509_NAME*</c>.</param>
    /// <param name="location">The attribute index.</param>
    /// <returns>An <c>X509_NAME_ENTRY*</c> borrowed from the name, or zero when out of range.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_NAME_get_entry(nint name, int location);
    /// <summary>Returns the type of a distinguished name attribute.</summary>
    /// <param name="entry">The <c>X509_NAME_ENTRY*</c>.</param>
    /// <returns>An <c>ASN1_OBJECT*</c> borrowed from the entry.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_NAME_ENTRY_get_object(nint entry);
    /// <summary>Returns the value of a distinguished name attribute.</summary>
    /// <param name="entry">The <c>X509_NAME_ENTRY*</c>.</param>
    /// <returns>An <c>ASN1_STRING*</c> borrowed from the entry.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_NAME_ENTRY_get_data(nint entry);
    /// <summary>Compares two distinguished names by their canonical encoding.</summary>
    /// <param name="a">The first <c>X509_NAME*</c>.</param>
    /// <param name="b">The second <c>X509_NAME*</c>.</param>
    /// <returns>0 when the names are equal; non-zero otherwise.</returns>
    [LibraryImport(Lib)] internal static partial int X509_NAME_cmp(nint a, nint b);
    /// <summary>Adds an attribute to a distinguished name, by field name or OID text.</summary>
    /// <param name="name">The <c>X509_NAME*</c>.</param>
    /// <param name="field">The NUL-terminated field name, e.g. "CN".</param>
    /// <param name="type">The encoding of the value, e.g. <see cref="MBSTRING_UTF8"/>.</param>
    /// <param name="bytes">The value bytes.</param>
    /// <param name="length">The length of the value in bytes; -1 when it is NUL-terminated.</param>
    /// <param name="location">The index to insert at; -1 to append.</param>
    /// <param name="set">0 to put the attribute in a new RDN.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)]
    internal static partial int X509_NAME_add_entry_by_txt(nint name, byte* field, int type, byte* bytes, int length, int location, int set);
    /// <summary>Returns the NID of an ASN.1 object.</summary>
    /// <param name="obj">The <c>ASN1_OBJECT*</c>.</param>
    /// <returns>The NID, or 0 (<c>NID_undef</c>) when OpenSSL doesn't know the object.</returns>
    [LibraryImport(Lib)] internal static partial int OBJ_obj2nid(nint obj);
    /// <summary>Writes an ASN.1 object as text (a name or a dotted OID) into a buffer, truncating it to fit.</summary>
    /// <param name="buffer">The buffer that receives the NUL-terminated text.</param>
    /// <param name="bufferLength">The size of <paramref name="buffer"/> in bytes.</param>
    /// <param name="obj">The <c>ASN1_OBJECT*</c>.</param>
    /// <param name="noName">1 to always write the dotted OID; 0 to prefer the object's name.</param>
    /// <returns>The length of the full text, which may exceed the buffer; 0 or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int OBJ_obj2txt(byte* buffer, int bufferLength, nint obj, int noName);
    /// <summary>Returns the short name of a NID, e.g. "CN".</summary>
    /// <param name="nid">The NID.</param>
    /// <returns>A static string owned by OpenSSL, or zero for an unknown NID.</returns>
    [LibraryImport(Lib)] internal static partial nint OBJ_nid2sn(int nid);
    /// <summary>Returns the long name of a NID, e.g. "commonName" or "sha256WithRSAEncryption".</summary>
    /// <param name="nid">The NID.</param>
    /// <returns>A static string owned by OpenSSL, or zero for an unknown NID.</returns>
    [LibraryImport(Lib)] internal static partial nint OBJ_nid2ln(int nid);
    /// <summary>Converts an ASN.1 string of any type to UTF-8.</summary>
    /// <param name="output">
    /// Receives the converted bytes, which the caller frees with <see cref="CRYPTO_free"/>.
    /// </param>
    /// <param name="asn1String">The <c>ASN1_STRING*</c>.</param>
    /// <returns>The length of the UTF-8 data in bytes, or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int ASN1_STRING_to_UTF8(nint* output, nint asn1String);
    /// <summary>Returns the raw bytes of an ASN.1 string.</summary>
    /// <param name="asn1String">The <c>ASN1_STRING*</c>.</param>
    /// <returns>A pointer borrowed from the string.</returns>
    [LibraryImport(Lib)] internal static partial nint ASN1_STRING_get0_data(nint asn1String);
    /// <summary>Returns the length of an ASN.1 string in bytes.</summary>
    /// <param name="asn1String">The <c>ASN1_STRING*</c>.</param>
    /// <returns>The length in bytes.</returns>
    [LibraryImport(Lib)] internal static partial int ASN1_STRING_length(nint asn1String);
    /// <summary>Converts an ASN.1 time to a C <c>struct tm</c> in UTC.</summary>
    /// <param name="time">The <c>ASN1_TIME*</c>.</param>
    /// <param name="tm">
    /// The buffer that receives the <c>struct tm</c>; only its leading <c>int</c> fields have the same layout on every
    /// platform.
    /// </param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int ASN1_TIME_to_tm(nint time, byte* tm);
    /// <summary>Converts an ASN.1 INTEGER to a BIGNUM.</summary>
    /// <param name="integer">The <c>ASN1_INTEGER*</c>.</param>
    /// <param name="bn">Zero, so a new BIGNUM is allocated.</param>
    /// <returns>The BIGNUM, which the caller frees with <see cref="BN_free"/>; zero on failure.</returns>
    [LibraryImport(Lib)] internal static partial nint ASN1_INTEGER_to_BN(nint integer, nint bn);
    /// <summary>Formats a BIGNUM as upper-case hexadecimal, with a leading '-' when it is negative.</summary>
    /// <param name="bn">The BIGNUM.</param>
    /// <returns>
    /// A NUL-terminated string, which the caller frees with <see cref="CRYPTO_free"/>; zero on failure.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint BN_bn2hex(nint bn);
    /// <summary>Frees a BIGNUM.</summary>
    /// <param name="bn">The BIGNUM; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void BN_free(nint bn);

    // ---- Digests ----
    /// <summary>Returns the SHA-1 digest.</summary>
    /// <returns>A static digest object; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_sha1();
    /// <summary>Returns the SHA-256 digest.</summary>
    /// <returns>A static digest object; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_sha256();
    /// <summary>Returns the MD5 digest; using it fails when no provider offers MD5 (e.g. FIPS only).</summary>
    /// <returns>A static digest object; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_md5();
    /// <summary>Returns the SHA-384 digest.</summary>
    /// <returns>A static digest object; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_sha384();
    /// <summary>Returns the SHA-512 digest.</summary>
    /// <returns>A static digest object; never freed.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_sha512();

    // ---- Signature verification (DNSSEC) ----
    /// <summary>Allocates a digest context.</summary>
    /// <returns>The context, which the caller frees with <see cref="EVP_MD_CTX_free"/>; zero on failure.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_MD_CTX_new();
    /// <summary>Frees a digest context.</summary>
    /// <param name="ctx">The context; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void EVP_MD_CTX_free(nint ctx);
    /// <summary>Initializes a digest context to verify signatures made with a public key.</summary>
    /// <param name="ctx">The digest context.</param>
    /// <param name="keyContext">
    /// Zero, or a pointer that receives the internal <c>EVP_PKEY_CTX*</c>, which <paramref name="ctx"/> owns.
    /// </param>
    /// <param name="digestName">
    /// The digest name, e.g. "SHA256", or null for an algorithm with a built-in digest such as Ed25519.
    /// </param>
    /// <param name="libraryContext">The library context; zero for the default.</param>
    /// <param name="propertyQuery">The provider property query; zero for none.</param>
    /// <param name="key">The public key; the context takes its own reference.</param>
    /// <param name="parameters">An <c>OSSL_PARAM</c> array; zero for none.</param>
    /// <returns>1 on success, 0 or negative on failure.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int EVP_DigestVerifyInit_ex(nint ctx, nint keyContext, string? digestName, nint libraryContext, nint propertyQuery,
        EvpPkeyHandle key, nint parameters);
    /// <summary>Verifies a signature over data in one call, as one-shot algorithms such as Ed25519 require.</summary>
    /// <param name="ctx">A digest context initialized with <see cref="EVP_DigestVerifyInit_ex"/>.</param>
    /// <param name="signature">The signature bytes.</param>
    /// <param name="signatureLength">The signature length in bytes.</param>
    /// <param name="data">The signed data.</param>
    /// <param name="dataLength">The data length in bytes.</param>
    /// <returns>1 when the signature is valid, 0 when it is not, negative on error.</returns>
    [LibraryImport(Lib)]
    internal static partial int EVP_DigestVerify(nint ctx, byte* signature, nuint signatureLength, byte* data, nuint dataLength);
    /// <summary>Hashes data in one call.</summary>
    /// <param name="data">The data.</param>
    /// <param name="count">The data length in bytes.</param>
    /// <param name="md">The buffer for the digest, at least 64 bytes (<c>EVP_MAX_MD_SIZE</c>).</param>
    /// <param name="size">Receives the digest length in bytes.</param>
    /// <param name="type">The digest, e.g. from <see cref="EVP_sha256"/>.</param>
    /// <param name="engine">Zero (no engine).</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)]
    internal static partial int EVP_Digest(byte* data, nuint count, byte* md, uint* size, nint type, nint engine);

    // ---- EVP_PKEY ----
    /// <summary>Releases one reference to a key, freeing it with the last one.</summary>
    /// <param name="key">The key; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void EVP_PKEY_free(nint key);
    /// <summary>Returns the base type of a key, e.g. 6 (<c>EVP_PKEY_RSA</c>) or 408 (<c>EVP_PKEY_EC</c>).</summary>
    /// <param name="key">The key.</param>
    /// <returns>The type id.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_get_base_id(EvpPkeyHandle key);
    /// <summary>Returns the size of a key in bits.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The key size in bits.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_get_bits(EvpPkeyHandle key);
    /// <summary>Returns the security strength of a key in bits, e.g. 112 for RSA 2048.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The security strength in bits.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_get_security_bits(EvpPkeyHandle key);
    /// <summary>Returns the type name of a key, e.g. "RSA", "EC" or "ED25519".</summary>
    /// <param name="key">The key.</param>
    /// <returns>A string borrowed from the key, or zero.</returns>
    [LibraryImport(Lib)] internal static partial nint EVP_PKEY_get0_type_name(EvpPkeyHandle key);
    /// <summary>Compares the public components of two keys.</summary>
    /// <param name="a">The first key.</param>
    /// <param name="b">The second key.</param>
    /// <returns>1 when they are equal, 0 when they differ, negative when they cannot be compared.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_eq(EvpPkeyHandle a, EvpPkeyHandle b);
    /// <summary>Reads a BIGNUM parameter of a key, e.g. "n" (the RSA modulus).</summary>
    /// <param name="key">The key.</param>
    /// <param name="name">The parameter name.</param>
    /// <param name="bn">
    /// Points to zero, and receives a new BIGNUM, which the caller frees with <see cref="BN_free"/>.
    /// </param>
    /// <returns>1 on success, 0 when the key has no such parameter.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int EVP_PKEY_get_bn_param(EvpPkeyHandle key, string name, nint* bn);
    /// <summary>Reads a UTF-8 string parameter of a key, e.g. "group" (the EC curve name).</summary>
    /// <param name="key">The key.</param>
    /// <param name="name">The parameter name.</param>
    /// <param name="buffer">The buffer that receives the NUL-terminated value.</param>
    /// <param name="bufferSize">The size of <paramref name="buffer"/> in bytes.</param>
    /// <param name="outLength">Receives the length of the value in bytes, excluding the NUL.</param>
    /// <returns>1 on success, 0 on failure (including a buffer that is too small).</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int EVP_PKEY_get_utf8_string_param(EvpPkeyHandle key, string name, byte* buffer, nuint bufferSize, nuint* outLength);
    /// <summary>Creates a key operation context for an existing key.</summary>
    /// <param name="libraryContext">The library context; zero for the default.</param>
    /// <param name="key">The key; the context takes its own reference.</param>
    /// <param name="propertyQuery">The provider property query; zero for none.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial EvpPkeyCtxHandle EVP_PKEY_CTX_new_from_pkey(nint libraryContext, EvpPkeyHandle key, nint propertyQuery);
    /// <summary>Creates a key operation context for an algorithm, e.g. "RSA" or "EC", for key generation.</summary>
    /// <param name="libraryContext">The library context; zero for the default.</param>
    /// <param name="name">The algorithm name.</param>
    /// <param name="propertyQuery">The provider property query; zero for none.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial EvpPkeyCtxHandle EVP_PKEY_CTX_new_from_name(nint libraryContext, string name, nint propertyQuery);
    /// <summary>Frees a key operation context.</summary>
    /// <param name="ctx">The context; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void EVP_PKEY_CTX_free(nint ctx);
    /// <summary>Checks that the private and public halves of a key pair are consistent.</summary>
    /// <param name="ctx">A context created for the key.</param>
    /// <returns>1 when consistent, 0 when not, -2 when the check isn't supported for the key type.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_pairwise_check(EvpPkeyCtxHandle ctx);
    /// <summary>Prepares a context for key generation.</summary>
    /// <param name="ctx">The context.</param>
    /// <returns>1 on success, 0 or negative on failure.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_keygen_init(EvpPkeyCtxHandle ctx);
    /// <summary>Sets the RSA modulus size for key generation.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="bits">The modulus size in bits.</param>
    /// <returns>1 on success, 0 or negative on failure.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_CTX_set_rsa_keygen_bits(EvpPkeyCtxHandle ctx, int bits);
    /// <summary>Sets the EC curve for key generation.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="name">The curve name, e.g. "prime256v1".</param>
    /// <returns>1 on success, 0 or negative on failure.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int EVP_PKEY_CTX_set_group_name(EvpPkeyCtxHandle ctx, string name);
    /// <summary>Generates a key pair.</summary>
    /// <param name="ctx">A context prepared with <see cref="EVP_PKEY_keygen_init"/>.</param>
    /// <param name="key">Points to zero, and receives the new key, which the caller owns.</param>
    /// <returns>1 on success, 0 or negative on failure.</returns>
    [LibraryImport(Lib)] internal static partial int EVP_PKEY_generate(EvpPkeyCtxHandle ctx, nint* key);

    // ---- X509_STORE / verification ----
    /// <summary>Creates an empty certificate store.</summary>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial X509StoreHandle X509_STORE_new();
    /// <summary>Frees a certificate store and the references it holds.</summary>
    /// <param name="store">The store; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void X509_STORE_free(nint store);
    /// <summary>Adds a trusted certificate to a store; the store takes its own reference.</summary>
    /// <param name="store">The store.</param>
    /// <param name="x">The certificate.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_STORE_add_cert(X509StoreHandle store, X509Handle x);
    /// <summary>Creates a certificate verification context.</summary>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial X509StoreCtxHandle X509_STORE_CTX_new();
    /// <summary>Frees a certificate verification context.</summary>
    /// <param name="ctx">The context; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void X509_STORE_CTX_free(nint ctx);
    /// <summary>Prepares a verification context to verify one certificate.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="store">The trusted certificates.</param>
    /// <param name="target">The certificate to verify.</param>
    /// <param name="untrusted">
    /// Extra untrusted certificates for building the chain; borrowed, so the stack and its certificates must stay alive
    /// until verification is done.
    /// </param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)]
    internal static partial int X509_STORE_CTX_init(X509StoreCtxHandle ctx, X509StoreHandle store, X509Handle target, BorrowedStack untrusted);
    /// <summary>Sets the purpose the verified chain must allow.</summary>
    /// <param name="ctx">The context.</param>
    /// <param name="purpose">The purpose, e.g. <see cref="X509_PURPOSE_SSL_SERVER"/>.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_STORE_CTX_set_purpose(X509StoreCtxHandle ctx, int purpose);
    /// <summary>Returns the verification parameters of a context.</summary>
    /// <param name="ctx">The context.</param>
    /// <returns>An <c>X509_VERIFY_PARAM*</c> borrowed from the context.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_STORE_CTX_get0_param(X509StoreCtxHandle ctx);
    /// <summary>Sets the time to verify at, instead of the current time.</summary>
    /// <param name="param">The <c>X509_VERIFY_PARAM*</c>.</param>
    /// <param name="time">Seconds since the Unix epoch (<c>time_t</c>).</param>
    [LibraryImport(Lib)] internal static partial void X509_VERIFY_PARAM_set_time(nint param, long time);
    /// <summary>Adds verification flags.</summary>
    /// <param name="param">The <c>X509_VERIFY_PARAM*</c>.</param>
    /// <param name="flags">The flags, e.g. <see cref="X509_V_FLAG_PARTIAL_CHAIN"/>.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_VERIFY_PARAM_set_flags(nint param, CULong flags);
    /// <summary>Builds and verifies the certificate chain of a prepared context.</summary>
    /// <param name="ctx">The context.</param>
    /// <returns>
    /// 1 when the chain verifies; 0 or negative otherwise, with the reason in <see cref="X509_STORE_CTX_get_error"/>.
    /// </returns>
    [LibraryImport(Lib)] internal static partial int X509_verify_cert(X509StoreCtxHandle ctx);
    /// <summary>Returns the verification error of a context.</summary>
    /// <param name="ctx">The context.</param>
    /// <returns><see cref="X509_V_OK"/> or an <c>X509_V_ERR_*</c> code.</returns>
    [LibraryImport(Lib)] internal static partial int X509_STORE_CTX_get_error(X509StoreCtxHandle ctx);
    /// <summary>Returns the chain depth at which the verification error occurred.</summary>
    /// <param name="ctx">The context.</param>
    /// <returns>The depth; 0 is the certificate being verified.</returns>
    [LibraryImport(Lib)] internal static partial int X509_STORE_CTX_get_error_depth(X509StoreCtxHandle ctx);
    /// <summary>Returns the certificate the verification error relates to.</summary>
    /// <param name="ctx">The context.</param>
    /// <returns>An <c>X509*</c> borrowed from the context, or zero.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_STORE_CTX_get_current_cert(X509StoreCtxHandle ctx);
    /// <summary>Returns a description of a verification error code.</summary>
    /// <param name="error">The <c>X509_V_ERR_*</c> code.</param>
    /// <returns>A static string owned by OpenSSL.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_verify_cert_error_string(CLong error);

    // ---- Stacks ----
    /// <summary>Creates an empty stack.</summary>
    /// <returns>A handle that frees only the stack, never its elements; invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial BorrowedStack OPENSSL_sk_new_null();
    /// <summary>Appends an element to a stack, without taking ownership of it.</summary>
    /// <param name="stack">The stack.</param>
    /// <param name="data">The element pointer.</param>
    /// <returns>The new number of elements, or 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int OPENSSL_sk_push(BorrowedStack stack, nint data);
    /// <summary>Returns the number of elements in a stack.</summary>
    /// <param name="stack">The stack.</param>
    /// <returns>The number of elements, or -1 when <paramref name="stack"/> is zero.</returns>
    [LibraryImport(Lib)] internal static partial int OPENSSL_sk_num(nint stack);
    /// <summary>Returns the element of a stack at an index.</summary>
    /// <param name="stack">The stack.</param>
    /// <param name="index">The index.</param>
    /// <returns>The element pointer, as stored in the stack; zero when out of range.</returns>
    [LibraryImport(Lib)] internal static partial nint OPENSSL_sk_value(nint stack, int index);
    /// <summary>Frees a stack without freeing its elements.</summary>
    /// <param name="stack">The stack; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void OPENSSL_sk_free(nint stack);

    // ---- PKCS#12 ----
    /// <summary>Builds a PKCS#12 structure from a private key, its certificate and additional certificates.</summary>
    /// <param name="password">The password for encryption and the MAC.</param>
    /// <param name="name">The friendly name, or null for none.</param>
    /// <param name="key">The private key.</param>
    /// <param name="cert">The certificate.</param>
    /// <param name="ca">Additional certificates (the chain); they are encoded into the structure, not kept.</param>
    /// <param name="nidKey">The NID of the key encryption algorithm.</param>
    /// <param name="nidCert">The NID of the certificate encryption algorithm.</param>
    /// <param name="iterations">The key derivation iteration count for encryption.</param>
    /// <param name="macIterations">The MAC iteration count; -1 to omit the MAC.</param>
    /// <param name="keyType">The key usage attribute; 0 for none.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial Pkcs12Handle PKCS12_create(string password, string? name, EvpPkeyHandle key, X509Handle cert, BorrowedStack ca, int nidKey, int nidCert, int iterations, int macIterations, int keyType);
    /// <summary>Adds or replaces the integrity MAC of a PKCS#12 structure.</summary>
    /// <param name="p12">The PKCS#12 structure.</param>
    /// <param name="password">The MAC password.</param>
    /// <param name="passwordLength">The password length in bytes; -1 when it is NUL-terminated.</param>
    /// <param name="salt">The salt; zero for a random one.</param>
    /// <param name="saltLength">The salt length; 0 for the default.</param>
    /// <param name="iterations">The MAC iteration count.</param>
    /// <param name="mdType">The MAC digest, e.g. from <see cref="EVP_sha256"/>.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int PKCS12_set_mac(Pkcs12Handle p12, string password, int passwordLength, nint salt, int saltLength, int iterations, nint mdType);
    /// <summary>Checks the integrity MAC of a PKCS#12 structure with a password.</summary>
    /// <param name="p12">The PKCS#12 structure.</param>
    /// <param name="password">The password.</param>
    /// <param name="passwordLength">The password length in bytes; -1 when it is NUL-terminated.</param>
    /// <returns>1 when the MAC verifies, 0 otherwise (usually a wrong password).</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int PKCS12_verify_mac(Pkcs12Handle p12, string password, int passwordLength);
    /// <summary>DER-encodes a PKCS#12 structure.</summary>
    /// <param name="p12">The PKCS#12 structure.</param>
    /// <param name="output">
    /// Null to only compute the length; otherwise a pointer to the write cursor, which is advanced past the bytes
    /// written.
    /// </param>
    /// <returns>The encoded length, or 0 or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int i2d_PKCS12(Pkcs12Handle p12, byte** output);
    /// <summary>Decodes a DER PKCS#12 structure.</summary>
    /// <param name="a">Zero, so a new object is allocated.</param>
    /// <param name="input">Pointer to the read cursor, which is advanced past the bytes consumed.</param>
    /// <param name="length">The number of bytes available.</param>
    /// <returns>An owning handle, invalid when the data is not PKCS#12.</returns>
    [LibraryImport(Lib)] internal static partial Pkcs12Handle d2i_PKCS12(nint a, byte** input, CLong length);
    /// <summary>
    /// Decrypts a PKCS#12 structure and extracts its private key, certificate and other certificates.
    /// </summary>
    /// <param name="p12">The PKCS#12 structure.</param>
    /// <param name="password">The password.</param>
    /// <param name="key">Receives the private key, which the caller frees, or zero when there is none.</param>
    /// <param name="cert">Receives the certificate that matches the key, which the caller frees, or zero.</param>
    /// <param name="ca">
    /// Points to zero, and receives a new stack of the other certificates; the caller frees every certificate in it and
    /// the stack.
    /// </param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int PKCS12_parse(Pkcs12Handle p12, string password, nint* key, nint* cert, nint* ca);
    /// <summary>Frees a PKCS#12 structure.</summary>
    /// <param name="p12">The PKCS#12 structure; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void PKCS12_free(nint p12);

    // ---- CSR (X509_REQ) ----
    /// <summary>Creates an empty certificate signing request.</summary>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial X509ReqHandle X509_REQ_new();
    /// <summary>Frees a certificate signing request.</summary>
    /// <param name="req">The request; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void X509_REQ_free(nint req);
    /// <summary>Sets the version of a request.</summary>
    /// <param name="req">The request.</param>
    /// <param name="version">The zero-based version; 0 (v1) is the only one defined.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_REQ_set_version(X509ReqHandle req, CLong version);
    /// <summary>Returns the subject name of a request, which can be changed in place.</summary>
    /// <param name="req">The request.</param>
    /// <returns>An <c>X509_NAME*</c> borrowed from the request.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_REQ_get_subject_name(X509ReqHandle req);
    /// <summary>Sets the public key of a request from a key; the request keeps its own copy.</summary>
    /// <param name="req">The request.</param>
    /// <param name="key">The key.</param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_REQ_set_pubkey(X509ReqHandle req, EvpPkeyHandle key);
    /// <summary>Returns the public key of a request.</summary>
    /// <param name="req">The request.</param>
    /// <returns>An owning handle holding a new reference, invalid when the key cannot be decoded.</returns>
    [LibraryImport(Lib)] internal static partial EvpPkeyHandle X509_REQ_get_pubkey(X509ReqHandle req);
    /// <summary>Adds an extensionRequest attribute holding extensions to a request.</summary>
    /// <param name="req">The request.</param>
    /// <param name="extensions">
    /// The extensions; they are encoded into the request, so the caller still frees them.
    /// </param>
    /// <returns>1 on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_REQ_add_extensions(X509ReqHandle req, BorrowedStack extensions);
    /// <summary>Returns the extensions in the extensionRequest attribute of a request.</summary>
    /// <param name="req">The request.</param>
    /// <returns>
    /// A new stack of new extensions; the caller frees every extension (<see cref="X509_EXTENSION_free"/>) and the
    /// stack. An empty stack when the request has none; zero on error.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint X509_REQ_get_extensions(X509ReqHandle req);
    /// <summary>Signs a request with a private key.</summary>
    /// <param name="req">The request.</param>
    /// <param name="key">The private key.</param>
    /// <param name="md">The digest, e.g. from <see cref="EVP_sha256"/>.</param>
    /// <returns>The signature size in bytes on success, 0 on failure.</returns>
    [LibraryImport(Lib)] internal static partial int X509_REQ_sign(X509ReqHandle req, EvpPkeyHandle key, nint md);
    /// <summary>Verifies the signature of a request with a public key.</summary>
    /// <param name="req">The request.</param>
    /// <param name="key">The public key, normally the request's own.</param>
    /// <returns>1 when the signature is valid, 0 or negative otherwise.</returns>
    [LibraryImport(Lib)] internal static partial int X509_REQ_verify(X509ReqHandle req, EvpPkeyHandle key);
    /// <summary>Returns the NID of the signature algorithm of a request.</summary>
    /// <param name="req">The request.</param>
    /// <returns>The NID, or 0 (<c>NID_undef</c>) when unknown.</returns>
    [LibraryImport(Lib)] internal static partial int X509_REQ_get_signature_nid(X509ReqHandle req);
    /// <summary>Creates an extension from its OpenSSL config text, e.g. "critical,digitalSignature".</summary>
    /// <param name="conf">Zero (no config database, so <c>@section</c> references cannot be used).</param>
    /// <param name="ctx">Zero (no issuer or subject context).</param>
    /// <param name="nid">The extension NID.</param>
    /// <param name="value">The config text.</param>
    /// <returns>
    /// A new extension, which the caller frees with <see cref="X509_EXTENSION_free"/>; zero when the value is invalid.
    /// </returns>
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint X509V3_EXT_nconf_nid(nint conf, nint ctx, int nid, string value);
    /// <summary>Frees an extension.</summary>
    /// <param name="extension">The extension; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void X509_EXTENSION_free(nint extension);
    /// <summary>Returns the type of an extension.</summary>
    /// <param name="extension">The <c>X509_EXTENSION*</c>.</param>
    /// <returns>An <c>ASN1_OBJECT*</c> borrowed from the extension.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_EXTENSION_get_object(nint extension);
    /// <summary>Returns the encoded value of an extension.</summary>
    /// <param name="extension">The <c>X509_EXTENSION*</c>.</param>
    /// <returns>An <c>ASN1_OCTET_STRING*</c> borrowed from the extension.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_EXTENSION_get_data(nint extension);
    /// <summary>Returns whether an extension is marked critical.</summary>
    /// <param name="extension">The <c>X509_EXTENSION*</c>.</param>
    /// <returns>1 when critical, otherwise 0.</returns>
    [LibraryImport(Lib)] internal static partial int X509_EXTENSION_get_critical(nint extension);

    // ---- OCSP (RFC 6960) ----
    /// <summary>OCSP responseStatus "successful": the response carries a basic response.</summary>
    internal const int OCSP_RESPONSE_STATUS_SUCCESSFUL = 0;
    /// <summary>OCSP certificate status "good".</summary>
    internal const int V_OCSP_CERTSTATUS_GOOD = 0;
    /// <summary>OCSP certificate status "revoked".</summary>
    internal const int V_OCSP_CERTSTATUS_REVOKED = 1;
    /// <summary>OCSP certificate status "unknown".</summary>
    internal const int V_OCSP_CERTSTATUS_UNKNOWN = 2;
    /// <summary>
    /// <c>OCSP_basic_verify</c> flag: treat the certificates passed in its <c>certs</c> stack as trusted.
    /// </summary>
    internal const ulong OCSP_TRUSTOTHER = 0x200;
    /// <summary>
    /// <c>OCSP_basic_verify</c> flag: accept a signer chain that ends at any certificate in the store, not only a
    /// self-signed root.
    /// </summary>
    internal const ulong OCSP_PARTIAL_CHAIN = 0x1000;

    /// <summary>
    /// Builds the OCSP CertID of a certificate: hashes of its issuer's name and key, and its serial number.
    /// </summary>
    /// <param name="digest">The hash for the issuer name and key, e.g. from <see cref="EVP_sha1"/>.</param>
    /// <param name="subject">The certificate.</param>
    /// <param name="issuer">The certificate's issuer.</param>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial OcspCertIdHandle OCSP_cert_to_id(nint digest, X509Handle subject, X509Handle issuer);
    /// <summary>Frees an OCSP CertID.</summary>
    /// <param name="id">The CertID; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void OCSP_CERTID_free(nint id);
    /// <summary>Creates an empty OCSP request.</summary>
    /// <returns>An owning handle, invalid on failure.</returns>
    [LibraryImport(Lib)] internal static partial OcspRequestHandle OCSP_REQUEST_new();
    /// <summary>Frees an OCSP request.</summary>
    /// <param name="request">The request; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void OCSP_REQUEST_free(nint request);
    /// <summary>
    /// Adds a CertID to an OCSP request. On success the request owns the CertID, so its handle must then be marked
    /// invalid (<see cref="SafeHandle.SetHandleAsInvalid"/>) instead of freed.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="id">The CertID.</param>
    /// <returns>
    /// An <c>OCSP_ONEREQ*</c> owned by the request, or zero on failure, when the caller still owns the CertID.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint OCSP_request_add0_id(OcspRequestHandle request, OcspCertIdHandle id);
    /// <summary>DER-encodes an OCSP request.</summary>
    /// <param name="request">The request.</param>
    /// <param name="output">
    /// Null to only compute the length; otherwise a pointer to the write cursor, which is advanced past the bytes
    /// written.
    /// </param>
    /// <returns>The encoded length, or 0 or negative on error.</returns>
    [LibraryImport(Lib)] internal static partial int i2d_OCSP_REQUEST(OcspRequestHandle request, byte** output);
    /// <summary>Decodes a DER OCSP response.</summary>
    /// <param name="a">Zero, so a new object is allocated.</param>
    /// <param name="input">Pointer to the read cursor, which is advanced past the bytes consumed.</param>
    /// <param name="length">The number of bytes available.</param>
    /// <returns>An owning handle, invalid when the data is not an OCSP response.</returns>
    [LibraryImport(Lib)] internal static partial OcspResponseHandle d2i_OCSP_RESPONSE(nint a, byte** input, CLong length);
    /// <summary>Frees an OCSP response.</summary>
    /// <param name="response">The response; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void OCSP_RESPONSE_free(nint response);
    /// <summary>Returns the responseStatus of an OCSP response.</summary>
    /// <param name="response">The response.</param>
    /// <returns>
    /// <see cref="OCSP_RESPONSE_STATUS_SUCCESSFUL"/>, or an error status such as tryLater or unauthorized.
    /// </returns>
    [LibraryImport(Lib)] internal static partial int OCSP_response_status(OcspResponseHandle response);
    /// <summary>Decodes the basic response inside an OCSP response.</summary>
    /// <param name="response">The response.</param>
    /// <returns>An owning handle to a new object, invalid when there is no basic response.</returns>
    [LibraryImport(Lib)] internal static partial OcspBasicResponseHandle OCSP_response_get1_basic(OcspResponseHandle response);
    /// <summary>Frees an OCSP basic response.</summary>
    /// <param name="basic">The basic response; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void OCSP_BASICRESP_free(nint basic);
    /// <summary>
    /// Verifies the signature of a basic response and that the signer may sign it: the issuing CA itself, or a
    /// responder certificate the CA issued with the OCSP signing extended key usage.
    /// </summary>
    /// <param name="basic">The basic response.</param>
    /// <param name="certs">Extra certificates for finding the signer and building its chain; borrowed.</param>
    /// <param name="store">The trusted certificates.</param>
    /// <param name="flags"><c>OCSP_*</c> flags, e.g. <see cref="OCSP_TRUSTOTHER"/>.</param>
    /// <returns>1 when the response verifies, 0 or negative otherwise.</returns>
    [LibraryImport(Lib)]
    internal static partial int OCSP_basic_verify(OcspBasicResponseHandle basic, BorrowedStack certs, X509StoreHandle store, CULong flags);
    /// <summary>
    /// Finds the status of one certificate, by CertID, in a basic response. The returned times are borrowed from the
    /// basic response.
    /// </summary>
    /// <param name="basic">The basic response.</param>
    /// <param name="id">The CertID of the certificate.</param>
    /// <param name="status">Receives a <c>V_OCSP_CERTSTATUS_*</c> value.</param>
    /// <param name="reason">Receives the revocation reason, or -1 when none is given.</param>
    /// <param name="revocationTime">Receives the revocation time when the certificate is revoked.</param>
    /// <param name="thisUpdate">Receives the thisUpdate time.</param>
    /// <param name="nextUpdate">Receives the nextUpdate time, or zero when the response has none.</param>
    /// <returns>1 when the response covers the certificate, 0 when it doesn't.</returns>
    [LibraryImport(Lib)]
    internal static partial int OCSP_resp_find_status(OcspBasicResponseHandle basic, OcspCertIdHandle id, int* status, int* reason,
        nint* revocationTime, nint* thisUpdate, nint* nextUpdate);
    /// <summary>Returns the producedAt time of a basic response.</summary>
    /// <param name="basic">The basic response.</param>
    /// <returns>An <c>ASN1_GENERALIZEDTIME*</c> borrowed from the basic response.</returns>
    [LibraryImport(Lib)] internal static partial nint OCSP_resp_get0_produced_at(OcspBasicResponseHandle basic);

    // ---- CRL ----
    /// <summary>Decodes a DER CRL.</summary>
    /// <param name="a">Zero, so a new object is allocated.</param>
    /// <param name="input">Pointer to the read cursor, which is advanced past the bytes consumed.</param>
    /// <param name="length">The number of bytes available.</param>
    /// <returns>An owning handle, invalid when the data is not a CRL.</returns>
    [LibraryImport(Lib)] internal static partial X509CrlHandle d2i_X509_CRL(nint a, byte** input, CLong length);
    /// <summary>Reads one PEM CRL from a BIO.</summary>
    /// <param name="bio">The BIO to read from.</param>
    /// <param name="x">Zero, so a new object is allocated.</param>
    /// <param name="cb">Passphrase callback; zero for OpenSSL's default callback.</param>
    /// <param name="passphrase">
    /// The NUL-terminated passphrase the default callback uses for a PEM block marked as encrypted. With zero, it
    /// prompts on the console, so a buffer (possibly empty) is always passed.
    /// </param>
    /// <returns>An owning handle, invalid when no CRL could be read.</returns>
    [LibraryImport(Lib)] internal static partial X509CrlHandle PEM_read_bio_X509_CRL(BioHandle bio, nint x, nint cb, byte* passphrase);
    /// <summary>Frees a CRL.</summary>
    /// <param name="crl">The CRL; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void X509_CRL_free(nint crl);
    /// <summary>Verifies the signature of a CRL with the issuer's public key.</summary>
    /// <param name="crl">The CRL.</param>
    /// <param name="key">The public key of the CRL issuer.</param>
    /// <returns>1 when the signature is valid, 0 or negative otherwise.</returns>
    [LibraryImport(Lib)] internal static partial int X509_CRL_verify(X509CrlHandle crl, EvpPkeyHandle key);
    /// <summary>Returns the issuer name of a CRL.</summary>
    /// <param name="crl">The CRL.</param>
    /// <returns>An <c>X509_NAME*</c> borrowed from the CRL.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_CRL_get_issuer(X509CrlHandle crl);
    /// <summary>Returns the thisUpdate time of a CRL (lastUpdate in OpenSSL's naming).</summary>
    /// <param name="crl">The CRL.</param>
    /// <returns>An <c>ASN1_TIME*</c> borrowed from the CRL.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_CRL_get0_lastUpdate(X509CrlHandle crl);
    /// <summary>Returns the nextUpdate time of a CRL.</summary>
    /// <param name="crl">The CRL.</param>
    /// <returns>An <c>ASN1_TIME*</c> borrowed from the CRL, or zero when absent.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_CRL_get0_nextUpdate(X509CrlHandle crl);
    /// <summary>Returns the revoked certificate entries of a CRL.</summary>
    /// <param name="crl">The CRL.</param>
    /// <returns>A <c>STACK_OF(X509_REVOKED)*</c> borrowed from the CRL, or zero when it lists none.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_CRL_get_REVOKED(X509CrlHandle crl);
    /// <summary>Looks up a certificate, by issuer and serial number, in a CRL.</summary>
    /// <param name="crl">The CRL.</param>
    /// <param name="revoked">Receives the matching <c>X509_REVOKED*</c>, borrowed from the CRL.</param>
    /// <param name="x">The certificate.</param>
    /// <returns>1 when listed; 2 when listed with reason removeFromCRL (in a delta CRL); 0 when not listed.</returns>
    [LibraryImport(Lib)] internal static partial int X509_CRL_get0_by_cert(X509CrlHandle crl, nint* revoked, X509Handle x);
    /// <summary>Finds and decodes a CRL extension by NID.</summary>
    /// <param name="crl">The CRL.</param>
    /// <param name="nid">The extension NID, e.g. <see cref="NID_crl_number"/>.</param>
    /// <param name="critical">Receives whether the extension is critical; null to ignore.</param>
    /// <param name="index">
    /// The search position; null to search all extensions and treat a duplicate as an error.
    /// </param>
    /// <returns>
    /// The decoded value (e.g. an <c>ASN1_INTEGER*</c> for the CRL Number), which the caller frees; zero when absent.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint X509_CRL_get_ext_d2i(X509CrlHandle crl, int nid, int* critical, int* index);
    /// <summary>Returns the number of extensions in a CRL.</summary>
    /// <param name="crl">The CRL.</param>
    /// <returns>The number of extensions.</returns>
    [LibraryImport(Lib)] internal static partial int X509_CRL_get_ext_count(X509CrlHandle crl);
    /// <summary>Returns the CRL extension at an index.</summary>
    /// <param name="crl">The CRL.</param>
    /// <param name="location">The extension index.</param>
    /// <returns>An <c>X509_EXTENSION*</c> borrowed from the CRL, or zero when out of range.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_CRL_get_ext(X509CrlHandle crl, int location);
    /// <summary>Finds the next extension of a CRL with a given NID.</summary>
    /// <param name="crl">The CRL.</param>
    /// <param name="nid">The extension NID.</param>
    /// <param name="lastPosition">The index to search after; -1 to start at the beginning.</param>
    /// <returns>The extension index, or negative when not found.</returns>
    [LibraryImport(Lib)] internal static partial int X509_CRL_get_ext_by_NID(X509CrlHandle crl, int nid, int lastPosition);
    /// <summary>Returns the revocation date of a CRL entry.</summary>
    /// <param name="revoked">The <c>X509_REVOKED*</c>.</param>
    /// <returns>An <c>ASN1_TIME*</c> borrowed from the entry.</returns>
    [LibraryImport(Lib)] internal static partial nint X509_REVOKED_get0_revocationDate(nint revoked);
    /// <summary>Finds and decodes a CRL entry extension by NID, e.g. the reason code.</summary>
    /// <param name="revoked">The <c>X509_REVOKED*</c>.</param>
    /// <param name="nid">The extension NID, e.g. <see cref="NID_crl_reason"/>.</param>
    /// <param name="critical">Receives whether the extension is critical; null to ignore.</param>
    /// <param name="index">
    /// The search position; null to search all extensions and treat a duplicate as an error.
    /// </param>
    /// <returns>
    /// The decoded value (e.g. an <c>ASN1_ENUMERATED*</c> for the reason code), which the caller frees; zero when
    /// absent.
    /// </returns>
    [LibraryImport(Lib)] internal static partial nint X509_REVOKED_get_ext_d2i(nint revoked, int nid, int* critical, int* index);
    /// <summary>Returns the value of an ASN.1 ENUMERATED.</summary>
    /// <param name="value">The <c>ASN1_ENUMERATED*</c>.</param>
    /// <returns>The value, or -1 on error.</returns>
    [LibraryImport(Lib)] internal static partial CLong ASN1_ENUMERATED_get(nint value);
    /// <summary>Frees an ASN.1 ENUMERATED.</summary>
    /// <param name="value">The value; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void ASN1_ENUMERATED_free(nint value);
    /// <summary>Frees an ASN.1 INTEGER.</summary>
    /// <param name="value">The value; zero is ignored.</param>
    [LibraryImport(Lib)] internal static partial void ASN1_INTEGER_free(nint value);
}
