using System.Globalization;
using System.Numerics;
using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Revocation;

/// <summary>Builds OCSP requests and validates OCSP responses with OpenSSL (RFC 6960).</summary>
internal static unsafe class OcspClient
{
    /// <summary>The clock difference allowed between this computer and the responder.</summary>
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How old a "good" response without a nextUpdate may be. Such a response never expires by itself, so without a
    /// limit a server could staple one from before its certificate was revoked for ever.
    /// </summary>
    private static readonly TimeSpan MaxAgeWithoutNextUpdate = TimeSpan.FromDays(7);

    /// <summary>
    /// Builds a DER encoded OCSP request with a SHA-1 CertID (RFC 5019). No nonce is sent, matching browsers and
    /// Windows: many responders serve pre-signed responses, and some reject requests that contain a nonce.
    /// </summary>
    /// <param name="certificate">The certificate to ask about.</param>
    /// <param name="issuer">The certificate of the CA that issued it.</param>
    /// <returns>The DER encoded request.</returns>
    /// <exception cref="OpenSslException">OpenSSL could not build or encode the request.</exception>
    internal static byte[] CreateRequest(OsslCertificate certificate, OsslCertificate issuer)
    {
        LibCrypto.ERR_clear_error();
        using var request = LibCrypto.OCSP_REQUEST_new();
        using var id = LibCrypto.OCSP_cert_to_id(LibCrypto.EVP_sha1(), certificate.Handle, issuer.Handle);
        if (request.IsInvalid || id.IsInvalid || LibCrypto.OCSP_request_add0_id(request, id) == 0)
        {
            throw OpenSslException.FromErrorQueue("Unable to build the OCSP request");
        }

        // The request now owns the CertID, so it must not be freed here.
        id.SetHandleAsInvalid();

        var length = LibCrypto.i2d_OCSP_REQUEST(request, null);
        if (length <= 0)
        {
            throw OpenSslException.FromErrorQueue("Unable to encode the OCSP request");
        }

        var buffer = new byte[length];
        fixed (byte* p = buffer)
        {
            var cursor = p;
            LibCrypto.i2d_OCSP_REQUEST(request, &cursor);
        }

        return buffer;
    }

    /// <summary>
    /// Validates an OCSP response for <paramref name="certificate"/>: the response status, the signature by the issuing
    /// CA (or a responder it delegated to), that it covers this certificate, and its freshness.
    /// </summary>
    /// <param name="der">The DER encoded response.</param>
    /// <param name="certificate">The certificate the response should be about.</param>
    /// <param name="issuerChain">The issuing CA certificate first, then the rest of the chain above it.</param>
    /// <param name="method">How the response was obtained (stapled or from a responder).</param>
    /// <param name="source">Where the response came from, for the report.</param>
    /// <param name="now">The time the response must be current at, with <see cref="ClockSkew"/> of tolerance.</param>
    /// <returns>
    /// The attempt: Good or Revoked when the response is trustworthy, otherwise Unknown with the reason.
    /// </returns>
    internal static RevocationAttempt Evaluate(byte[] der, OsslCertificate certificate, IReadOnlyList<OsslCertificate> issuerChain,
        RevocationMethod method, string source, DateTimeOffset now)
    {
        RevocationAttempt Fail(string message) => new(method, source, RevocationStatus.Unknown, message);

        var issuer = issuerChain[0];
        LibCrypto.ERR_clear_error();
        try
        {
            OcspResponseHandle response;
            fixed (byte* p = der)
            {
                var cursor = p;
                response = LibCrypto.d2i_OCSP_RESPONSE(0, &cursor, new CLong(der.Length));
            }

            using (response)
            {
                if (response.IsInvalid)
                {
                    return Fail("The reply is not a valid OCSP response");
                }

                var responseStatus = LibCrypto.OCSP_response_status(response);
                if (responseStatus != LibCrypto.OCSP_RESPONSE_STATUS_SUCCESSFUL)
                {
                    return Fail(DescribeResponseStatus(responseStatus));
                }

                using var basic = LibCrypto.OCSP_response_get1_basic(response);
                if (basic.IsInvalid)
                {
                    return Fail("The OCSP response contains no status information");
                }

                if (!VerifySignature(basic, issuerChain, out var verifyError))
                {
                    return Fail("The response is not signed by the CA or by an OCSP responder the CA authorized" + verifyError);
                }

                int status = 0, reason = -1;
                nint revokedAt = 0, thisUpdate = 0, nextUpdate = 0;
                var found = false;
                foreach (var digest in new[] { LibCrypto.EVP_sha1(), LibCrypto.EVP_sha256() })
                {
                    using var id = LibCrypto.OCSP_cert_to_id(digest, certificate.Handle, issuer.Handle);
                    if (!id.IsInvalid && LibCrypto.OCSP_resp_find_status(basic, id, &status, &reason, &revokedAt, &thisUpdate, &nextUpdate) == 1)
                    {
                        found = true;
                        break;
                    }
                }

                if (!found)
                {
                    return Fail("The response does not cover this certificate");
                }

                var produced = OsslNative.Asn1TimeToDateTime(thisUpdate);
                DateTimeOffset? next = nextUpdate == 0 ? null : OsslNative.Asn1TimeToDateTime(nextUpdate);
                // The checks of OpenSSL's OCSP_check_validity, made against the given time rather than the clock: not
                // produced in the future, not expired, and not expiring before it was produced. A response without an
                // expiry time must also be recent (OCSP_check_validity's maxsec).
                var tooOld = next is null && produced < now - MaxAgeWithoutNextUpdate - ClockSkew;
                var fresh = produced <= now + ClockSkew && !tooOld && (next is not { } nextTime || (nextTime >= now - ClockSkew && nextTime >= produced));

                switch (status)
                {
                    case LibCrypto.V_OCSP_CERTSTATUS_REVOKED:
                        // Revocation is permanent, so even an out-of-date "revoked" answer is conclusive.
                        var when = OsslNative.Asn1TimeToDateTime(revokedAt);
                        return new RevocationAttempt(method, source, RevocationStatus.Revoked, $"Revoked on {RevocationText.DateTime(when)}")
                        {
                            RevokedAt = when,
                            ReasonCode = reason >= 0 ? reason : null,
                            ThisUpdate = produced,
                            NextUpdate = next,
                        };

                    case LibCrypto.V_OCSP_CERTSTATUS_GOOD when !fresh:
                        var stale = next is { } expiry && expiry < produced
                            ? $"The response is invalid (it expires {RevocationText.DateTime(expiry)}, before it was produced)"
                            : next is { } expired && expired < now - ClockSkew
                            ? $"The response is out of date (it expired {RevocationText.DateTime(expired)})"
                            : tooOld
                            ? $"The response is out of date (it has no expiry time and was produced {RevocationText.DateTime(produced)}, more than {MaxAgeWithoutNextUpdate.TotalDays:0} days ago)"
                            : $"The response is not valid yet (produced {RevocationText.DateTime(produced)}); check this computer's clock";
                        return Fail(stale) with { ThisUpdate = produced, NextUpdate = next };

                    case LibCrypto.V_OCSP_CERTSTATUS_GOOD:
                        return new RevocationAttempt(method, source, RevocationStatus.Good,
                            next is { } until ? $"Good (valid until {RevocationText.DateTime(until)})" : "Good")
                        {
                            ThisUpdate = produced,
                            NextUpdate = next,
                        };

                    default:
                        return Fail("The responder does not recognize this certificate (status \"unknown\"); it may not have been issued by this CA");
                }
            }
        }
        finally
        {
            LibCrypto.ERR_clear_error();
        }
    }

    /// <summary>
    /// Verifies that the response is signed by the issuing CA itself or by a responder it delegated to.
    /// </summary>
    /// <param name="basic">The basic OCSP response.</param>
    /// <param name="issuerChain">The issuing CA certificate first, then the rest of the chain above it.</param>
    /// <param name="error">The last OpenSSL error when verification fails, formatted to end a sentence; otherwise
    /// empty.</param>
    /// <returns>True when the signature is valid and the signer is authorized.</returns>
    private static bool VerifySignature(OcspBasicResponseHandle basic, IReadOnlyList<OsslCertificate> issuerChain, out string error)
    {
        // Only the issuing CA's certificate is passed as a known signer (OCSP_TRUSTOTHER, which skips OpenSSL's
        // responder authorization check), so a response it signed itself is accepted after the signature check. Any
        // other signer, including the CAs above it (which are only in the store), must be a delegated responder: it
        // must chain to the issuing CA and carry the OCSP-signing EKU (RFC 6960 §4.2.2.2). Whether the CA itself is
        // trusted is judged by the chain analysis.
        using var store = LibCrypto.X509_STORE_new();
        using var certs = BorrowedStack.Create();
        if (store.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to create X509_STORE");
        }

        foreach (var certificate in issuerChain)
        {
            LibCrypto.X509_STORE_add_cert(store, certificate.Handle);
        }

        certs.Push(issuerChain[0].Handle);

        LibCrypto.ERR_clear_error();
        var ok = LibCrypto.OCSP_basic_verify(basic, certs, store,
            new CULong((nuint)(LibCrypto.OCSP_TRUSTOTHER | LibCrypto.OCSP_PARTIAL_CHAIN))) == 1;
        var errors = OpenSslException.DrainErrors();
        error = ok || errors.Count == 0 ? string.Empty : $" (OpenSSL: {OpenSslException.Simplify(errors[^1])})";
        GC.KeepAlive(issuerChain);
        return ok;
    }

    /// <summary>Describes an unsuccessful OCSP response status (RFC 6960) for the report.</summary>
    private static string DescribeResponseStatus(int status) => status switch
    {
        1 => "The responder rejected the request as malformed",
        2 => "The responder reported an internal error",
        3 => "The responder is busy (\"try later\")",
        5 => "The responder only accepts signed requests",
        6 => "The responder is not authoritative for this certificate (\"unauthorized\")",
        _ => $"The responder returned error status {status}",
    };
}

/// <summary>Validates a CRL with OpenSSL and looks a certificate up in it (RFC 5280).</summary>
internal static unsafe class CrlEvaluator
{
    /// <summary>The clock difference allowed between this computer and the CA.</summary>
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Validates a CRL (its issuer, signature, delta CRL numbering, critical extensions, scope and dates) and looks the
    /// certificate up in it.
    /// </summary>
    /// <param name="data">The CRL, DER or PEM.</param>
    /// <param name="certificate">The certificate to look up.</param>
    /// <param name="issuer">The certificate of the CA that issued it, which must also have issued the CRL.</param>
    /// <param name="method">Whether this is the complete CRL or a delta CRL.</param>
    /// <param name="source">The URL the CRL was downloaded from.</param>
    /// <param name="now">The time the CRL's dates are checked against.</param>
    /// <param name="baseCrl">For a delta CRL (<see cref="RevocationMethod.DeltaCrl"/>): the attempt with the complete
    /// CRL it is applied to.</param>
    /// <returns>
    /// The attempt: Good or Revoked when the CRL is trustworthy and current, otherwise Unknown with the reason.
    /// </returns>
    internal static RevocationAttempt Evaluate(byte[] data, OsslCertificate certificate, OsslCertificate issuer,
        RevocationMethod method, string source, DateTimeOffset now, RevocationAttempt? baseCrl = null)
    {
        RevocationAttempt Fail(string message) => new(method, source, RevocationStatus.Unknown, message);

        LibCrypto.ERR_clear_error();
        try
        {
            using var crl = Parse(data);
            if (crl.IsInvalid)
            {
                return Fail("The download is not a valid CRL");
            }

            var crlIssuer = LibCrypto.X509_CRL_get_issuer(crl);
            if (LibCrypto.X509_NAME_cmp(crlIssuer, LibCrypto.X509_get_subject_name(issuer.Handle)) != 0)
            {
                var publisher = OsslNative.NameParts(crlIssuer).LastOrDefault(p => p.Key == "CN").Value ?? OsslNative.NameToString(crlIssuer);
                return Fail($"The CRL was published by '{publisher}', not by '{issuer.Info.DisplayName}'");
            }

            using (var key = LibCrypto.X509_get_pubkey(issuer.Handle))
            {
                if (key.IsInvalid || LibCrypto.X509_CRL_verify(crl, key) != 1)
                {
                    return Fail("The CRL's signature does not verify with the issuing CA's key");
                }
            }

            var lastUpdate = OsslNative.Asn1TimeToDateTime(LibCrypto.X509_CRL_get0_lastUpdate(crl));
            var nextPointer = LibCrypto.X509_CRL_get0_nextUpdate(crl);
            DateTimeOffset? nextUpdate = nextPointer == 0 ? null : OsslNative.Asn1TimeToDateTime(nextPointer);
            var revokedList = LibCrypto.X509_CRL_get_REVOKED(crl);
            var entries = revokedList == 0 ? 0 : LibCrypto.OPENSSL_sk_num(revokedList);
            var crlNumber = ReadNumber(crl, LibCrypto.NID_crl_number);
            var deltaBase = ReadNumber(crl, LibCrypto.NID_delta_crl);

            // RFC 5280 §5.2.4: a delta CRL only lists the changes since its base CRL, so it cannot stand in for the
            // complete CRL, and it only updates a complete CRL whose number is at least its base CRL number and lower
            // than its own number.
            if (method != RevocationMethod.DeltaCrl && deltaBase is not null)
            {
                return Fail("This is a delta CRL, which only lists changes, not the complete CRL");
            }

            if (method == RevocationMethod.DeltaCrl)
            {
                if (deltaBase is not { } applies)
                {
                    return Fail("Not a delta CRL (it has no Delta CRL Indicator)");
                }

                if (baseCrl?.CrlNumber is not { } baseNumber)
                {
                    return Fail("The CRL has no CRL number, so this delta CRL can't be matched to it");
                }

                if (baseNumber < applies)
                {
                    return Fail(string.Create(CultureInfo.InvariantCulture,
                        $"The delta CRL updates CRL number {applies} or later, but the CRL is number {baseNumber}"));
                }

                if (crlNumber is not { } number || number <= baseNumber)
                {
                    return Fail(string.Create(CultureInfo.InvariantCulture,
                        $"The delta CRL (number {crlNumber?.ToString(CultureInfo.InvariantCulture) ?? "missing"}) is not newer than the CRL (number {baseNumber})"));
                }
            }

            // RFC 5280 §5.2: a critical extension CertCheck does not understand may limit what the CRL covers.
            if (UnsupportedCriticalExtension(crl) is { } unsupported)
            {
                return Fail($"The CRL has a critical extension CertCheck doesn't support ({unsupported}), so it can't be relied on");
            }

            var issuingPoint = ExtensionText(crl, LibCrypto.NID_issuing_distribution_point);
            if (issuingPoint == string.Empty)
            {
                return Fail("The CRL's Issuing Distribution Point extension can't be read");
            }

            // The pointers to this CRL: the certificate's CRL Distribution Points, plus for a delta CRL the Freshest CRL
            // of the certificate and of the complete CRL.
            var scope = CrlScope.ParseIssuing(issuingPoint);
            var points = CrlScope.ParsePoints(certificate.ExtensionText(LibCrypto.NID_crl_distribution_points));
            if (method == RevocationMethod.DeltaCrl)
            {
                points = [.. points, .. CrlScope.ParsePoints(certificate.ExtensionText(LibCrypto.NID_freshest_crl)), .. baseCrl?.FreshestCrl ?? []];
            }

            // Where this CRL says its delta CRL is (RFC 5280 §5.2.6).
            var freshest = CrlScope.ParsePoints(ExtensionText(crl, LibCrypto.NID_freshest_crl));

            var isCa = certificate.Info.BasicConstraints?.StartsWith("CA:TRUE", StringComparison.Ordinal) == true;
            if (CrlScope.OutOfScope(scope, points, isCa) is { } outOfScope)
            {
                return Fail(outOfScope);
            }

            nint entry = 0;
            var lookup = LibCrypto.X509_CRL_get0_by_cert(crl, &entry, certificate.Handle);
            if (lookup == 1 && entry != 0)
            {
                // Listed: revoked, even when the CRL itself is out of date, since revocation is permanent.
                var when = OsslNative.Asn1TimeToDateTime(LibCrypto.X509_REVOKED_get0_revocationDate(entry));
                return new RevocationAttempt(method, source, RevocationStatus.Revoked, $"Listed as revoked on {RevocationText.DateTime(when)}")
                {
                    RevokedAt = when,
                    ReasonCode = ReadReason(entry),
                    ThisUpdate = lastUpdate,
                    NextUpdate = nextUpdate,
                    CrlNumber = crlNumber,
                    FreshestCrl = freshest,
                };
            }

            // Anything else depends on the CRL being current, including a hold's release: an old delta CRL could lift a
            // newer hold.
            if (nextUpdate is { } expiry && expiry < now - ClockSkew)
            {
                var listing = lookup == 2 ? "Released from hold" : "Not listed";
                return Fail($"{listing}, but the CRL is out of date (its next update was due {RevocationText.DateTime(expiry)})") with
                {
                    ThisUpdate = lastUpdate,
                    NextUpdate = nextUpdate,
                };
            }

            if (lastUpdate > now + ClockSkew)
            {
                return Fail($"The CRL is not valid until {RevocationText.DateTime(lastUpdate)}; check this computer's clock");
            }

            if (CrlScope.CoversOnlySomeReasons(scope, points, source))
            {
                var listing = lookup == 2 ? "Released from hold" : "Not listed";
                return Fail($"{listing}, but the CRL only covers some revocation reasons, so the certificate may be revoked on another CRL") with
                {
                    ThisUpdate = lastUpdate,
                    NextUpdate = nextUpdate,
                };
            }

            if (lookup == 2)
            {
                // A removeFromCRL entry (delta CRLs only): a certificate hold has been released.
                return new RevocationAttempt(method, source, RevocationStatus.Good, "Released from hold (removeFromCRL)")
                {
                    ReasonCode = 8,
                    ThisUpdate = lastUpdate,
                    NextUpdate = nextUpdate,
                    CrlNumber = crlNumber,
                };
            }

            return new RevocationAttempt(method, source, RevocationStatus.Good,
                $"Not listed ({entries} revoked {(entries == 1 ? "entry" : "entries")}, published {RevocationText.DateTime(lastUpdate)})")
            {
                ThisUpdate = lastUpdate,
                NextUpdate = nextUpdate,
                CrlNumber = crlNumber,
                FreshestCrl = freshest,
            };
        }
        finally
        {
            GC.KeepAlive(issuer);
            GC.KeepAlive(certificate);
            LibCrypto.ERR_clear_error();
        }
    }

    /// <summary>
    /// Parses a CRL in PEM form (when a PEM header appears in its first 4 KiB) or DER form; the handle is invalid when
    /// the data is not a CRL.
    /// </summary>
    private static X509CrlHandle Parse(byte[] data)
    {
        if (data.AsSpan(0, Math.Min(data.Length, 4096)).IndexOf("-----BEGIN X509 CRL-----"u8) >= 0)
        {
            using var bio = MemoryBio.FromBytes(data);

            // An empty passphrase, so OpenSSL never prompts on a console when the PEM headers say it is encrypted.
            byte passphrase = 0;
            return LibCrypto.PEM_read_bio_X509_CRL(bio, 0, 0, &passphrase);
        }

        fixed (byte* p = data)
        {
            var cursor = p;
            return LibCrypto.d2i_X509_CRL(0, &cursor, new CLong(data.Length));
        }
    }

    /// <summary>
    /// Returns a CRL extension as OpenSSL prints it; null when the CRL lacks it, empty when it cannot be printed.
    /// </summary>
    private static string? ExtensionText(X509CrlHandle crl, int nid)
    {
        var location = LibCrypto.X509_CRL_get_ext_by_NID(crl, nid, -1);
        var extension = location < 0 ? 0 : LibCrypto.X509_CRL_get_ext(crl, location);
        if (extension == 0)
        {
            return null;
        }

        var text = MemoryBio.Capture(bio => LibCrypto.X509V3_EXT_print(bio, extension, new CULong(0), 0));
        return string.IsNullOrWhiteSpace(text) ? string.Empty : text;
    }

    /// <summary>
    /// Returns the name of the first critical CRL extension that is not one of those handled here, if any.
    /// </summary>
    private static string? UnsupportedCriticalExtension(X509CrlHandle crl)
    {
        var count = LibCrypto.X509_CRL_get_ext_count(crl);
        for (var i = 0; i < count; i++)
        {
            var extension = LibCrypto.X509_CRL_get_ext(crl, i);
            if (extension == 0 || LibCrypto.X509_EXTENSION_get_critical(extension) <= 0)
            {
                continue;
            }

            var type = LibCrypto.X509_EXTENSION_get_object(extension);
            if (LibCrypto.OBJ_obj2nid(type) is not (LibCrypto.NID_issuing_distribution_point or LibCrypto.NID_delta_crl
                or LibCrypto.NID_crl_number or LibCrypto.NID_authority_key_identifier or LibCrypto.NID_freshest_crl))
            {
                return OsslNative.ObjectShortName(type);
            }
        }

        return null;
    }

    /// <summary>
    /// Reads an INTEGER CRL extension: the CRL Number, or the base CRL number of a Delta CRL Indicator.
    /// </summary>
    private static BigInteger? ReadNumber(X509CrlHandle crl, int nid)
    {
        var value = LibCrypto.X509_CRL_get_ext_d2i(crl, nid, null, null);
        if (value == 0)
        {
            return null;
        }

        try
        {
            var bn = LibCrypto.ASN1_INTEGER_to_BN(value, 0);
            if (bn == 0)
            {
                return null;
            }

            try
            {
                var hex = OsslNative.BignumToHex(bn);
                var magnitude = BigInteger.Parse("0" + hex.TrimStart('-'), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                return hex.StartsWith('-') ? -magnitude : magnitude;
            }
            finally
            {
                LibCrypto.BN_free(bn);
            }
        }
        finally
        {
            LibCrypto.ASN1_INTEGER_free(value);
        }
    }

    /// <summary>Reads the CRLReason code of a revoked entry, or null when it has none.</summary>
    private static int? ReadReason(nint entry)
    {
        var value = LibCrypto.X509_REVOKED_get_ext_d2i(entry, LibCrypto.NID_crl_reason, null, null);
        if (value == 0)
        {
            return null;
        }

        try
        {
            return (int)LibCrypto.ASN1_ENUMERATED_get(value).Value;
        }
        finally
        {
            LibCrypto.ASN1_ENUMERATED_free(value);
        }
    }
}
