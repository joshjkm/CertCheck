using CertCheck.Core.Certificates;

namespace CertCheck.Core.Analysis;

/// <summary>Severity of a finding, ordered from best to worst.</summary>
public enum Severity
{
    /// <summary>A check passed.</summary>
    Ok = 0,
    /// <summary>Information or optional advice; not a problem.</summary>
    Info = 1,
    /// <summary>A problem that affects some clients or should be fixed.</summary>
    Warning = 2,
    /// <summary>A problem that makes clients fail or reject the configuration.</summary>
    Error = 3,
}

/// <summary>Stable identifier of the kind of a <see cref="Finding"/>, used by tests and UI hints.</summary>
public enum FindingCode
{
    // Certificate chain, private key, input, TLS and revocation.
    /// <summary>The private key matches the end-entity certificate.</summary>
    KeyMatches,
    /// <summary>The private key matches none of the supplied certificates.</summary>
    KeyMismatch,
    /// <summary>No private key was supplied with the certificates.</summary>
    KeyMissing,
    /// <summary>The private key fails OpenSSL's pairwise consistency check.</summary>
    KeyInconsistent,
    /// <summary>The private key belongs to a supplied CA certificate rather than the end-entity certificate.</summary>
    KeyMatchesOtherCertificate,
    /// <summary>No certificate was supplied or sent by the server.</summary>
    NoCertificates,
    /// <summary>The same certificate was supplied or sent more than once.</summary>
    DuplicateCertificate,
    /// <summary>The certificates are not in chain order (each followed by its issuer).</summary>
    OrderIncorrect,
    /// <summary>The certificates are in chain order.</summary>
    OrderCorrect,
    /// <summary>A supplied certificate is not part of the chain.</summary>
    UnrelatedCertificate,
    /// <summary>Another version of a CA in the chain (e.g. cross-signed), or a certificate above one.</summary>
    CrossSignedExtra,
    /// <summary>A CA certificate with the name of one in the chain, whose key didn't sign the certificate below it.</summary>
    SameNameDifferentKey,
    /// <summary>An issuer the chain needs was not supplied and is not a trusted root.</summary>
    MissingIntermediate,
    /// <summary>The chain has more issuers than CertCheck follows, so its root was not reached.</summary>
    ChainTooLong,
    /// <summary>A certificate with the issuer's name whose key didn't sign the certificate below it.</summary>
    WrongIssuerCertificate,
    /// <summary>A certificate's Authority Key Identifier doesn't match its issuer's Subject Key Identifier.</summary>
    KeyIdentifierMismatch,
    /// <summary>A certificate that issued another is not marked as a CA (Basic Constraints CA:TRUE).</summary>
    IssuerNotCa,
    /// <summary>
    /// An issuer's Key Usage extension doesn't allow certificate signing, or its Extended Key Usage doesn't allow TLS server
    /// certificates, which the end-entity certificate is.
    /// </summary>
    IssuerCannotSign,
    /// <summary>The chain exceeds a CA certificate's path length limit (Basic Constraints pathlen).</summary>
    PathLengthExceeded,
    /// <summary>A root certificate was supplied or is sent by the server.</summary>
    RootIncluded,
    /// <summary>The chain ends at a root this computer trusts.</summary>
    RootTrusted,
    /// <summary>
    /// The chain is complete, but this computer doesn't trust its root, or not for TLS server certificates.
    /// </summary>
    RootNotTrusted,
    /// <summary>This computer trusts the chain's root, but Mozilla's root list doesn't include it.</summary>
    RootNotInPublicList,
    /// <summary>The chain reaches a root.</summary>
    ChainComplete,
    /// <summary>A certificate has expired.</summary>
    Expired,
    /// <summary>A certificate is not yet valid.</summary>
    NotYetValid,
    /// <summary>A certificate expires within the warning period.</summary>
    ExpiringSoon,
    /// <summary>The end-entity certificate is within its validity period.</summary>
    Valid,
    /// <summary>A certificate is signed with MD5 or SHA-1.</summary>
    WeakSignature,
    /// <summary>A certificate has a small RSA or EC key.</summary>
    WeakKey,
    /// <summary>The end-entity certificate is a CA certificate.</summary>
    LeafIsCa,
    /// <summary>The end-entity certificate has no DNS or IP address Subject Alternative Names.</summary>
    NoSubjectAltNames,
    /// <summary>The end-entity certificate's Extended Key Usage doesn't include TLS server authentication.</summary>
    NotForServerAuth,
    /// <summary>The end-entity certificate is valid for a requested host name.</summary>
    HostnameMatch,
    /// <summary>The end-entity certificate is not valid for a requested host name.</summary>
    HostnameMismatch,
    /// <summary>OpenSSL's verifier built and verified the chain to a trusted root.</summary>
    OpenSslVerifyOk,
    /// <summary>OpenSSL's verifier rejected the chain, or accepted it only with an extra trusted root.</summary>
    OpenSslVerifyFailed,
    /// <summary>The end-entity certificate is self-signed.</summary>
    SelfSignedLeaf,
    /// <summary>Part of the input could not be decoded.</summary>
    InputParseError,
    /// <summary>Part of the input was ignored (e.g. a certificate request).</summary>
    InputIgnored,
    /// <summary>The private key is encrypted, and the passphrase is missing or wrong.</summary>
    PassphraseRequired,
    /// <summary>More than one private key was supplied; only the first is used.</summary>
    MultipleKeys,
    /// <summary>The server accepts a deprecated protocol version (RFC 8996).</summary>
    DeprecatedProtocol,
    /// <summary>The server supports neither TLS 1.2 nor TLS 1.3.</summary>
    NoModernProtocol,
    /// <summary>The server doesn't support TLS 1.3.</summary>
    Tls13NotSupported,
    /// <summary>The server supports TLS 1.2 or TLS 1.3.</summary>
    ModernProtocolSupported,
    /// <summary>The server staples an OCSP response.</summary>
    OcspStapled,
    /// <summary>The server doesn't staple an OCSP response.</summary>
    OcspNotStapled,
    /// <summary>The server sent its certificates, but the TLS handshake then failed.</summary>
    HandshakeIncomplete,
    /// <summary>The server accepts a connection only when legacy protocols or ciphers are enabled.</summary>
    LegacyOnly,
    /// <summary>A certificate has been revoked.</summary>
    CertificateRevoked,
    /// <summary>The revocation check confirmed that certificates are not revoked.</summary>
    NotRevoked,
    /// <summary>Whether a certificate is revoked could not be confirmed.</summary>
    RevocationUnknown,
    /// <summary>A certificate lists no OCSP responder and no CRL address.</summary>
    NoRevocationInfo,
    /// <summary>A certificate's revocation status was not checked.</summary>
    RevocationNotChecked,
    /// <summary>The stapled OCSP response is not valid.</summary>
    OcspStapleInvalid,
    /// <summary>The chain's root is explicitly distrusted (e.g. in the Windows Disallowed store).</summary>
    RootDistrusted,
    /// <summary>
    /// The server certificate or an intermediate is explicitly distrusted (e.g. in the Windows Disallowed store).
    /// </summary>
    CertificateDistrusted,

    // DNS lookup.
    /// <summary>The server returned records of the queried type.</summary>
    DnsAnswer,
    /// <summary>The name exists, but has no records of the queried type.</summary>
    DnsNoRecords,
    /// <summary>The name doesn't exist (NXDOMAIN).</summary>
    DnsNameNotFound,
    /// <summary>The server could not get an answer (SERVFAIL).</summary>
    DnsServerFailure,
    /// <summary>The server refused the query (REFUSED).</summary>
    DnsRefused,
    /// <summary>The server did not respond.</summary>
    DnsNoResponse,
    /// <summary>The server answered with another error response code.</summary>
    DnsQueryError,
    /// <summary>The answer is authoritative (AA flag set).</summary>
    DnsAuthoritative,
    /// <summary>The server isn't authoritative for the name (AA flag not set, or a referral).</summary>
    DnsNotAuthoritative,
    /// <summary>The server doesn't offer recursion (RA flag not set).</summary>
    DnsRecursionUnavailable,
    /// <summary>The answer was truncated over UDP and the query was repeated over TCP.</summary>
    DnsTruncated,
    /// <summary>Two servers return the same records.</summary>
    DnsAnswersMatch,
    /// <summary>Two servers return different records.</summary>
    DnsAnswersDiffer,

    // E-mail.
    /// <summary>The e-mail domain doesn't exist (NXDOMAIN).</summary>
    EmailDomainNotFound,
    /// <summary>The domain has MX records, and every mail server resolves.</summary>
    MxFound,
    /// <summary>The domain has no MX record and no address to fall back to.</summary>
    MxMissing,
    /// <summary>The domain has no MX record, so senders fall back to its own A/AAAA address.</summary>
    MxImplicit,
    /// <summary>The domain publishes a null MX ("MX 0 .", RFC 7505), alone or mixed with other MX records.</summary>
    NullMx,
    /// <summary>An MX host is an alias (CNAME), which RFC 2181 forbids.</summary>
    MxIsAlias,
    /// <summary>An MX record names an IP address instead of a host.</summary>
    MxIsAddress,
    /// <summary>An MX host has no address.</summary>
    MxHostUnresolved,
    /// <summary>The SPF record is valid.</summary>
    SpfValid,
    /// <summary>The domain has no SPF record.</summary>
    SpfMissing,
    /// <summary>The domain has more than one SPF record.</summary>
    SpfMultiple,
    /// <summary>The SPF record has a syntax error or a term receivers ignore.</summary>
    SpfSyntaxError,
    /// <summary>The SPF record needs more DNS lookups than the 10 SPF allows.</summary>
    SpfTooManyLookups,
    /// <summary>More than 2 of the SPF record's DNS lookups find nothing, the most SPF allows.</summary>
    SpfTooManyVoidLookups,
    /// <summary>The SPF record ends with +all, which allows every server.</summary>
    SpfPermissiveAll,
    /// <summary>The SPF record ends with ?all, which gives no verdict.</summary>
    SpfNeutralAll,
    /// <summary>The SPF record ends with ~all (soft fail).</summary>
    SpfSoftFailAll,
    /// <summary>The SPF record has no "all" mechanism at the end.</summary>
    SpfNoAll,
    /// <summary>The SPF record uses the deprecated "ptr" mechanism.</summary>
    SpfPtr,
    /// <summary>A domain the SPF record refers to has no SPF record, or more than one.</summary>
    SpfIncludeMissing,
    /// <summary>The SPF record has both "all" and redirect=, so redirect= is ignored.</summary>
    SpfRedirectIgnored,
    /// <summary>The SPF record uses macros, which receivers expand per message and so can't be checked.</summary>
    SpfMacros,
    /// <summary>The DMARC policy is enforced (p=quarantine or p=reject).</summary>
    DmarcPolicyEnforced,
    /// <summary>The domain has no DMARC record.</summary>
    DmarcMissing,
    /// <summary>The domain has more than one DMARC record.</summary>
    DmarcMultiple,
    /// <summary>The DMARC record has a syntax error.</summary>
    DmarcSyntaxError,
    /// <summary>The DMARC policy is p=none (monitoring only).</summary>
    DmarcPolicyNone,
    /// <summary>The DMARC policy applies to only part of the failing mail (pct below 100).</summary>
    DmarcPartial,
    /// <summary>Subdomains are only monitored (sp=none).</summary>
    DmarcSubdomainWeaker,
    /// <summary>The domain has no DMARC record of its own and uses its organizational domain's.</summary>
    DmarcInherited,
    /// <summary>The DMARC record requests no aggregate reports (no rua=).</summary>
    DmarcNoReports,
    /// <summary>A report address in another domain authorizes receiving the domain's reports.</summary>
    DmarcReportsAuthorized,
    /// <summary>A report address in another domain doesn't authorize receiving the domain's reports.</summary>
    DmarcReportsUnauthorized,
    /// <summary>The DMARC record has a tag receivers don't know.</summary>
    DmarcUnknownTag,
    /// <summary>A DKIM selector has a valid key.</summary>
    DkimKeyValid,
    /// <summary>A given DKIM selector has no key.</summary>
    DkimNotFound,
    /// <summary>No DKIM key was found at the common selectors.</summary>
    DkimNoneDiscovered,
    /// <summary>A DKIM key is revoked (empty p=).</summary>
    DkimRevoked,
    /// <summary>A DKIM key is in testing mode (t=y).</summary>
    DkimTestMode,
    /// <summary>A DKIM key is too small, or allows only SHA-1.</summary>
    DkimWeakKey,
    /// <summary>A DKIM selector or key record is invalid.</summary>
    DkimInvalid,
    /// <summary>The domain doesn't use MTA-STS.</summary>
    MtaStsNotConfigured,
    /// <summary>MTA-STS is enforced with a valid policy.</summary>
    MtaStsValid,
    /// <summary>The MTA-STS TXT record is invalid, or there is more than one.</summary>
    MtaStsInvalidRecord,
    /// <summary>The MTA-STS policy can't be downloaded, or is served with an invalid certificate.</summary>
    MtaStsPolicyUnavailable,
    /// <summary>The MTA-STS policy file is invalid.</summary>
    MtaStsPolicyInvalid,
    /// <summary>The MTA-STS policy is in testing mode or mode none, so it isn't enforced.</summary>
    MtaStsTesting,
    /// <summary>An MX host isn't covered by the MTA-STS policy.</summary>
    MtaStsMxMismatch,
    /// <summary>TLS reporting (TLS-RPT) is configured.</summary>
    TlsRptValid,
    /// <summary>The domain has no TLS-RPT record.</summary>
    TlsRptMissing,
    /// <summary>The TLS-RPT record is invalid, or there is more than one.</summary>
    TlsRptInvalid,
    /// <summary>A DNS lookup for an e-mail check failed.</summary>
    EmailLookupFailed,

    // Mail server TLS.
    /// <summary>The mail server offered TLS and presented a trusted certificate valid for its name.</summary>
    MailTlsOk,
    /// <summary>The mail server negotiated an outdated TLS version (TLS 1.0 or 1.1).</summary>
    MailTlsOldProtocol,
    /// <summary>A mail server address did not accept a connection, while other addresses did.</summary>
    MailTlsConnectFailed,
    /// <summary>An IPv6 address could not be reached, while an IPv4 address of the same host could.</summary>
    MailTlsIpv6Unreachable,
    /// <summary>The mail server sent no greeting.</summary>
    MailTlsNoGreeting,
    /// <summary>The mail server sent an unexpected greeting.</summary>
    MailTlsBadGreeting,
    /// <summary>The mail server rejected EHLO.</summary>
    MailTlsEhloRejected,
    /// <summary>The mail server doesn't offer STARTTLS.</summary>
    MailTlsStartTlsNotOffered,
    /// <summary>The mail server refused STARTTLS.</summary>
    MailTlsStartTlsRefused,
    /// <summary>The TLS handshake with the mail server failed.</summary>
    MailTlsHandshakeFailed,
    /// <summary>The TLS check of the mail server failed for another reason.</summary>
    MailTlsFailed,
    /// <summary>No mail server accepted a connection on the port, which looks blocked from this network.</summary>
    MailTlsPortBlocked,
    /// <summary>Some addresses of a mail server were not checked, to keep the check's time bounded.</summary>
    MailTlsAddressesSkipped,
    /// <summary>No address of the mail server accepted a connection on the port.</summary>
    MailTlsPortClosed,

    // HTTP redirects.
    /// <summary>A permanent redirect (301 or 308).</summary>
    RedirectPermanent,
    /// <summary>A temporary redirect.</summary>
    RedirectTemporary,
    /// <summary>The first URL answered without redirecting.</summary>
    RedirectMissing,
    /// <summary>A redirect status without a Location header.</summary>
    RedirectNoLocation,
    /// <summary>A Location header that isn't an http:// or https:// URL.</summary>
    RedirectBadLocation,
    /// <summary>The redirects come back to an earlier URL.</summary>
    RedirectLoop,
    /// <summary>The chain has more redirects than the request allows.</summary>
    RedirectTooMany,
    /// <summary>HTTP is redirected to HTTPS.</summary>
    RedirectToHttps,
    /// <summary>A redirect from HTTPS to HTTP.</summary>
    RedirectDowngrade,
    /// <summary>The final page is served over plain HTTP.</summary>
    RedirectInsecureDestination,
    /// <summary>The final page loads successfully.</summary>
    RedirectDestinationOk,
    /// <summary>The final page answers with an error or a status that is neither a page nor a redirect.</summary>
    RedirectDestinationError,
    /// <summary>The chain ends at the expected URL.</summary>
    RedirectExpectedMatch,
    /// <summary>The chain doesn't end at the expected URL, or the expected URL is invalid.</summary>
    RedirectExpectedMismatch,
    /// <summary>The chain takes more than three redirects to reach the final page.</summary>
    RedirectLongChain,
    /// <summary>Requests for a host were sent to a given address instead of the one in DNS.</summary>
    RedirectConnectTo,
    /// <summary>An HTTP request failed.</summary>
    HttpRequestFailed,
    /// <summary>The HTTPS certificate is valid for the host.</summary>
    HttpsCertificateValid,
    /// <summary>The final page sends a Strict-Transport-Security header.</summary>
    HstsEnabled,
    /// <summary>The final page sends no Strict-Transport-Security header.</summary>
    HstsMissing,
    /// <summary>The final page sends Strict-Transport-Security with max-age=0, which turns HSTS off.</summary>
    HstsDisabled,
    /// <summary>The final page's Strict-Transport-Security header has no usable max-age, so browsers ignore it.</summary>
    HstsInvalid,

    // CAA.
    /// <summary>No CAA record restricts issuance for the names.</summary>
    CaaNone,
    /// <summary>CAA allows the certificate's CA to issue.</summary>
    CaaAuthorized,
    /// <summary>CAA doesn't allow the certificate's CA to issue.</summary>
    CaaNotAuthorized,
    /// <summary>CAA allows no CA to issue for the names.</summary>
    CaaNoIssuance,
    /// <summary>A CAA property can't be parsed, so it allows no CA.</summary>
    CaaMalformed,
    /// <summary>A CAA lookup failed.</summary>
    CaaLookupFailed,
    /// <summary>CAA restricts issuance, and whether the certificate's CA is allowed can't be told.</summary>
    CaaIssuerUnknown,
    /// <summary>CAA doesn't apply, because a private CA issued the certificate.</summary>
    CaaPrivateCa,
    /// <summary>CAA further limits issuance by the CA with parameters that can't be verified.</summary>
    CaaParameters,
    /// <summary>Some of the certificate's names were not checked, to keep the check's time bounded.</summary>
    CaaNamesSkipped,

    // DNSSEC.
    /// <summary>The answer validates with DNSSEC from the root trust anchor.</summary>
    DnssecSecure,
    /// <summary>The answer is not signed (DNSSEC insecure).</summary>
    DnssecInsecure,
    /// <summary>DNSSEC validation fails (bogus).</summary>
    DnssecBogus,
    /// <summary>DNSSEC couldn't be checked, or was checked through the zones' own name servers instead.</summary>
    DnssecIndeterminate,
    /// <summary>The DNS server returns no DNSSEC signatures.</summary>
    DnssecNoSignatures,
    /// <summary>A zone is signed, but its parent has no DS record for it.</summary>
    DnssecSignedWithoutDs,
    /// <summary>Signatures expire soon.</summary>
    DnssecSignatureExpiring,
    /// <summary>Signatures expire before cached copies of the records do.</summary>
    DnssecSignatureShorterThanTtl,
    /// <summary>A zone is signed with RSA/SHA-1, which RFC 8624 deprecates.</summary>
    DnssecDeprecatedAlgorithm,
    /// <summary>A zone's DS records or keys use algorithms validators don't support.</summary>
    DnssecUnsupportedAlgorithm,
    /// <summary>A zone's DS records only use SHA-1 digests.</summary>
    DnssecSha1DsOnly,
    /// <summary>A SHA-1 DS record is published next to a SHA-256 one and can be removed.</summary>
    DnssecSha1Ds,
    /// <summary>A DS record matches none of the zone's keys.</summary>
    DnssecStaleDs,
    /// <summary>A DS record points to a key without the SEP flag.</summary>
    DnssecDsNotSep,
    /// <summary>Records aren't signed with every algorithm of the zone's DS records or keys.</summary>
    DnssecAlgorithmNotSigning,
    /// <summary>A zone has an RSA key shorter than 2048 bits.</summary>
    DnssecWeakKey,
    /// <summary>A zone publishes a key with the REVOKE flag (RFC 5011).</summary>
    DnssecRevokedKey,
    /// <summary>NSEC3 uses extra hash iterations (RFC 9276 recommends none).</summary>
    DnssecNsec3Iterations,
    /// <summary>NSEC3 uses a salt (RFC 9276 recommends none).</summary>
    DnssecNsec3Salt,
    /// <summary>NSEC3 opt-out is in use.</summary>
    DnssecNsec3OptOut,
    /// <summary>A zone's CDS records differ from the DS records at its parent.</summary>
    DnssecCdsPending,
    /// <summary>A zone asks its parent to remove its DS records (CDS/CDNSKEY delete, RFC 8078).</summary>
    DnssecCdsDelete,
    /// <summary>A zone's CDS/CDNSKEY records aren't signed.</summary>
    DnssecCdsUnsigned,
    /// <summary>The root zone publishes a key-signing key that isn't one of CertCheck's trust anchors.</summary>
    DnssecUnknownRootKey,
    /// <summary>The zones' own name servers couldn't be reached from this network.</summary>
    DnssecOutboundBlocked,
    /// <summary>A zone's name servers, or some of their addresses, couldn't be reached or weren't checked.</summary>
    DnssecServerUnreachable,
    /// <summary>A name server isn't authoritative for the zone (lame delegation), or none was found.</summary>
    DnssecLameServer,
    /// <summary>A name server doesn't answer over TCP.</summary>
    DnssecServerNoTcp,
    /// <summary>A name server of a signed zone serves records without signatures.</summary>
    DnssecServerNoSignatures,
    /// <summary>A name server serves signatures that don't validate.</summary>
    DnssecServerBadSignatures,
    /// <summary>A name server doesn't publish the key the parent's DS records point to.</summary>
    DnssecServerKeyMismatch,
    /// <summary>The parent and the zone list different name servers.</summary>
    DnssecNsMismatch,
    /// <summary>A zone's name servers serve different SOA serials.</summary>
    DnssecSerialMismatch,
    /// <summary>A zone's name servers serve different DNSKEY sets.</summary>
    DnssecKeySetMismatch,
    /// <summary>None of a zone's name servers has an IPv6 address.</summary>
    DnssecNoIpv6NameServer,

    // DANE (SMTP).
    /// <summary>The mail server's certificate matches its TLSA records.</summary>
    DaneMatch,
    /// <summary>The mail server's certificate doesn't match its TLSA records.</summary>
    DaneNoMatch,
    /// <summary>The mail server doesn't offer STARTTLS, but its TLSA records require it.</summary>
    DaneStartTlsMissing,
    /// <summary>The TLSA lookup for the mail server fails.</summary>
    DaneLookupFailed,
    /// <summary>The mail server's TLSA records are ignored, or used by some senders only, because not everything is DNSSEC-signed.</summary>
    DaneNotApplicable,
    /// <summary>DANE for the mail server, or its TLSA records, couldn't be checked.</summary>
    DaneNotChecked,
    /// <summary>The mail server's addresses fail DNSSEC validation.</summary>
    DaneAddressBogus,
    /// <summary>The mail server's TLSA records are malformed, or none can be used for SMTP.</summary>
    DaneUnusableRecords,
    /// <summary>The TLSA records match whole certificates, so they must change with every renewal.</summary>
    DaneFullCertificate,
    /// <summary>The mail server has a single TLSA record, so a key or CA change can't be prepared in advance.</summary>
    DaneSingleRecord,
    /// <summary>DANE isn't in use: no mail server has TLSA records.</summary>
    DaneNotInUse,
}

/// <summary>A single user-facing observation made by a check.</summary>
/// <param name="Severity">The severity of the observation.</param>
/// <param name="Code">The stable identifier of the kind of observation.</param>
/// <param name="Title">The one-line summary.</param>
/// <param name="Detail">The explanation and, where possible, how to fix the problem.</param>
/// <param name="CertificateFingerprint">
/// The SHA-256 fingerprint of the related certificate, or null when there is none.
/// </param>
public sealed record Finding(Severity Severity, FindingCode Code, string Title, string Detail, string? CertificateFingerprint = null);

/// <summary>Role of a certificate in a chain.</summary>
public enum ChainRole
{
    /// <summary>The end-entity (leaf) certificate.</summary>
    EndEntity,
    /// <summary>An intermediate CA certificate.</summary>
    Intermediate,
    /// <summary>The self-signed root certificate.</summary>
    Root,
}

/// <summary>Where a certificate in a chain came from.</summary>
public enum CertificateSource
{
    /// <summary>Supplied by the user or sent by the server.</summary>
    Provided,

    /// <summary>Not supplied; found in the local trusted root store.</summary>
    TrustStore,

    /// <summary>
    /// Not supplied and not trusted on this computer; found in Mozilla's public root list (curl CA bundle).
    /// </summary>
    PublicRootList,
}

/// <summary>One certificate in the reconstructed chain (end-entity first).</summary>
public sealed record ChainElement
{
    /// <summary>Gets the certificate.</summary>
    public required CertificateInfo Certificate { get; init; }
    /// <summary>Gets the certificate's role in the chain.</summary>
    public required ChainRole Role { get; init; }
    /// <summary>Gets where the certificate came from.</summary>
    public required CertificateSource Source { get; init; }

    /// <summary>
    /// Gets the zero-based position in the input or server order, or null when the certificate wasn't supplied.
    /// </summary>
    public int? ProvidedIndex { get; init; }

    /// <summary>Gets a value indicating whether this certificate is a root in the local trust store.</summary>
    public bool IsTrustedRoot { get; init; }

    /// <summary>
    /// Gets, for the root, a value indicating whether Mozilla's public root list has it; null for other certificates or
    /// without the list.
    /// </summary>
    public bool? InPublicRootList { get; init; }

    /// <summary>Gets the findings that relate specifically to this certificate.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>Gets the worst severity among <see cref="Findings"/>, or <c>Ok</c> when there are none.</summary>
    public Severity Severity => Findings.Count == 0 ? Severity.Ok : Findings.Max(f => f.Severity);
}

/// <summary>Describes the certificate that is needed to continue the chain but was not supplied.</summary>
/// <param name="IssuerName">The subject distinguished name the missing certificate must have.</param>
/// <param name="IssuerCommonName">The common name of the missing certificate, or null when it is unknown.</param>
/// <param name="AuthorityKeyIdentifier">
/// The key identifier the missing certificate must have, or null when it is unknown.
/// </param>
/// <param name="CaIssuerUrls">The AIA "CA Issuers" URLs where it can usually be downloaded.</param>
/// <param name="NeededByFingerprint">The SHA-256 fingerprint of the certificate whose issuer is missing.</param>
public sealed record MissingIssuer(
    string IssuerName,
    string? IssuerCommonName,
    string? AuthorityKeyIdentifier,
    IReadOnlyList<string> CaIssuerUrls,
    string NeededByFingerprint);

/// <summary>
/// A supplied cross-signed copy of a CA in <see cref="ChainAnalysis.Chain"/> (same name and key, issued by another CA)
/// and the supplied certificates above it. Clients that trust the chain's root stop there; clients that don't have it
/// (e.g. a new root not yet in Mozilla's list or on older devices) build the chain through the copy instead.
/// </summary>
public sealed record CrossSignedPath
{
    /// <summary>
    /// Gets the position in <see cref="ChainAnalysis.Chain"/> of the CA certificate this is another version of.
    /// </summary>
    public required int ChainIndex { get; init; }

    /// <summary>
    /// Gets a value indicating whether the path starts with a cross-signed copy of the root the chain ends at.
    /// </summary>
    public bool IsCopyOfRoot { get; init; }

    /// <summary>
    /// Gets the supplied certificates, the cross-signed copy first, each followed by its issuer; the last may be a
    /// supplied root. A certificate above the copy can be in several paths (e.g. the issuer of two versions of a copy).
    /// </summary>
    public required IReadOnlyList<CertificateInfo> Certificates { get; init; }

    /// <summary>Gets the zero-based input or server position of each of <see cref="Certificates"/>.</summary>
    public required IReadOnlyList<int> ProvidedIndices { get; init; }

    /// <summary>
    /// Gets the position in <see cref="ChainAnalysis.Chain"/> of the issuer of the last of <see cref="Certificates"/>,
    /// when the path continues through a CA higher up in the chain (e.g. a copy of an intermediate signed directly by
    /// the chain's root). <see cref="Root"/> is then the chain's root.
    /// </summary>
    public int? JoinsChainAt { get; init; }

    /// <summary>
    /// Gets the root the path ends at (supplied, from this computer's trust store or from Mozilla's list), or null when
    /// it is unknown.
    /// </summary>
    public CertificateInfo? Root { get; init; }

    /// <summary>
    /// Gets where <see cref="Root"/> came from: supplied, this computer's trust store or Mozilla's list.
    /// </summary>
    public CertificateSource? RootSource { get; init; }

    /// <summary>
    /// Gets a value indicating whether this computer trusts <see cref="Root"/>, asking the operating system as for the
    /// chain's own root.
    /// </summary>
    public bool RootTrusted { get; init; }

    /// <summary>
    /// Gets a value indicating whether the operating system was asked about <see cref="Root"/>. False when
    /// <see cref="RootTrusted"/> is false only because the loaded roots don't include it: the operating system can
    /// trust roots on demand (Windows) but wasn't asked, because clients can't use the path (<see cref="IsUsable"/> is
    /// false) and asking is slow and may use the network.
    /// </summary>
    public bool RootTrustChecked { get; init; } = true;

    /// <summary>
    /// Gets a value indicating whether Mozilla's root list has <see cref="Root"/>; null without the list or without a
    /// root.
    /// </summary>
    public bool? RootInPublicList { get; init; }

    /// <summary>
    /// Gets a value indicating whether every certificate of the path, its root included, is within its validity period.
    /// </summary>
    public required bool IsCurrent { get; init; }

    /// <summary>
    /// Gets a value indicating whether a certificate of the path, its root included, allows fewer intermediate CA
    /// certificates below it than the chain built through this path has (see <see cref="CertificateInfo.PathLength"/>).
    /// </summary>
    public bool ExceedsPathLength { get; init; }

    /// <summary>
    /// Gets a value indicating whether clients can build the chain through the path: it is current and within every
    /// path length limit.
    /// </summary>
    public bool IsUsable => IsCurrent && !ExceedsPathLength;

    /// <summary>
    /// Gets a value indicating whether this is the usable (<see cref="IsUsable"/>) cross-signed copy of the chain's
    /// root that is sent or exported after the chain's intermediates (see
    /// <see cref="ChainAnalysis.IssuerCertificates"/>). That is a copy whose root is in Mozilla's list, or one whose
    /// root this computer trusts when the chain's own root isn't in Mozilla's list. At most one path has it.
    /// </summary>
    public required bool IsIncluded { get; init; }

    /// <summary>
    /// Gets a value indicating whether this is a usable copy of an intermediate, and clients that use Mozilla's root list
    /// can trust the certificate only through it: it leads to a root in the list, which the chain and the included path
    /// don't. It is exported only when asked for (see <see cref="ChainAnalysis.OptionalCrossSignedPath"/>).
    /// </summary>
    public bool IsOnlyPublicPath { get; init; }
}

/// <summary>Result of comparing a private key with the end-entity certificate.</summary>
/// <param name="Matches">A value indicating whether the key matches the end-entity certificate.</param>
/// <param name="Key">The details of the private key.</param>
/// <param name="CertificateKey">The details of the end-entity certificate's public key.</param>
/// <param name="KeyConsistent">
/// The result of OpenSSL's pairwise consistency check of the key: false when the key is corrupted, null when the check
/// isn't supported for the key type.
/// </param>
/// <param name="MatchedCertificateFingerprint">
/// The SHA-256 fingerprint of the supplied certificate the key matches, or null when it matches none.
/// </param>
public sealed record KeyMatchResult(
    bool Matches,
    KeyDetails Key,
    KeyDetails CertificateKey,
    bool? KeyConsistent,
    string? MatchedCertificateFingerprint);

/// <summary>Where the certificates of a chain analysis came from.</summary>
public enum ChainSourceKind
{
    /// <summary>
    /// Certificates pasted or loaded by the user; their order is informational and is fixed on export.
    /// </summary>
    UserSupplied,

    /// <summary>Certificates sent by a TLS server; their order matters to clients.</summary>
    ServerSent,
}

/// <summary>Complete analysis of a certificate chain (and optional private key).</summary>
public sealed record ChainAnalysis
{
    /// <summary>Gets where the certificates came from.</summary>
    public required ChainSourceKind SourceKind { get; init; }

    /// <summary>Gets all certificates as supplied (after removing exact duplicates), in supplied order.</summary>
    public required IReadOnlyList<CertificateInfo> SuppliedCertificates { get; init; }

    /// <summary>
    /// Gets the chain from the end-entity certificate up to the root, or as far as it could be built.
    /// </summary>
    public required IReadOnlyList<ChainElement> Chain { get; init; }

    /// <summary>
    /// Gets the supplied certificates that are not part of <see cref="Chain"/>, including those of
    /// <see cref="CrossSignedPaths"/>.
    /// </summary>
    public required IReadOnlyList<CertificateInfo> UnusedCertificates { get; init; }

    /// <summary>
    /// Gets the supplied cross-signed copies of CAs in <see cref="Chain"/>, with the certificates above them.
    /// </summary>
    public IReadOnlyList<CrossSignedPath> CrossSignedPaths { get; init; } = [];

    /// <summary>
    /// Gets the issuer the chain needs next, when the chain stops before reaching a root because it was not supplied;
    /// otherwise null.
    /// </summary>
    public MissingIssuer? Missing { get; init; }

    /// <summary>
    /// Gets the result of comparing the private key with the certificates, or null when no key was supplied.
    /// </summary>
    public KeyMatchResult? KeyMatch { get; init; }

    /// <summary>Gets every finding of the analysis, including those of each <see cref="ChainElement"/>.</summary>
    public required IReadOnlyList<Finding> Findings { get; init; }

    /// <summary>
    /// Gets a value indicating whether the chain reaches a root (supplied, trusted or in Mozilla's list).
    /// </summary>
    public required bool IsComplete { get; init; }

    /// <summary>
    /// Gets a value indicating whether the chain ends at a root trusted by this computer (for a TLS server certificate:
    /// trusted for TLS servers) and none of its certificates is explicitly distrusted.
    /// </summary>
    public required bool IsTrusted { get; init; }

    /// <summary>
    /// Gets a value indicating whether the supplied certificates were not in end-entity → root order.
    /// </summary>
    public required bool IsOutOfOrder { get; init; }

    /// <summary>Gets the result text of OpenSSL's <c>X509_verify_cert</c>.</summary>
    public required string OpenSslVerifyResult { get; init; }

    /// <summary>Gets a value indicating whether OpenSSL's <c>X509_verify_cert</c> verified the chain.</summary>
    public required bool OpenSslVerified { get; init; }

    /// <summary>Gets the end-entity certificate, or null when no certificate was supplied.</summary>
    public CertificateInfo? EndEntity => Chain.Count > 0 ? Chain[0].Certificate : null;

    /// <summary>Gets the worst severity among <see cref="Findings"/>, or <c>Ok</c> when there are none.</summary>
    public Severity OverallSeverity => Findings.Count == 0 ? Severity.Ok : Findings.Max(f => f.Severity);

    /// <summary>Gets the number of findings with error severity.</summary>
    public int ErrorCount => Findings.Count(f => f.Severity == Severity.Error);

    /// <summary>Gets the number of findings with warning severity.</summary>
    public int WarningCount => Findings.Count(f => f.Severity == Severity.Warning);

    /// <summary>
    /// Gets the cross-signed path that is sent or exported (see <see cref="CrossSignedPath.IsIncluded"/>), or null when
    /// there is none.
    /// </summary>
    public CrossSignedPath? IncludedCrossSignedPath => CrossSignedPaths.FirstOrDefault(p => p.IsIncluded);

    /// <summary>
    /// Gets the cross-signed path that <see cref="IssuerCertificates"/> adds only when asked to (see
    /// <see cref="CrossSignedPath.IsOnlyPublicPath"/>), or null when there is none.
    /// </summary>
    public CrossSignedPath? OptionalCrossSignedPath => CrossSignedPaths.FirstOrDefault(p => p.IsOnlyPublicPath);

    /// <summary>
    /// Gets the root <see cref="IssuerCertificates"/> adds when asked to include it: the self-signed root of the
    /// included cross-signed path, which issued the certificate before it, otherwise the root the chain ends at. Null
    /// when the chain doesn't end at a root.
    /// </summary>
    public CertificateInfo? ExportRoot =>
        Chain.Count > 1 && Chain[^1].Role == ChainRole.Root
            ? IncludedCrossSignedPath?.Root is { IsSelfSigned: true } crossRoot ? crossRoot : Chain[^1].Certificate
            : null;

    /// <summary>
    /// Returns the certificates to install with the end-entity certificate, in the order a server sends them: the
    /// chain's intermediates, then the included cross-signed copy of its root (see
    /// <see cref="CrossSignedPath.IsIncluded"/>), then, with <paramref name="includeRoot"/>, <see cref="ExportRoot"/>.
    /// </summary>
    /// <param name="includeRoot">True to add <see cref="ExportRoot"/> at the end.</param>
    /// <param name="includeOptional">
    /// True to add <see cref="OptionalCrossSignedPath"/>, without its root. It goes ahead of the chain's own version of the
    /// intermediate, because clients that don't try other paths (OpenSSL-based ones) use the first version they are sent;
    /// for a chain a server sent, the server's order of the two is kept.
    /// </param>
    /// <returns>The issuer certificates. Each is followed by its issuer, except where one of the paths ends.</returns>
    public IReadOnlyList<CertificateInfo> IssuerCertificates(bool includeRoot, bool includeOptional = false)
    {
        var list = Chain.Skip(1).Where(e => e.Role != ChainRole.Root).Select(e => e.Certificate).ToList();
        if (includeOptional && OptionalCrossSignedPath is { } optional)
        {
            var first = SourceKind != ChainSourceKind.ServerSent || optional.ProvidedIndices[0] < Chain[optional.ChainIndex].ProvidedIndex;
            list.InsertRange(first ? optional.ChainIndex - 1 : list.Count, optional.Certificates.Where(c => !c.IsSelfSigned));
        }

        if (IncludedCrossSignedPath is { } crossSigned)
        {
            list.AddRange(crossSigned.Certificates.Where(c => !c.IsSelfSigned && list.All(l => l.Sha256Fingerprint != c.Sha256Fingerprint)));
        }

        if (includeRoot && ExportRoot is { } root)
        {
            list.Add(root);
        }

        return list;
    }

    /// <summary>
    /// Returns a cross-signed path from its first certificate up: <see cref="CrossSignedPath.Certificates"/>, then the
    /// chain from <see cref="CrossSignedPath.JoinsChainAt"/>, or else the path's root when it wasn't supplied.
    /// </summary>
    /// <param name="path">The cross-signed path, one of <see cref="CrossSignedPaths"/>.</param>
    /// <returns>The certificates of the path, each followed by its issuer.</returns>
    public IReadOnlyList<CertificateInfo> CrossSignedPathCertificates(CrossSignedPath path)
    {
        if (path.JoinsChainAt is { } join)
        {
            return [.. path.Certificates, .. Chain.Skip(join).Select(e => e.Certificate)];
        }

        return path.Root is { } root && path.Certificates.All(c => c.Sha256Fingerprint != root.Sha256Fingerprint)
            ? [.. path.Certificates, root]
            : path.Certificates;
    }

    /// <summary>Gets the trust store the analysis used, for <see cref="ResolveChain"/>.</summary>
    internal ITrustStore? TrustStore { get; init; }

    /// <summary>
    /// Gets the Mozilla root list the analysis used, for <see cref="ResolveChain"/>. Kept because the trust store's
    /// list can be replaced by an update after the analysis, and the new one may no longer have the root.
    /// </summary>
    internal PublicRootList? PublicRoots { get; init; }

    /// <summary>
    /// Maps <see cref="Chain"/> back to certificate objects: <paramref name="supplied"/> first, then roots the analysis
    /// took from the trust store or from Mozilla's root list. Stops at the first certificate that cannot be found. The
    /// objects are not copies: roots belong to their store or list, and the caller must not dispose them.
    /// </summary>
    /// <param name="supplied">The certificates that were analyzed.</param>
    /// <returns>The chain's certificates, end-entity first.</returns>
    public IReadOnlyList<OsslCertificate> ResolveChain(IEnumerable<OsslCertificate> supplied) =>
        Resolve(Chain.Select(e => e.Certificate), supplied);

    /// <summary>
    /// Maps <see cref="IssuerCertificates"/> back to certificate objects, like <see cref="ResolveChain"/>. Stops at the
    /// first certificate that cannot be found, so a shorter list than <see cref="IssuerCertificates"/> means one is
    /// missing.
    /// </summary>
    /// <param name="supplied">The certificates that were analyzed.</param>
    /// <param name="includeRoot">True to include <see cref="ExportRoot"/>.</param>
    /// <returns>The issuer certificates, in the order a server sends them.</returns>
    public IReadOnlyList<OsslCertificate> ResolveIssuerCertificates(IEnumerable<OsslCertificate> supplied, bool includeRoot) =>
        Resolve(IssuerCertificates(includeRoot), supplied);

    /// <summary>
    /// Maps each of <paramref name="paths"/> back to certificate objects, like <see cref="ResolveChain"/>, as listed by
    /// <see cref="CrossSignedPathCertificates"/>. Each stops at the first certificate that cannot be found.
    /// </summary>
    /// <param name="supplied">The certificates that were analyzed.</param>
    /// <param name="paths">The paths to map, or null for all of <see cref="CrossSignedPaths"/>.</param>
    /// <returns>The certificates of each path, in the order of <paramref name="paths"/>.</returns>
    public IReadOnlyList<IReadOnlyList<OsslCertificate>> ResolveCrossSignedPaths(IEnumerable<OsslCertificate> supplied,
        IEnumerable<CrossSignedPath>? paths = null)
    {
        var byFingerprint = BySha256(supplied);
        return (paths ?? CrossSignedPaths)
            .Select(p => (IReadOnlyList<OsslCertificate>)Resolve(CrossSignedPathCertificates(p), byFingerprint))
            .ToList();
    }

    /// <summary>
    /// Maps <paramref name="certificates"/> back to certificate objects, like <see cref="ResolveChain"/>. Stops at the
    /// first certificate that cannot be found.
    /// </summary>
    /// <param name="certificates">The certificates to map, e.g. from <see cref="IssuerCertificates"/>.</param>
    /// <param name="supplied">The certificates that were analyzed.</param>
    /// <returns>The certificate objects, in the order of <paramref name="certificates"/>.</returns>
    public IReadOnlyList<OsslCertificate> Resolve(IEnumerable<CertificateInfo> certificates, IEnumerable<OsslCertificate> supplied) =>
        Resolve(certificates, BySha256(supplied));

    /// <summary>Indexes certificates by SHA-256 fingerprint, keeping the first of duplicates.</summary>
    private static Dictionary<string, OsslCertificate> BySha256(IEnumerable<OsslCertificate> supplied)
    {
        var byFingerprint = new Dictionary<string, OsslCertificate>(StringComparer.Ordinal);
        foreach (var certificate in supplied)
        {
            byFingerprint.TryAdd(certificate.Sha256Fingerprint, certificate);
        }

        return byFingerprint;
    }

    /// <summary>
    /// Maps certificates to the supplied objects with the same fingerprint, else to the analysis' trusted or Mozilla
    /// roots, stopping at the first that cannot be found.
    /// </summary>
    private List<OsslCertificate> Resolve(IEnumerable<CertificateInfo> certificates, Dictionary<string, OsslCertificate> byFingerprint)
    {
        var resolved = new List<OsslCertificate>();
        foreach (var info in certificates)
        {
            var fingerprint = info.Sha256Fingerprint;
            var certificate = byFingerprint.GetValueOrDefault(fingerprint)
                              ?? TrustStore?.Roots.FirstOrDefault(r => r.Sha256Fingerprint == fingerprint)
                              ?? PublicRoots?.Find(fingerprint);
            if (certificate is null)
            {
                break;
            }

            resolved.Add(certificate);
        }

        return resolved;
    }
}
