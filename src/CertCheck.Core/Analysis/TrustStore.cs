using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>A set of trusted root certificates used to anchor chains.</summary>
public interface ITrustStore
{
    /// <summary>Gets the display name, e.g. "Windows trusted root store".</summary>
    string Description { get; }

    /// <summary>Gets the trusted root certificates.</summary>
    IReadOnlyList<OsslCertificate> Roots { get; }

    /// <summary>Returns a trusted root that issued <paramref name="certificate"/>.</summary>
    /// <param name="certificate">The certificate whose issuer is wanted.</param>
    /// <returns>The root, or null when no trusted root issued it.</returns>
    OsslCertificate? FindIssuer(OsslCertificate certificate);

    /// <summary>Returns whether the exact certificate (by SHA-256 fingerprint) is a trusted root.</summary>
    /// <param name="certificate">The certificate to look for.</param>
    /// <returns>True when the certificate is a trusted root.</returns>
    bool Contains(OsslCertificate certificate);

    /// <summary>
    /// Asks the operating system for the trusted root it anchors <paramref name="certificate"/> to, and adds that root
    /// (Windows downloads roots in Microsoft's program the first time a chain needs them). Slow and may use the
    /// network, so call it only when the loaded roots don't anchor the chain.
    /// </summary>
    /// <param name="certificate">The certificate to anchor.</param>
    /// <param name="cancellationToken">Stops waiting for the operating system.</param>
    /// <returns>
    /// True when the operating system anchors the certificate to a root this store now has, whether this call added it
    /// or it was already there; <see cref="FindIssuer"/> and <see cref="Contains"/> then see it.
    /// </returns>
    /// <exception cref="OperationCanceledException">
    /// <paramref name="cancellationToken"/> was cancelled while waiting.
    /// </exception>
    bool TryAddSystemRoot(OsslCertificate certificate, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets a value indicating whether <see cref="TryAddSystemRoot"/> can add roots (Windows): a root that isn't in
    /// <see cref="Roots"/> may still be trusted, and only asking tells.
    /// </summary>
    bool CanAddSystemRoots { get; }

    /// <summary>
    /// Returns whether this computer explicitly distrusts the certificate (e.g. it is in the Windows "Disallowed"
    /// store).
    /// </summary>
    /// <param name="certificate">The certificate to check.</param>
    /// <returns>True when the certificate is explicitly distrusted.</returns>
    bool IsDistrusted(OsslCertificate certificate);

    /// <summary>
    /// Returns whether this computer lets a trusted root anchor TLS server certificates. Windows trusts some roots for
    /// other purposes only, e.g. code signing.
    /// </summary>
    /// <param name="root">A trusted root.</param>
    /// <returns>False only when the root is known not to be trusted for TLS servers.</returns>
    bool AllowsServerAuthentication(OsslCertificate root) => true;

    /// <summary>
    /// Gets Mozilla's public root list (curl CA bundle) for cross-checks, or null when none is available. Its roots are
    /// candidates and references only: a chain is trusted only when this store trusts its root.
    /// </summary>
    PublicRootList? PublicRoots { get; }
}

/// <summary>Trust store backed by an explicit list of roots.</summary>
public class InMemoryTrustStore : ITrustStore, IDisposable
{
    /// <summary>Serializes <see cref="TryAddRoot"/> calls.</summary>
    private readonly Lock _addLock = new();

    // Replaced as a whole when a root is added, so readers on other threads always see a consistent pair.
    private volatile RootSet _set;
    private volatile PublicRootList? _publicRoots;

    /// <summary>Initializes a new instance of the <see cref="InMemoryTrustStore"/> class.</summary>
    /// <param name="roots">
    /// The trusted roots, which the store takes ownership of; of certificates with the same fingerprint, only the first
    /// is kept and the others are disposed right away.
    /// </param>
    /// <param name="description">The display name.</param>
    public InMemoryTrustStore(IEnumerable<OsslCertificate> roots, string description = "Custom trust store")
    {
        var list = new List<OsslCertificate>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var root in roots)
        {
            if (seen.Add(root.Sha256Fingerprint))
            {
                list.Add(root);
            }
            else if (!list.Any(kept => ReferenceEquals(kept, root)))
            {
                // A second copy of a kept root; the same instance passed twice stays usable.
                root.Dispose();
            }
        }

        _set = new RootSet(list, seen);
        Description = description;
    }

    /// <summary>Gets a new, empty trust store.</summary>
    public static InMemoryTrustStore Empty => new([], "Empty trust store");

    /// <inheritdoc />
    public string Description { get; }

    /// <inheritdoc />
    public IReadOnlyList<OsslCertificate> Roots => _set.Roots;

    /// <inheritdoc />
    /// <remarks>
    /// Of several versions of a root that could have issued it (same name and key, e.g. re-issued with new dates or
    /// another path length limit), the first that is currently valid, else the one that expired last, like OpenSSL's
    /// issuer lookup, so the chain is checked against the root OpenSSL anchors it at.
    /// </remarks>
    public OsslCertificate? FindIssuer(OsslCertificate certificate)
    {
        var now = DateTimeOffset.UtcNow;
        OsslCertificate? latest = null;
        foreach (var root in _set.Roots.Where(root => certificate.IssuerNameEquals(root) && certificate.CheckIssuedBy(root).IsIssuer))
        {
            if (root.Info.GetValidity(now) is not (ValidityState.Expired or ValidityState.NotYetValid))
            {
                return root;
            }

            if (latest is null || root.Info.NotAfter > latest.Info.NotAfter)
            {
                latest = root;
            }
        }

        return latest;
    }

    /// <inheritdoc />
    public bool Contains(OsslCertificate certificate) => ContainsFingerprint(certificate.Sha256Fingerprint);

    /// <inheritdoc />
    /// <remarks>Always false: an explicit list has nothing more to offer.</remarks>
    public virtual bool TryAddSystemRoot(OsslCertificate certificate, CancellationToken cancellationToken = default) => false;

    /// <inheritdoc />
    public virtual bool CanAddSystemRoots => false;

    /// <inheritdoc />
    /// <remarks>
    /// Always false: an explicit list distrusts nothing; it just doesn't trust what it doesn't contain.
    /// </remarks>
    public virtual bool IsDistrusted(OsslCertificate certificate) => false;

    /// <inheritdoc />
    /// <remarks>Always true: an explicit list trusts its roots for every purpose.</remarks>
    public virtual bool AllowsServerAuthentication(OsslCertificate root) => true;

    /// <inheritdoc />
    public PublicRootList? PublicRoots => _publicRoots;

    /// <summary>
    /// Sets (or replaces, after an update) the public root list used for cross-checks. The previous list isn't
    /// disposed, because an analysis running on another thread may still be using it.
    /// </summary>
    /// <param name="publicRoots">The list, or null to stop cross-checking.</param>
    public void UsePublicRoots(PublicRootList? publicRoots) => _publicRoots = publicRoots;

    /// <summary>Returns whether a root with this SHA-256 fingerprint is in the store.</summary>
    /// <param name="sha256Fingerprint">
    /// The SHA-256 fingerprint, in the format of <see cref="OsslCertificate.Sha256Fingerprint"/>.
    /// </param>
    /// <returns>True when the store has the root.</returns>
    protected bool ContainsFingerprint(string sha256Fingerprint) => _set.Fingerprints.Contains(sha256Fingerprint);

    /// <summary>Adds a root, which the store then owns. Safe to call from several threads.</summary>
    /// <param name="root">The root to add.</param>
    /// <returns>
    /// True when the root was added; false when it is already present, and the caller keeps ownership.
    /// </returns>
    protected bool TryAddRoot(OsslCertificate root)
    {
        lock (_addLock)
        {
            var current = _set;
            if (current.Fingerprints.Contains(root.Sha256Fingerprint))
            {
                return false;
            }

            _set = new RootSet([.. current.Roots, root],
                new HashSet<string>(current.Fingerprints, StringComparer.Ordinal) { root.Sha256Fingerprint });
            return true;
        }
    }

    /// <summary>Builds an OpenSSL <c>X509_STORE</c> containing these roots.</summary>
    /// <param name="extraTrusted">More certificates to trust, or null.</param>
    /// <returns>The native store, which the caller owns and must dispose.</returns>
    /// <exception cref="OpenSslException">OpenSSL could not create the store.</exception>
    internal X509StoreHandle CreateNativeStore(IEnumerable<OsslCertificate>? extraTrusted = null)
    {
        var store = LibCrypto.X509_STORE_new();
        if (store.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to create X509_STORE");
        }

        foreach (var root in _set.Roots.Concat(extraTrusted ?? []))
        {
            LibCrypto.X509_STORE_add_cert(store, root.Handle);
        }

        LibCrypto.ERR_clear_error();
        return store;
    }

    /// <summary>Disposes the roots, including those added since the store was created.</summary>
    public void Dispose()
    {
        foreach (var root in _set.Roots)
        {
            root.Dispose();
        }

        GC.SuppressFinalize(this);
    }

    /// <summary>An immutable snapshot of the roots and their fingerprints.</summary>
    private sealed record RootSet(IReadOnlyList<OsslCertificate> Roots, HashSet<string> Fingerprints);
}

/// <summary>
/// The operating system's trusted root certificates (Windows certificate store, the OpenSSL / distro
/// bundle on Linux, the keychain on macOS), converted into OpenSSL certificates. Certificates in the
/// operating system's "Disallowed" (explicitly distrusted) store are left out.
/// </summary>
/// <remarks>
/// Windows keeps only part of Microsoft's root program on disk and downloads the rest from Windows Update the
/// first time a chain needs one. <see cref="TryAddSystemRoot"/> asks the Windows chain engine to do that download
/// (see <see cref="WindowsRootUpdate"/>), using Mozilla's list for candidate roots, and adds the root Windows
/// confirms. Linux and macOS store the complete list locally, so there it never adds anything.
/// </remarks>
public sealed class SystemTrustStore : InMemoryTrustStore
{
    /// <summary>The interval in which each certificate is looked up with the operating system at most once.</summary>
    internal static readonly TimeSpan LookupInterval = TimeSpan.FromMinutes(5);

    private static readonly Lazy<SystemTrustStore> LazyShared = new(Load);

    /// <summary>Where to look for roots that aren't loaded (Windows only), or null.</summary>
    private readonly IOnDemandRootSource? _onDemand;
    /// <summary>The SHA-256 fingerprints of explicitly distrusted certificates.</summary>
    private readonly HashSet<string> _distrusted;
    private readonly TimeProvider _time;
    /// <summary>The latest lookup of each certificate, by SHA-256 fingerprint.</summary>
    private readonly ConcurrentDictionary<string, Lookup> _lookups = new(StringComparer.Ordinal);
    /// <summary>Whether each root asked about is trusted for TLS servers, by SHA-256 fingerprint.</summary>
    private readonly ConcurrentDictionary<string, bool> _allowsServers = new(StringComparer.Ordinal);

    /// <summary>Initializes a new instance of the <see cref="SystemTrustStore"/> class.</summary>
    /// <param name="roots">
    /// Trusted roots; any whose fingerprint is in <paramref name="distrustedFingerprints"/> is disposed and left out.
    /// </param>
    /// <param name="distrustedFingerprints">SHA-256 fingerprints of explicitly distrusted certificates.</param>
    /// <param name="description">The display name.</param>
    /// <param name="onDemand">
    /// Where to look for roots that aren't in <paramref name="roots"/> (Windows only), or null.
    /// </param>
    /// <param name="time">The clock for <see cref="LookupInterval"/>, or null for the system clock.</param>
    internal SystemTrustStore(IEnumerable<OsslCertificate> roots, IEnumerable<string> distrustedFingerprints, string description,
        IOnDemandRootSource? onDemand, TimeProvider? time = null)
        : this(distrustedFingerprints.ToHashSet(StringComparer.Ordinal), roots, description, onDemand, time)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="SystemTrustStore"/> class from the distrusted fingerprints as a
    /// set.
    /// </summary>
    private SystemTrustStore(HashSet<string> distrusted, IEnumerable<OsslCertificate> roots, string description,
        IOnDemandRootSource? onDemand, TimeProvider? time)
        : base(WithoutDistrusted(roots, distrusted), description)
    {
        _distrusted = distrusted;
        _onDemand = onDemand;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Gets the process-wide instance, loaded on first use.</summary>
    public static SystemTrustStore Shared => LazyShared.Value;

    /// <summary>
    /// Gets or sets the longest one <see cref="TryAddSystemRoot"/> call waits for the operating system. A slower lookup
    /// (offline, waiting on download timeouts) keeps running in the background, and later calls use its answer.
    /// </summary>
    internal TimeSpan MaxWait { get; set; } = TimeSpan.FromSeconds(15);

    /// <inheritdoc />
    /// <remarks>
    /// When Mozilla's list (<see cref="InMemoryTrustStore.PublicRoots"/>) has the root that issued the certificate,
    /// Windows is asked about that self-signed root first. That needs no AIA download, and it finds the root even
    /// when the CA's AIA address serves a cross-signed copy that Windows would anchor at an older root instead.
    /// Windows still decides whether the root is trusted.
    /// </remarks>
    public override bool TryAddSystemRoot(OsslCertificate certificate, CancellationToken cancellationToken = default)
    {
        if (_onDemand is null)
        {
            return false;
        }

        // One time limit for both questions.
        var started = Stopwatch.GetTimestamp();
        TimeSpan Remaining() => MaxWait - Stopwatch.GetElapsedTime(started);

        if (!certificate.Info.IsSelfSigned && PublicRoots?.FindIssuer(certificate) is { } candidate &&
            !Contains(candidate) && !IsDistrusted(candidate) &&
            AskOperatingSystem(_onDemand, candidate, Remaining(), cancellationToken))
        {
            return true;
        }

        return AskOperatingSystem(_onDemand, certificate, Remaining(), cancellationToken);
    }

    /// <inheritdoc />
    public override bool IsDistrusted(OsslCertificate certificate) => _distrusted.Contains(certificate.Sha256Fingerprint);

    /// <inheritdoc />
    /// <remarks>Asked once for each root. When the operating system can't answer, the root counts as unrestricted.</remarks>
    public override bool AllowsServerAuthentication(OsslCertificate root) => _onDemand is null ||
        _allowsServers.GetOrAdd(root.Sha256Fingerprint, _ =>
        {
            try
            {
                return _onDemand.AllowsServerAuthentication(root);
            }
            catch (Exception ex) when (ex is CryptographicException or OpenSslException)
            {
                return true;
            }
        });

    /// <inheritdoc />
    public override bool CanAddSystemRoots => _onDemand is not null;

    /// <summary>
    /// Asks the operating system for the root it anchors <paramref name="certificate"/> to, waiting at most
    /// <paramref name="wait"/>, and returns whether the store now has that root.
    /// </summary>
    /// <exception cref="OperationCanceledException">
    /// <paramref name="cancellationToken"/> was cancelled while waiting.
    /// </exception>
    private bool AskOperatingSystem(IOnDemandRootSource onDemand, OsslCertificate certificate, TimeSpan wait, CancellationToken cancellationToken)
    {
        // The answer rarely changes, and an offline lookup can wait on network timeouts, so each certificate is looked
        // up at most once per interval (which still lets a lookup that failed offline succeed later). Callers that ask
        // while a lookup is running wait for its answer rather than starting another one.
        var now = _time.GetUtcNow();
        var key = certificate.Sha256Fingerprint;
        var lookup = _lookups.AddOrUpdate(key,
            _ => new Lookup(now, () => StartLookUp(onDemand, certificate)),
            (_, existing) => now - existing.Started < LookupInterval ? existing : new Lookup(now, () => StartLookUp(onDemand, certificate)));

        var task = lookup.Task;
        try
        {
            // Task.Wait observes the token only while it blocks, so a cancelled caller is also told so explicitly.
            cancellationToken.ThrowIfCancellationRequested();
            if (!task.Wait((int)Math.Clamp(wait.TotalMilliseconds, 0, int.MaxValue), cancellationToken))
            {
                cancellationToken.ThrowIfCancellationRequested();
                return false;
            }
        }
        catch (AggregateException ex) when (ex.InnerException is not null)
        {
            // Not an expected lookup failure (those return null): let the next call try again, and report it.
            _lookups.TryRemove(KeyValuePair.Create(key, lookup));
            ExceptionDispatchInfo.Throw(ex.InnerException);
        }

        return task.Result is { } rootFingerprint && ContainsFingerprint(rootFingerprint);
    }

    /// <summary>
    /// Starts a lookup. Runs on a caller's thread, while that caller's <paramref name="certificate"/> is still alive.
    /// </summary>
    private Task<string?> StartLookUp(IOnDemandRootSource onDemand, OsslCertificate certificate)
    {
        // A copy: the lookup can outlive the call that started it, and the caller then disposes its certificate.
        var der = certificate.ToDer();
        return Task.Run(() => LookUp(onDemand, der));
    }

    /// <summary>
    /// Asks the operating system for the trusted root it anchors the certificate to, and adds it. Returns that root's
    /// fingerprint (also when the store already had it), or null when there is no usable root.
    /// </summary>
    private string? LookUp(IOnDemandRootSource onDemand, byte[] certificateDer)
    {
        OsslCertificate root;
        try
        {
            using var target = OsslCertificate.FromDer(certificateDer);
            if (onDemand.FindTrustedRoot(target) is not { } der)
            {
                return null;
            }

            root = OsslCertificate.FromDer(der);
        }
        catch (Exception ex) when (ex is CryptographicException or OpenSslException)
        {
            return null;
        }

        // Self-signed and not explicitly distrusted, or it isn't used.
        var fingerprint = root.Sha256Fingerprint;
        if (!root.Info.IsSelfSigned || _distrusted.Contains(fingerprint))
        {
            root.Dispose();
            return null;
        }

        if (!TryAddRoot(root))
        {
            // Already there (loaded, or added by another lookup): the store keeps its own copy.
            root.Dispose();
        }

        return fingerprint;
    }

    /// <summary>Yields the roots that aren't explicitly distrusted, disposing the others.</summary>
    private static IEnumerable<OsslCertificate> WithoutDistrusted(IEnumerable<OsslCertificate> roots, HashSet<string> distrusted)
    {
        foreach (var root in roots)
        {
            if (distrusted.Contains(root.Sha256Fingerprint))
            {
                root.Dispose();
                continue;
            }

            yield return root;
        }
    }

    /// <summary>Returns the display name of this platform's trusted root store.</summary>
    private static string DescribePlatform() =>
        OperatingSystem.IsWindows() ? "Windows trusted root store"
        : OperatingSystem.IsMacOS() ? "macOS system keychain roots"
        : "System CA bundle";

    /// <summary>
    /// One operating system lookup, started by the first caller and shared with callers in the same interval.
    /// </summary>
    /// <param name="started">When the lookup was created.</param>
    /// <param name="start">Starts the lookup; called once, when <see cref="Task"/> is first read.</param>
    private sealed class Lookup(DateTimeOffset started, Func<Task<string?>> start)
    {
        private readonly Lazy<Task<string?>> _task = new(start);

        /// <summary>Gets when the lookup was created.</summary>
        public DateTimeOffset Started { get; } = started;

        /// <summary>
        /// Gets the lookup, started on first read; its result is the fingerprint of the root that was found, or null.
        /// </summary>
        public Task<string?> Task => _task.Value;
    }

    /// <summary>Loads the operating system's trusted roots, leaving out the explicitly distrusted ones.</summary>
    private static SystemTrustStore Load()
    {
        OpenSsl.EnsureAvailable();
        var roots = ReadStore(StoreName.Root);
        var distrusted = new List<string>();
        foreach (var certificate in ReadStore(StoreName.Disallowed))
        {
            distrusted.Add(certificate.Sha256Fingerprint);
            certificate.Dispose();
        }

        IOnDemandRootSource? onDemand = OperatingSystem.IsWindows() ? new WindowsRootUpdate() : null;
        return new SystemTrustStore(roots, distrusted, DescribePlatform(), onDemand);
    }

    /// <summary>
    /// Reads a certificate store for the current user and the machine; a store missing on this platform is skipped.
    /// </summary>
    private static List<OsslCertificate> ReadStore(StoreName name)
    {
        var certificates = new List<OsslCertificate>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            try
            {
                using var store = new X509Store(name, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var certificate in store.Certificates)
                {
                    using (certificate)
                    {
                        if (!seen.Add(certificate.Thumbprint))
                        {
                            continue;
                        }

                        try
                        {
                            certificates.Add(OsslCertificate.FromDer(certificate.RawData));
                        }
                        catch (OpenSslException)
                        {
                            // Skip certificates OpenSSL cannot parse.
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or UnauthorizedAccessException)
            {
                // The store doesn't exist on this platform or in this location.
            }
        }

        return certificates;
    }
}
