using System.Net;

namespace CertCheck.Core.Dns;

/// <summary>
/// The DNS servers configured on this computer, queried with CertCheck's own DNS client (the operating system's
/// resolver and cache are not used). The configuration is read again at most every <see cref="RefreshInterval"/>, so
/// connecting a VPN or changing networks is picked up without restarting. Used for every connection CertCheck makes:
/// website scans, redirect checks, AIA downloads, OCSP and CRL requests, and the Mozilla root list update. Thread-safe.
/// </summary>
public sealed class SystemDnsResolver : IDnsResolver
{
    /// <summary>The longest time the configured servers are used before they are read again.</summary>
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromSeconds(10);

    private readonly DnsResolverOptions _options;
    /// <summary>Reads the DNS servers currently configured on this computer.</summary>
    private readonly Func<IReadOnlyList<IPEndPoint>> _servers;
    private readonly TimeProvider _time;
    private readonly Lock _lock = new();
    /// <summary>The servers last read, which <see cref="_resolver"/> queries.</summary>
    private IReadOnlyList<IPEndPoint> _current = [];
    /// <summary>The resolver for <see cref="_current"/>, or null when no servers are configured.</summary>
    private DnsClientResolver? _resolver;
    /// <summary>The <see cref="TimeProvider"/> timestamp of the last read of the configured servers.</summary>
    private long _checkedAt;
    /// <summary>Whether the configured servers have been read at least once.</summary>
    private bool _checked;

    /// <summary>Initializes a new instance of the <see cref="SystemDnsResolver"/> class.</summary>
    /// <param name="options">The query settings; <see cref="DnsResolverOptions.Server"/> is ignored.</param>
    /// <param name="servers">
    /// Reads the configured servers (defaults to <see cref="DnsClientResolver.SystemServers"/>).
    /// </param>
    /// <param name="time">The clock for <see cref="RefreshInterval"/> (defaults to the system clock).</param>
    public SystemDnsResolver(DnsResolverOptions? options = null, Func<IReadOnlyList<IPEndPoint>>? servers = null, TimeProvider? time = null)
    {
        _options = (options ?? new DnsResolverOptions()) with { Server = null };
        _servers = servers ?? DnsClientResolver.SystemServers;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Gets the instance shared by the whole application.</summary>
    public static SystemDnsResolver Shared { get; } = new();

    /// <inheritdoc />
    public string ServerDescription => DnsClientResolver.DescribeSystem(Refresh().Servers);

    /// <inheritdoc />
    public Task<DnsResponse> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default)
    {
        var (_, resolver) = Refresh();
        return resolver is not null
            ? resolver.QueryAsync(name, type, cancellationToken)
            : Task.FromResult(new DnsResponse
            {
                QueryName = name,
                QueryType = type,
                Server = "System resolver",
                Status = DnsResponseStatus.NetworkError,
                StatusText = "network error",
                Error = "No DNS servers are configured on this computer",
            });
    }

    /// <summary>
    /// Returns the configured servers and the resolver for them, reading the configuration again once
    /// <see cref="RefreshInterval"/> has passed; a new resolver is created only when the servers have changed.
    /// </summary>
    private (IReadOnlyList<IPEndPoint> Servers, DnsClientResolver? Resolver) Refresh()
    {
        lock (_lock)
        {
            var now = _time.GetTimestamp();
            if (_checked && _time.GetElapsedTime(_checkedAt, now) < RefreshInterval)
            {
                return (_current, _resolver);
            }

            var servers = _servers();
            if (!_checked || !servers.SequenceEqual(_current))
            {
                _current = servers;
                _resolver = servers.Count == 0 ? null : new DnsClientResolver(servers, _options, DnsClientResolver.DescribeSystem(servers), isSystem: true);
            }

            _checked = true;
            _checkedAt = now;
            return (_current, _resolver);
        }
    }
}
