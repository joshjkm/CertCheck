using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="ScanTargetList"/>: reading the targets of a list scan, one per line.</summary>
public class ScanTargetListTests
{
    /// <summary>
    /// Verifies that lines are trimmed, blank lines dropped and comment lines kept, whatever the line endings.
    /// </summary>
    [Fact]
    public void Lines_TrimsDropsBlankLinesAndKeepsComments() =>
        Assert.Equal(["a.example.com", "# note", "b.example.com:8443"],
            ScanTargetList.Lines("  a.example.com \r\n\r\n# note\r\n\tb.example.com:8443\r"));

    /// <summary>Verifies that comment lines and blank lines are not returned as scan targets.</summary>
    [Fact]
    public void Parse_SkipsCommentsAndBlankLines()
    {
        var targets = ScanTargetList.Parse("# header\n\nwww.example.com\n");
        Assert.Equal(["www.example.com"], targets.Select(t => t.Text));
        Assert.All(targets, t => Assert.Null(t.Error));
    }

    /// <summary>
    /// Verifies that targets with the same host and port, however written, are collapsed into the first one as it was
    /// written.
    /// </summary>
    [Fact]
    public void Parse_CollapsesSameHostAndPort_KeepingTheFirstSpelling() =>
        Assert.Equal(["Example.com", "example.com:8443", "[::1]:443"],
            ScanTargetList.Parse("Example.com\nhttps://example.com/path\nexample.com:443\nexample.com:8443\n[::1]:443\n[::1]").Select(t => t.Text));

    /// <summary>
    /// Verifies that an invalid line is kept with its error message, and the other lines still parse.
    /// </summary>
    [Fact]
    public void Parse_InvalidLine_KeepsItsMessageAndTheOthersParse()
    {
        var targets = ScanTargetList.Parse("good.example.com\nbad.example.com:99999\nsecond.example.com");
        Assert.Equal(3, targets.Count);
        Assert.Null(targets[0].Error);
        Assert.Contains("invalid port number", targets[1].Error);
        Assert.Null(targets[2].Error);
    }

    /// <summary>
    /// Verifies that malformed host names, extra colons and shorthand IPv4 addresses are flagged with an error.
    /// </summary>
    [Fact]
    public void Parse_MalformedHostsAndShorthandAddresses_AreFlagged()
    {
        var targets = ScanTargetList.Parse("not a host!\nhost:443:80\n192.168.1\nwww.example.com");
        Assert.Equal(4, targets.Count);
        Assert.All(targets.Take(3), t => Assert.NotNull(t.Error));
        Assert.Null(targets[3].Error);
    }

    /// <summary>Verifies that null, or text with only blank lines and comments, gives no targets.</summary>
    [Fact]
    public void Parse_NothingScannable_IsEmpty()
    {
        Assert.Empty(ScanTargetList.Parse("\r\n  \t\r\n# only a comment\r\n"));
        Assert.Empty(ScanTargetList.Parse(null));
    }
}
