using System.Text;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>Builds test files in the format of curl's CA bundle (<c>cacert.pem</c>).</summary>
public static class TestBundles
{
    /// <summary>The header line giving the date of the Mozilla data, as in curl's bundle.</summary>
    public const string MozillaDateLine = "## Certificate data from Mozilla as of: Thu Nov  5 04:12:01 2026 GMT";

    /// <summary>Returns the text of a bundle of <paramref name="certificates"/>, each titled with its name.</summary>
    /// <param name="certificates">The certificates to put in the bundle, in order.</param>
    /// <returns>The bundle text, with the curl header and the Mozilla date line.</returns>
    public static string Text(params TestCert[] certificates)
    {
        var builder = new StringBuilder("##\n## Bundle of CA Root Certificates\n##\n").Append(MozillaDateLine).Append("\n##\n\n");
        foreach (var certificate in certificates)
        {
            var name = certificate.Certificate.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false);
            builder.Append(name).Append('\n').Append(new string('=', name.Length)).Append('\n').Append(certificate.CertPem).Append('\n');
        }

        return builder.ToString();
    }

    /// <summary>Returns the bundle text of <see cref="Text"/> as UTF-8 bytes.</summary>
    /// <param name="certificates">The certificates to put in the bundle, in order.</param>
    /// <returns>The bundle file content.</returns>
    public static byte[] Bytes(params TestCert[] certificates) => Encoding.UTF8.GetBytes(Text(certificates));

    /// <summary>
    /// Parses a bundle of <paramref name="roots"/> into a public root list, requiring only one root instead of the
    /// minimum a real bundle must have.
    /// </summary>
    /// <param name="roots">The root certificates to put in the bundle.</param>
    /// <returns>The parsed list.</returns>
    public static PublicRootList List(params TestCert[] roots) => PublicRootList.Parse(Bytes(roots), minimumRoots: 1);
}
