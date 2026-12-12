using System.Text;
using CertCheck.Core.Certificates;
using CertCheck.Core.Generation;

namespace CertCheck.Core.Pfx;

/// <summary>What <see cref="CertificateExporter.Export"/> writes, and where.</summary>
public sealed record ExportRequest
{
    /// <summary>Gets the contents of the PFX and its password.</summary>
    public required PfxRequest Pfx { get; init; }

    /// <summary>
    /// Gets the output folder; the files are written directly into it (see <see cref="CertFileNaming"/>).
    /// </summary>
    public required string OutputFolder { get; init; }

    /// <summary>
    /// Gets a value indicating whether to also write .crt, .chain.pem and .fullchain.pem next to the PFX.
    /// </summary>
    public bool WritePemFiles { get; init; }

    /// <summary>Gets the local time used in the file names, or null for the current time.</summary>
    public DateTime? LocalTime { get; init; }
}

/// <summary>The files written by <see cref="CertificateExporter.Export"/>.</summary>
/// <param name="Folder">The output folder the files were written to.</param>
/// <param name="PfxPath">The path of the PFX file.</param>
/// <param name="AllFiles">The paths of every file written, PFX first.</param>
/// <param name="Verified">The contents of the PFX, as read back after it was built.</param>
public sealed record ExportResult(string Folder, string PfxPath, IReadOnlyList<string> AllFiles, PfxContents Verified);

/// <summary>
/// Builds a PFX (plus optional PEM files), verifies it by reading it back, and saves it using
/// <see cref="CertFileNaming"/>.
/// </summary>
public static class CertificateExporter
{
    /// <summary>
    /// Builds the PFX, reads it back to verify it, and writes it, and the PEM files when requested, without overwriting
    /// existing files.
    /// </summary>
    /// <param name="request">What to export, and where.</param>
    /// <returns>The files written and the verified PFX contents.</returns>
    /// <exception cref="InvalidOperationException">
    /// The private key does not match the certificate, or the PFX failed verification after it was built.
    /// </exception>
    /// <exception cref="Interop.OpenSslException">OpenSSL could not build or read the PFX.</exception>
    public static ExportResult Export(ExportRequest request)
    {
        var pfx = PfxBuilder.Build(request.Pfx);
        var verified = PfxBuilder.Read(pfx, request.Pfx.Password);
        if (!verified.KeyMatchesCertificate || verified.CaCertificates.Count != request.Pfx.Chain.Count)
        {
            throw new InvalidOperationException("The generated PFX failed verification after it was created.");
        }

        var info = request.Pfx.Certificate.Info;
        var name = info.CommonName ?? info.DnsNames.FirstOrDefault() ?? "certificate";
        var extensions = new List<string> { CertFileNaming.PfxExtension };
        if (request.WritePemFiles)
        {
            extensions.AddRange([CertFileNaming.CertificateExtension, CertFileNaming.ChainExtension, CertFileNaming.FullChainExtension]);
        }

        var stem = CertFileNaming.ReserveStem(request.OutputFolder, name, request.LocalTime ?? DateTime.Now, extensions);
        Directory.CreateDirectory(request.OutputFolder);

        var files = new List<string>();
        var pfxPath = stem + CertFileNaming.PfxExtension;
        SecureFile.WriteAllBytes(pfxPath, pfx, isSecret: true);
        files.Add(pfxPath);

        if (request.WritePemFiles)
        {
            var leafPem = request.Pfx.Certificate.ToPem();
            var chainPem = string.Concat(request.Pfx.Chain.Select(c => c.ToPem()));
            Write(stem + CertFileNaming.CertificateExtension, leafPem, files);
            if (chainPem.Length > 0)
            {
                Write(stem + CertFileNaming.ChainExtension, chainPem, files);
            }

            Write(stem + CertFileNaming.FullChainExtension, leafPem + chainPem, files);
        }

        return new ExportResult(request.OutputFolder, pfxPath, files, verified);
    }

    /// <summary>Concatenates certificates as PEM, in the given order.</summary>
    /// <param name="certificates">The certificates.</param>
    /// <returns>The PEM bundle.</returns>
    public static string ToPemBundle(IEnumerable<CertificateInfo> certificates)
    {
        var builder = new StringBuilder();
        foreach (var certificate in certificates)
        {
            builder.Append(certificate.Pem);
        }

        return builder.ToString();
    }

    /// <summary>Writes a new, non-secret text file and adds its path to <paramref name="files"/>.</summary>
    private static void Write(string path, string content, List<string> files)
    {
        SecureFile.WriteAllText(path, content, isSecret: false);
        files.Add(path);
    }
}
