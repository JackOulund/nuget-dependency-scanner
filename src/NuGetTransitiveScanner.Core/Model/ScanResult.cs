using NuGet.Versioning;

namespace NuGetTransitiveScanner.Core.Model;

public sealed record ScanResult(
    string ProjectPath,
    string PackageId,
    NuGetVersion Version,
    string CveId,
    Severity Severity,
    string Description,
    string? FixedInVersion,
    IReadOnlyList<IReadOnlyList<string>> Chains,
    CveSource Source);
