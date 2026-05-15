using NuGet.Versioning;

namespace NuGetTransitiveScanner.Core.Model;

public sealed record Advisory(
    string CveId,
    string PackageId,
    VersionRange VulnerableRange,
    Severity Severity,
    string Description,
    string? FixedInVersion,
    CveSource Source);
