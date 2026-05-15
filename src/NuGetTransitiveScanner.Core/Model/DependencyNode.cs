using NuGet.Versioning;

namespace NuGetTransitiveScanner.Core.Model;

public sealed record DependencyNode(
    string PackageId,
    NuGetVersion Version,
    IReadOnlyList<IReadOnlyList<string>> Chains,
    bool IsDirect)
{
    public PackageVersionKey Key => new(PackageId, Version);
}

public readonly record struct PackageVersionKey(string PackageId, NuGetVersion Version)
{
    public bool Equals(PackageVersionKey other) =>
        string.Equals(PackageId, other.PackageId, StringComparison.OrdinalIgnoreCase) &&
        Version.Equals(other.Version);

    public override int GetHashCode() =>
        HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(PackageId), Version);

    public override string ToString() => $"{PackageId}@{Version.ToNormalizedString()}";
}
