using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Core.Cve;

public interface ICveSource
{
    Task<IReadOnlyList<Advisory>> QueryAsync(
        IReadOnlyCollection<PackageVersionKey> packages,
        CancellationToken ct = default);
}
