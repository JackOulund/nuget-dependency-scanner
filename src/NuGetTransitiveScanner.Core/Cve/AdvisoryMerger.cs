using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Core.Cve;

public static class AdvisoryMerger
{
    public static IReadOnlyList<Advisory> Merge(
        IReadOnlyList<Advisory> githubAdvisories,
        IReadOnlyList<Advisory> ossAdvisories)
    {
        var byId = new Dictionary<string, Advisory>(StringComparer.OrdinalIgnoreCase);

        foreach (var advisory in githubAdvisories)
            byId[advisory.CveId] = advisory;

        foreach (var oss in ossAdvisories)
        {
            if (byId.TryGetValue(oss.CveId, out var existing))
            {
                // Merge: GitHub takes precedence for severity and description;
                // fall back to OSS Index fixedIn if GitHub has none.
                byId[oss.CveId] = existing with
                {
                    Source = CveSource.Both,
                    FixedInVersion = existing.FixedInVersion ?? oss.FixedInVersion
                };
            }
            else
            {
                byId[oss.CveId] = oss;
            }
        }

        return [.. byId.Values];
    }
}
