using NuGet.Versioning;
using NuGetTransitiveScanner.Core.Cve;
using NuGetTransitiveScanner.Core.Model;
using Shouldly;

namespace NuGetTransitiveScanner.Core.Tests;

public class AdvisoryMergerTests
{
    private static readonly VersionRange AnyRange = VersionRange.Parse("(, 99.0.0)");

    private static Advisory Make(
        string cveId,
        string packageId,
        Severity severity,
        CveSource source,
        string? fixedIn = null) =>
        new(cveId, packageId, AnyRange, severity, "description", fixedIn, source);

    [Fact]
    public void Deduplicates_same_cve_from_both_sources()
    {
        var ghAdvisory  = Make("CVE-2024-0001", "PkgA", Severity.High, CveSource.GitHubAdvisory, fixedIn: "2.0.0");
        var ossAdvisory = Make("CVE-2024-0001", "PkgA", Severity.High, CveSource.OssIndex, fixedIn: null);

        var result = AdvisoryMerger.Merge([ghAdvisory], [ossAdvisory]);

        result.Count.ShouldBe(1);
        result[0].Source.ShouldBe(CveSource.Both);
        result[0].FixedInVersion.ShouldBe("2.0.0"); // GitHub's fixedIn preferred
    }

    [Fact]
    public void Falls_back_to_oss_fixed_in_when_github_has_none()
    {
        var ghAdvisory  = Make("CVE-2024-0002", "PkgA", Severity.High, CveSource.GitHubAdvisory, fixedIn: null);
        var ossAdvisory = Make("CVE-2024-0002", "PkgA", Severity.Medium, CveSource.OssIndex, fixedIn: "1.5.0");

        var result = AdvisoryMerger.Merge([ghAdvisory], [ossAdvisory]);

        result.Count.ShouldBe(1);
        result[0].FixedInVersion.ShouldBe("1.5.0");
    }

    [Fact]
    public void Keeps_unique_cves_from_each_source()
    {
        var ghOnly  = Make("CVE-2024-0010", "PkgA", Severity.Critical, CveSource.GitHubAdvisory);
        var ossOnly = Make("CVE-2024-0020", "PkgB", Severity.Medium,   CveSource.OssIndex);

        var result = AdvisoryMerger.Merge([ghOnly], [ossOnly]);

        result.Count.ShouldBe(2);
        result.ShouldContain(a => a.CveId == "CVE-2024-0010" && a.Source == CveSource.GitHubAdvisory);
        result.ShouldContain(a => a.CveId == "CVE-2024-0020" && a.Source == CveSource.OssIndex);
    }

    [Fact]
    public void Prefers_github_severity_on_conflict()
    {
        var ghAdvisory  = Make("CVE-2024-0003", "PkgA", Severity.Critical, CveSource.GitHubAdvisory);
        var ossAdvisory = Make("CVE-2024-0003", "PkgA", Severity.Medium,   CveSource.OssIndex);

        var result = AdvisoryMerger.Merge([ghAdvisory], [ossAdvisory]);

        result[0].Severity.ShouldBe(Severity.Critical);
    }

    [Fact]
    public void Handles_empty_inputs()
    {
        AdvisoryMerger.Merge([], []).ShouldBeEmpty();
        AdvisoryMerger.Merge([Make("CVE-1", "P", Severity.Low, CveSource.GitHubAdvisory)], []).Count.ShouldBe(1);
        AdvisoryMerger.Merge([], [Make("CVE-1", "P", Severity.Low, CveSource.OssIndex)]).Count.ShouldBe(1);
    }
}
