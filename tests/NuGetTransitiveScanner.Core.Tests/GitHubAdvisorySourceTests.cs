using System.Net;
using NuGet.Versioning;
using NuGetTransitiveScanner.Core.Cve;
using NuGetTransitiveScanner.Core.Model;
using Shouldly;

namespace NuGetTransitiveScanner.Core.Tests;

public class GitHubAdvisorySourceTests
{
    private static HttpClient MakeClient(params (HttpStatusCode status, string body)[] pages)
    {
        var handler = new PagedStubHandler(pages);
        return new HttpClient(handler) { BaseAddress = new Uri("https://api.github.com") };
    }

    [Fact]
    public async Task Returns_advisory_matching_vulnerable_package()
    {
        // Single page response with one NuGet advisory for Newtonsoft.Json < 13.0.1
        var responseJson = """
        [
          {
            "ghsa_id": "GHSA-5crp-9r3c-p9vr",
            "cve_id": "CVE-2024-21907",
            "summary": "Improper Handling of Exceptional Conditions in Newtonsoft.Json",
            "severity": "high",
            "vulnerabilities": [
              {
                "package": { "ecosystem": "NuGet", "name": "Newtonsoft.Json" },
                "vulnerable_version_range": "< 13.0.1",
                "first_patched_version": "13.0.1"
              }
            ]
          }
        ]
        """;

        var packages = new[] { new PackageVersionKey("Newtonsoft.Json", new NuGetVersion("12.0.2")) };
        var sut = new GitHubAdvisorySource(MakeClient((HttpStatusCode.OK, responseJson)));

        var results = await sut.QueryAsync(packages);

        results.Count.ShouldBe(1);
        results[0].CveId.ShouldBe("CVE-2024-21907");
        results[0].PackageId.ShouldBe("Newtonsoft.Json");
        results[0].Severity.ShouldBe(Severity.High);
        results[0].FixedInVersion.ShouldBe("13.0.1");
        results[0].Source.ShouldBe(CveSource.GitHubAdvisory);
    }

    [Fact]
    public async Task Does_not_return_advisory_when_version_is_patched()
    {
        var responseJson = """
        [
          {
            "ghsa_id": "GHSA-5crp-9r3c-p9vr",
            "cve_id": "CVE-2024-21907",
            "summary": "Vulnerability in Newtonsoft.Json",
            "severity": "high",
            "vulnerabilities": [
              {
                "package": { "ecosystem": "NuGet", "name": "Newtonsoft.Json" },
                "vulnerable_version_range": "< 13.0.1",
                "first_patched_version": "13.0.1"
              }
            ]
          }
        ]
        """;

        var packages = new[] { new PackageVersionKey("Newtonsoft.Json", new NuGetVersion("13.0.3")) };
        var sut = new GitHubAdvisorySource(MakeClient((HttpStatusCode.OK, responseJson)));

        var results = await sut.QueryAsync(packages);

        results.ShouldBeEmpty();
    }

    [Fact]
    public async Task Paginates_until_link_header_absent()
    {
        var page1 = """
        [
          {
            "ghsa_id": "GHSA-aaaa-bbbb-0001",
            "cve_id": "CVE-2024-00001",
            "summary": "Vuln in PkgA",
            "severity": "critical",
            "vulnerabilities": [
              {
                "package": { "ecosystem": "NuGet", "name": "PkgA" },
                "vulnerable_version_range": "< 2.0.0",
                "first_patched_version": "2.0.0"
              }
            ]
          }
        ]
        """;
        var page2 = """
        [
          {
            "ghsa_id": "GHSA-aaaa-bbbb-0002",
            "cve_id": "CVE-2024-00002",
            "summary": "Vuln in PkgB",
            "severity": "medium",
            "vulnerabilities": [
              {
                "package": { "ecosystem": "NuGet", "name": "PkgB" },
                "vulnerable_version_range": "< 3.0.0",
                "first_patched_version": "3.0.0"
              }
            ]
          }
        ]
        """;

        var packages = new[]
        {
            new PackageVersionKey("PkgA", new NuGetVersion("1.0.0")),
            new PackageVersionKey("PkgB", new NuGetVersion("2.0.0"))
        };
        // Page 1 has Link header pointing to next, page 2 does not
        var sut = new GitHubAdvisorySource(MakeClient(
            (HttpStatusCode.OK, page1),
            (HttpStatusCode.OK, page2)));

        var results = await sut.QueryAsync(packages);

        results.Count.ShouldBe(2);
        results.ShouldContain(a => a.CveId == "CVE-2024-00001");
        results.ShouldContain(a => a.CveId == "CVE-2024-00002");
    }

    [Fact]
    public async Task Returns_empty_on_non_success_response()
    {
        var sut = new GitHubAdvisorySource(MakeClient((HttpStatusCode.Forbidden, "")));
        var packages = new[] { new PackageVersionKey("Any.Package", new NuGetVersion("1.0.0")) };

        var results = await sut.QueryAsync(packages);

        results.ShouldBeEmpty();
    }
}

// --- test double ---

file sealed class PagedStubHandler((HttpStatusCode status, string body)[] pages) : HttpMessageHandler
{
    private int _callCount;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var index = Math.Min(_callCount++, pages.Length - 1);
        var (status, body) = pages[index];

        var response = new HttpResponseMessage(status)
        {
            Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
        };

        // Add a Link: next header for all pages except the last
        if (index < pages.Length - 1)
            response.Headers.Add("Link", $"<https://api.github.com/advisories?page={index + 2}>; rel=\"next\"");

        return Task.FromResult(response);
    }
}
