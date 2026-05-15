namespace NuGetTransitiveScanner.Core.Model;

public enum Severity
{
    Low,
    Medium,
    High,
    Critical
}

public enum CveSource
{
    GitHubAdvisory,
    OssIndex,
    Both
}
