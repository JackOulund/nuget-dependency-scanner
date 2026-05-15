# NuGet Transitive Dependency Scanner

Scans NuGet dependencies — direct **and transitive** — for known CVEs, with a full dependency chain showing exactly what pulled in a vulnerable package.

```
┌───────────────┬─────────┬───────────────────┬──────────┬──────────┬────────────────────────────────┐
│ Package       │ Version │ CVE               │ Severity │ Fixed In │ Chain                          │
├───────────────┼─────────┼───────────────────┼──────────┼──────────┼────────────────────────────────┤
│ Newtonsoft.Js │ 12.0.2  │ CVE-2024-21907    │ HIGH     │ 13.0.1   │ MyApp → PackageA@2.1 →         │
│ on            │         │                   │          │          │ Newtonsoft.Json@12.0.2         │
└───────────────┴─────────┴───────────────────┴──────────┴──────────┴────────────────────────────────┘
```

**Why?** GitHub Advanced Security for Azure DevOps (GHAzDO) shows vulnerable package + root dep, but not the full chain. It's also $49/committer/month. This tool is free and open-source.

CVE sources: GitHub Advisory Database (REST, unauthenticated) + OSS Index (token required).

---

## Quickstart

```bash
# Install the dotnet tool
dotnet tool install -g NuGetTransitiveScanner

# Run a scan (requires dotnet restore to have run first)
nuget-transitive-scanner scan --path ./src

# Fail on Critical and High, output SARIF + JSON
nuget-transitive-scanner scan --path ./src --fail-on Critical,High --format console,json,sarif
```

## CLI reference

| Argument | Default | Description |
|---|---|---|
| `--path` | `.` | Root path to scan for `.csproj` files |
| `--fail-on` | `Critical,High` | Comma-separated severities that exit with code 1 |
| `--format` | `console` | Output: `console`, `json`, `sarif` (comma-separated) |
| `--output` | `./scan-results` | Directory for json/sarif output files |
| `--exclude` | — | Comma-separated glob patterns for projects to skip |
| `--ossindex-token` | — | `user:token` for OSS Index (required for OSS Index) |
| `--no-github` | — | Disable GitHub Advisory source |
| `--no-ossindex` | — | Disable OSS Index source |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean — no vulnerabilities above threshold |
| `1` | Vulnerabilities found above `--fail-on` threshold |
| `2` | Scan error (missing assets file, restore not run, etc.) |

---

## Azure DevOps pipeline

```yaml
steps:
  - task: DotNetCoreCLI@2
    displayName: Restore
    inputs:
      command: restore

  - task: DotNetCoreCLI@2
    displayName: Build
    inputs:
      command: build
      arguments: --no-restore

  - task: NuGetDependencyScanner@1
    displayName: Scan Dependencies
    inputs:
      scanPath: '$(Build.SourcesDirectory)'
      failOnSeverity: 'Critical,High'
      publishSarif: true
      ossIndexToken: '$(OSSINDEX_TOKEN)'   # store as secret variable
```

The task will:
1. Install the `NuGetTransitiveScanner` dotnet tool if not already present
2. Run the scan against your source tree
3. Emit `##vso[task.logissue]` lines for each finding above threshold (shows in build summary)
4. Upload the SARIF file as a pipeline artifact (renders in the ADO Advanced Security tab)

---

## How it works

1. **Discovery** — recursively finds `*.csproj` files under `--path`, locates `obj/project.assets.json` for each
2. **Graph resolution** — parses the assets file with `NuGet.ProjectModel`; BFS from the project root builds the full transitive tree with each package's chain back to the root
3. **CVE lookup** — queries GitHub Advisory REST API (unauthenticated, paginated) and OSS Index; results are merged and deduplicated by CVE ID
4. **Matching** — each graph node is checked against advisories using NuGet version range comparisons
5. **Output** — console table, JSON array, or SARIF file; exit code reflects severity threshold

> `dotnet restore` must run before scanning — the tool reads `project.assets.json` which restore generates.

---

## Requirements

- .NET 10 SDK (build) or runtime (for the installed tool)
- Internet access to GitHub Advisory API (no token needed) and OSS Index (token required)

## Development

See [CLAUDE.md](CLAUDE.md) for the TDD workflow and build instructions.

```bash
dotnet restore
dotnet restore samples/VulnerableSampleApp/VulnerableSampleApp.csproj
dotnet test
```

## License

MIT
