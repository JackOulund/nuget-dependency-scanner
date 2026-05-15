# NuGet Transitive Dependency Scanner

## Development approach

This project uses **test-driven development**. The workflow for every new unit of behaviour is:

1. Write a failing test that specifies the expected behaviour
2. Write the minimal production code to make it pass
3. Refactor, keeping all tests green

Never write production code without a corresponding test written first. Tests live in `tests/` mirroring the `src/` project structure.

## Running tests

```bash
dotnet test                    # all tests
dotnet test tests/NuGetTransitiveScanner.Core.Tests    # Core only
dotnet test tests/NuGetTransitiveScanner.Cli.Tests     # CLI only
```

## Building

```bash
dotnet build
dotnet build --configuration Release
```

## Project layout

```
src/NuGetTransitiveScanner.Core/        # Graph resolution + CVE logic (no CLI concerns)
src/NuGetTransitiveScanner.Cli/         # dotnet tool entry point
tests/NuGetTransitiveScanner.Core.Tests/
tests/NuGetTransitiveScanner.Cli.Tests/
samples/VulnerableSampleApp/            # Fixture project with intentionally vulnerable deps
task/                                   # Azure DevOps pipeline task (Node.js wrapper)
```

## Tech notes

- Target framework: **net10.0**
- CVE sources: GitHub Advisory REST API (unauthenticated) + OSS Index (unauthenticated for MVP)
- `project.assets.json` is the source of truth for the dependency graph — `dotnet restore` must run before scanning
- Exit codes: `0` clean, `1` threshold breach, `2` scan/infrastructure error

## Test framework stack

- **xUnit** — test runner
- **NSubstitute** — mocking
- **Shouldly** — assertions
