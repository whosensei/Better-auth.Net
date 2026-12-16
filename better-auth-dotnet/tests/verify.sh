#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p artifacts
results=$(mktemp -d "$PWD/artifacts/verification.XXXXXX")
echo "Verification results in $results"
dotnet test Auth.slnx -c Release --collect "XPlat Code Coverage" --results-directory "$results"
python3 tests/check_coverage.py "$results"
for project in src/*/*.csproj; do
    dotnet pack "$project" -c Release --no-build -o "$results/packages"
done
# Restore against this build even when a previous run used the same preview number.
# External packages are already available from the solution restore.
AUTH_DEPENDENCY_CACHE=$(dotnet nuget locals global-packages --list --force-english-output | sed 's/^[^:]*: //')
export AUTH_DEPENDENCY_CACHE
export AUTH_BUILD_PACKAGES="$results/packages"
dotnet restore samples/Auth.Consumer --packages "$results/consumer" --configfile tests/consumer.nuget.config \
    -p:RestoreAdditionalProjectSources= --force
python3 tests/check_plugins.py "$results"
dotnet run --project samples/Auth.Consumer -c Release --no-restore
