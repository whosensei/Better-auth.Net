"""Check each production assembly against the combined hits of all test runs."""
from pathlib import Path
from xml.etree import ElementTree

from sys import argv

root = Path(__file__).resolve().parents[1]
assemblies = {project.stem: {} for project in (root / "src").glob("*/*.csproj")}
if not assemblies or len(argv) != 2:
    raise SystemExit("Run sh tests/verify.sh from the solution directory.")

results = Path(argv[1])
suites = list((root / "tests").glob("*/*.csproj"))
reports = list(results.glob("*/coverage.cobertura.xml"))
if not suites or len(reports) != len(suites):
    raise SystemExit(f"Expected one fresh coverage report per suite ({len(suites)}), found {len(reports)}.")

for report in reports:
    for package in ElementTree.parse(report).iter("package"):
        name = package.get("name")
        if name not in assemblies:
            continue
        hits = assemblies[name]
        for source in package.findall("classes/class"):
            for line in source.findall("lines/line"):
                key = source.get("filename").split("src/")[-1], line.get("number")
                hits[key] = hits.get(key, False) or int(line.get("hits")) > 0

failed = False
for name, hits in assemblies.items():
    coverage = sum(hits.values()) / len(hits) if hits else 0
    print(f"{name}: {coverage:.2%}")
    failed |= coverage < 0.90
raise SystemExit(int(failed))
