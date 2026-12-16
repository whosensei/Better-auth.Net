"""Verify the standalone runtime graph and the exact artifacts consumed by the sample."""
import base64
import hashlib
import json
from pathlib import Path
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

packages = Path(sys.argv[1]) / "packages"
portable = Path("tests/Auth.PluginTests/bin/Release/net10.0")
runtime = json.loads((portable / "Auth.PluginTests.runtimeconfig.json").read_text())["runtimeOptions"]
if runtime.get("framework", {}).get("name") != "Microsoft.NETCore.App" or "frameworks" in runtime:
    raise SystemExit("Plugin tests require a non-portable shared framework")
libraries = json.loads((portable / "Auth.PluginTests.deps.json").read_text())["libraries"]
for name in libraries:
    if name.startswith(("Auth.AspNetCore/", "Auth.SqlServer/", "Microsoft.AspNetCore.",
                        "Microsoft.EntityFrameworkCore", "Microsoft.Data.SqlClient")):
        raise SystemExit(f"Unexpected dependency in portable plugin tests: {name}")

consumer = json.loads(Path("samples/Auth.Consumer/obj/project.assets.json").read_text())
plugins = {"Auth.Social", "Auth.TwoFactor", "Auth.Passwordless", "Auth.ApiKeys", "Auth.Enterprise", "Auth.Scim"}
for key, entry in consumer["libraries"].items():
    name, version = key.split("/")
    if not name.startswith("Auth."):
        continue
    package = packages / f"{name}.{version}.nupkg"
    digest = base64.b64encode(hashlib.sha512(package.read_bytes()).digest()).decode()
    if digest != entry["sha512"]:
        raise SystemExit(f"Consumer restored a different build of {key}")
    if name in plugins:
        with ZipFile(package) as archive:
            manifest = ElementTree.fromstring(archive.read(f"{name}.nuspec"))
        deps = {node.attrib["id"] for node in manifest.findall(".//{*}dependency")}
        if {dep for dep in deps if dep.startswith("Auth.")} != {"Auth.Core", "Auth.Abstractions"}:
            raise SystemExit(f"Unexpected package dependencies for {name}: {deps}")
        if manifest.findall(".//{*}frameworkReference"):
            raise SystemExit(f"Unexpected shared framework reference in {name}")
        plugins.remove(name)
if plugins:
    raise SystemExit(f"Missing plugins in consumer: {plugins}")
print("Verified portable plugin runtime and package identities.")
