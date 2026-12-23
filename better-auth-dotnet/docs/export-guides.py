"""Export the repository guides from the pages in Mintlify navigation order."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "mintlify"


def local_links(body):
    # Keep landing-page links readable without an MDX renderer.
    body = re.sub(r'^</?Columns[^>]*>\n?', '', body, flags=re.M)
    body = re.sub(r'  <Card title="([^"]+)" [^>]*href="([^"]+)">\s*(.*?)\s*</Card>',
                  r'- [\1](\2) — \3', body, flags=re.S)
    return re.sub(r'\]\(/([\w-]+)(#[^)]*)?\)', r'](mintlify/\1.mdx\2)', body)


# Package name, integration decision, registration and a regression check.
PLUGINS = {
    "permissions": ("Permissions", "Authorize a tenant user for a service action.",
        "AddPermissions", "Try the same endpoint with and without the grant. Check cross-tenant denial."),
    "mfa": ("TwoFactor", "Require a second factor during tenant sign-in.",
        "AddTwoFactor", "Confirm that a pending challenge cannot open a protected route. Complete it and retry."),
    "social": ("Social", "Sign in or link accounts with an external OAuth provider.",
        "AddSocialLogin or AddGenericOAuth", "Verify the callback on the originating tenant and reject replay."),
    "passwordless": ("Passwordless", "Deliver email codes, magic links or phone verification.",
        "AddPasswordless or AddPhoneNumber", "Use a disposable sender and confirm that a consumed code cannot be reused."),
    "jwt": ("Jwt", "Issue application tokens for an API that validates issuer and audience.",
        "AddAuthJwt", "Verify a token for the intended API and reject it for another audience."),
    "keys": ("ApiKeys", "Issue scoped API credentials with quotas and expiration.",
        "AddApiKeys", "Check a permitted operation, a missing grant and a revoked key."),
    "security": ("Security", "Limit attempts and enforce password policies.",
        "AddAuthSecurity", "Exercise a configured limit with disposable accounts and verify tenant isolation."),
    "enterprise": ("Enterprise", "Connect a tenant to an approved OIDC or SAML identity provider.",
        "AddEnterprise", "Use a test provider and reject a callback bound to another tenant."),
    "scim": ("Scim", "Provision directory users, group memberships and lifecycle changes.",
        "AddScim", "Provision and deactivate a test user. Check that directory access ends without affecting another tenant."),
    "redis": ("Redis", "Share counters or cache selected reads across replicas. SQL still validates sessions.",
        "AddAuthRedis", "Exercise a cache miss and hit. Verify revoked sessions stay invalid and counter failures deny affected requests."),
    "guest-access": ("GuestAccess", "Allow temporary tenant visitors to use selected public forms.",
        "AddAuthGuestAccess and MapGuestAccess", "Verify a guest can use the public form but cannot open a member-only endpoint."),
}


def agent_page(slug, title, body):
    body = local_links(body.strip()).replace("](mintlify/", "](").replace(".mdx)", ".md)").replace(".mdx#", ".md#")
    body = body.replace("`../tests/", "`tests/").replace("security.md#optional-redis", "redis.md#optional-redis")
    body = body.replace("using the update command above", "using the migration command in [host setup](../../INTEGRATION.md)")
    if slug not in PLUGINS:
        return f"# {title}\n\n{body}\n"
    name, purpose, methods, test = PLUGINS[slug]
    package = f"Auth.{name}"
    return f"""# {package}

{purpose}

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [{package}](../../src/{package}/{package}.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `{methods}`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. {test}

## {title}

{body}
"""


def exports():
    groups = json.loads((SITE / "docs.json").read_text())["navigation"]["groups"]
    intro = ("# Auth .NET\n\n> Embed tenant authentication in an existing .NET 10 "
             "application with SQL Server. Start with the cookie session walkthrough. "
             "Enable only the plugins your host needs.")
    index = [intro, "## Start here\n\n"
             "- [Integration walkthrough](INTEGRATION.md) — Install, protect a route and verify login.\n"
             "- [Complete documentation](llms-full.txt) — All Mintlify pages in navigation order.\n"
             "- [Contributor instructions](AGENTS.md) — Read before changing library code."]
    full = [intro]
    plugins = ["# Auth .NET plugin guides", "Start with [host integration](../../INTEGRATION.md). "
               "Choose a plugin by responsibility. Each guide includes registration, behavior and a verification task. "
               "Source paths in examples start at the library root. Edit the Mintlify sources and docs/export-guides.py to update these exports."]
    for slug, (name, purpose, _, _) in sorted(PLUGINS.items()):
        plugins.append(f"- [Auth.{name}]({slug}.md) — {purpose}")
    yield "docs/agents/README.md", "\n\n".join(plugins) + "\n"
    index.append("## Plugin guides\n\n" + "\n".join(plugins[2:]).replace("](", "](docs/agents/"))
    for group in groups:
        links = []
        for slug in group["pages"]:
            page = (SITE / f"{slug}.mdx").read_text()
            _, header, body = page.split("---\n", 2)
            meta = dict(line.split(": ", 1) for line in header.splitlines())
            title = json.loads(meta["title"])
            description = json.loads(meta["description"])
            links.append(f"- [{title}](docs/agents/{slug}.md) — {description}")
            original = body
            if slug == "modules":
                body, guest = body.split("## Guest Access\n", 1)
                yield "docs/agents/guest-access.md", agent_page("guest-access", "Guest access", guest)
                body += "\nSee [guest access](/guest-access) for public forms."
            elif slug == "security":
                start = body.index("## Optional Redis counters")
                end = body.index("## Password expiration and lockout")
                yield "docs/agents/redis.md", agent_page("redis", "Shared storage", body[start:end])
                body = body[:start] + "See [Redis](/redis) for counters, read caches and activity writes.\n\n" + body[end:]
            yield f"docs/agents/{slug}.md", agent_page(slug, title, body)
            body = original
            section = f"# {title}\n\n{local_links(body.strip())}\n"
            if slug == "integration":
                yield "INTEGRATION.md", section.replace("](mintlify/", "](docs/agents/").replace(".mdx)", ".md)")
            full.append(f"Source: mintlify/{slug}.mdx\n\n{section.rstrip()}")
        heading = "Overview and setup" if group["group"] == "Start here" else group["group"]
        index.append(f"## {heading}\n\n" + "\n".join(links))
    yield "llms.txt", "\n\n".join(index) + "\n"
    yield "llms-full.txt", "\n\n---\n\n".join(full) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if a guide needs updating")
    args = parser.parse_args()
    for name, content in exports():
        target = ROOT / name
        if args.check:
            if not target.exists() or target.read_text() != content:
                raise SystemExit(f"Refresh {name} with python3 docs/export-guides.py")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
