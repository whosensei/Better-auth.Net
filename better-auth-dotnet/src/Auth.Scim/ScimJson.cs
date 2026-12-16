namespace Auth.Scim;

using System.Text.Json;

internal static class ScimJson
{
    private const string Core = "urn:ietf:params:scim:schemas:core:2.0:";
    private const string Messages = "urn:ietf:params:scim:api:messages:2.0:";
    internal static JsonElement Render(DirectoryEntry e, ScimRequest request)
    {
        var type = e.UserName == null ? "Group" : "User";
        var fields = new Dictionary<string,object?>
        {
            ["schemas"] = new[] { Core + type }, ["id"] = e.Id, ["displayName"] = e.DisplayName,
            ["meta"] = new { resourceType = type, created = e.Created, lastModified = e.Modified, version = e.Version }
        };
        if (e.ExternalId != null) fields["externalId"] = e.ExternalId;
        if (e.UserName == null) fields["members"] = e.Members.Select(value => new { value });
        else
        {
            if (e.Profile != null) ScimFields.Add(fields, e.Profile);
            fields["userName"] = e.UserName;
            fields["active"] = e.Active;
            fields["emails"] = new[] { new { value = e.UserName, primary = true } };
        }
        ScimFields.Project(fields, request);
        return JsonSerializer.SerializeToElement(fields);
    }

    internal static AuthResult<JsonElement?> List(IEnumerable<JsonElement> entries, int total, int start)
    {
        var rows = entries.ToArray();
        return new(200, JsonSerializer.SerializeToElement(new { schemas = new[] { Messages + "ListResponse" },
            totalResults = total, startIndex = start, itemsPerPage = rows.Length, Resources = rows }));
    }

    internal static AuthResult<JsonElement?> Discover(string resource, string? id)
    {
        if (resource == "serviceproviderconfig" && id == null)
            return new(200, JsonSerializer.SerializeToElement(new { schemas = new[] { Core + "ServiceProviderConfig" },
                patch = new { supported = true }, filter = new { supported = true, maxResults = 100 },
                bulk = new { supported = false, maxOperations = 0, maxPayloadSize = 0 },
                changePassword = new { supported = false }, sort = new { supported = false }, etag = new { supported = true },
                authenticationSchemes = new[] { new { type = "oauthbearertoken", name = "Bearer", description = "Directory bearer token" } } }));
        if (resource is not ("schemas" or "resourcetypes")) return new(404, null);
        var rows = new[] { "User", "Group" }.Select(name => resource == "resourcetypes"
            ? JsonSerializer.SerializeToElement(new { schemas = new[] { Core + "ResourceType" }, id = name, name,
                endpoint = "/" + name + "s", schema = Core + name, schemaExtensions = name == "User" ?
                    new[] { new { schema = ScimFields.Enterprise, required = false } } : [] })
            : JsonSerializer.SerializeToElement(new { schemas = new[] { Core + "Schema" }, id = Core + name, name,
                attributes = (name == "User" ? new[] { "userName", "displayName", "active", "emails", "name", "title", "locale", "preferredLanguage", "userType", "timezone" } : ["displayName", "members"])
                    .Select(field => new { name = field, type = field == "active" ? "boolean" :
                        field is "members" or "emails" or "name" ? "complex" : "string", multiValued = field is "members" or "emails",
                        required = field == (name == "User" ? "userName" : "displayName") }) })).ToArray();
        if (resource == "schemas") rows = [.. rows, JsonSerializer.SerializeToElement(new
        {
            schemas = new[] { Core + "Schema" }, id = ScimFields.Enterprise, name = "EnterpriseUser",
            attributes = ScimFields.Extension.Select(field => new { name = field,
                type = field == "manager" ? "complex" : "string", multiValued = false, required = false })
        })];
        if (id == null) return List(rows, rows.Length, 1);
        return rows.FirstOrDefault(x => x.GetProperty("id").GetString() == id) is { ValueKind: JsonValueKind.Object } row
            ? new(200, row) : new(404, null);
    }
}
