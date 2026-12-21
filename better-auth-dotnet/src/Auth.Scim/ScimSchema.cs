namespace Auth.Scim;

using System.Text.Json;

internal static class ScimSchema
{
    internal const string Core = "urn:ietf:params:scim:schemas:core:2.0:";
    internal const string Messages = "urn:ietf:params:scim:api:messages:2.0:";
    private const string Patch = Messages + "PatchOp";

    internal static void Validate(JsonElement body, bool group, bool patch)
    {
        CheckKeys(body, 0);
        var schemas = body.EnumerateObject().Single(p => p.Name.Equals("schemas", StringComparison.OrdinalIgnoreCase)).Value;
        if (schemas.GetArrayLength() is < 1 or > 2) throw new FormatException();
        var required = patch ? Patch : Core + (group ? "Group" : "User");
        var ids = schemas.EnumerateArray().Select(x => x.GetString()).ToArray();
        if (!ids.Contains(required) || ids.Length == 2 && (patch || group || !ids.Contains(ScimFields.Enterprise)))
            throw new FormatException();
        if (patch) return;

        foreach (var property in body.EnumerateObject())
        {
            if (!group && property.Name.Equals(ScimFields.Enterprise, StringComparison.OrdinalIgnoreCase))
            {
                if (!ids.Contains(ScimFields.Enterprise)) throw new FormatException();
                continue;
            }
            // POST and PUT accept resource fields, never PATCH paths or bare extension fields.
            if (property.Name.IndexOfAny([':', '.', '[']) >= 0 ||
                ScimFields.Extension.Contains(property.Name, StringComparer.OrdinalIgnoreCase) ||
                ScimFields.Name.Contains(property.Name, StringComparer.OrdinalIgnoreCase)) throw new FormatException();
        }
    }

    private static void CheckKeys(JsonElement element, int depth)
    {
        if (depth > 32) throw new FormatException();
        if (element.ValueKind == JsonValueKind.Object)
        {
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject())
            {
                if (!keys.Add(property.Name)) throw new FormatException();
                CheckKeys(property.Value, depth + 1);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) CheckKeys(item, depth + 1);
    }

    internal static string Target(string raw, bool group, bool remove)
    {
        var core = Core + (group ? "Group:" : "User:");
        var path = raw.StartsWith(core, StringComparison.OrdinalIgnoreCase) ? raw[core.Length..] : raw;
        if (path.Equals("id", StringComparison.OrdinalIgnoreCase) || path.Equals("schemas", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("meta", StringComparison.OrdinalIgnoreCase) || path.StartsWith("meta.", StringComparison.OrdinalIgnoreCase) ||
            remove && path.Equals(group ? "displayName" : "userName", StringComparison.OrdinalIgnoreCase))
            throw new ImmutableScimAttributeException();

        if (!group && raw.StartsWith(ScimFields.Enterprise + ":", StringComparison.OrdinalIgnoreCase))
        {
            var field = raw[(ScimFields.Enterprise.Length + 1)..];
            if (field.Equals("manager.displayName", StringComparison.OrdinalIgnoreCase))
                throw new ImmutableScimAttributeException();
            if (!ScimFields.Extension.Contains(field, StringComparer.OrdinalIgnoreCase) &&
                !field.Equals("manager.value", StringComparison.OrdinalIgnoreCase)) throw new InvalidScimPathException();
        }
        else if (!group && !raw.Equals(ScimFields.Enterprise, StringComparison.OrdinalIgnoreCase))
        {
            // Check the namespace before shortening name and extension paths for storage.
            var separator = path.AsSpan().IndexOfAny('[', '.');
            var root = separator < 0 ? path : path[..separator];
            if (!MultiValues.Fields.ContainsKey(root) && !ScimFields.UserFields.Contains(path, StringComparer.OrdinalIgnoreCase) &&
                !path.Equals("externalId", StringComparison.OrdinalIgnoreCase) &&
                !(path.StartsWith("name.", StringComparison.OrdinalIgnoreCase) &&
                    ScimFields.Name.Contains(path[5..], StringComparer.OrdinalIgnoreCase))) throw new InvalidScimPathException();
        }
        return ScimFields.Path(raw, group);
    }
}

internal sealed class ImmutableScimAttributeException : FormatException;
internal sealed class InvalidScimPathException : FormatException;
