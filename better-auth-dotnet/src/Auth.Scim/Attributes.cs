namespace Auth.Scim;

using System.Text.Json;
using System.Text.RegularExpressions;

internal static class Attributes
{
    private const RegexOptions Match = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    internal static DirectoryQuery? Query(ScimRequest r, bool groups)
    {
        if (r.StartIndex is < 1 or > 100000 || r.Count < 0 || r.Filter?.Length > 4096) return null;
        var terms = new List<DirectoryCriterion>();
        var rest = r.Filter?.Trim();
        while (rest != null)
        {
            var match = Regex.Match(rest, """^([a-z0-9.:_-]+)\s+eq\s+(?:"([^"]+)"|(true|false))(?:\s+and\s+|$)""", Match);
            if (!match.Success || terms.Count == 10) return null;
            var field = ScimFields.Path(match.Groups[1].Value, groups);
            var value = match.Groups[2].Success ? match.Groups[2].Value : match.Groups[3].Value.ToLowerInvariant();
            if (field == "emails.value") field = "username";
            if (field is "id" or "manager.value" && !Guid.TryParse(value, out _) ||
                field is not ("id" or "externalid" or "displayname") && (groups || !ScimFields.Filterable(field)) ||
                field == "active" && value is not ("true" or "false")) return null;
            terms.Add(new(field, value));
            rest = match.Length == rest.Length && !rest.EndsWith("and", StringComparison.OrdinalIgnoreCase)
                ? null : rest[match.Length..];
        }
        return new(groups, terms.ToArray(), r.StartIndex - 1, Math.Min(r.Count, 100));
    }

    private static JsonElement Get(JsonElement input, string key) => input.EnumerateObject()
        .SingleOrDefault(p => p.Name.Equals(key, StringComparison.OrdinalIgnoreCase)).Value;

    internal static DirectoryEntry? Apply(DirectoryEntry entry, ScimRequest request, bool group, string domain)
    {
        if (request.Body is not { ValueKind: JsonValueKind.Object } body) return null;
        try
        {
            if (request.Method == "PATCH")
            {
                var operations = Get(body, "Operations");
                if (operations.GetArrayLength() is < 1 or > 100) return null;
                foreach (var operation in operations.EnumerateArray())
                {
                    var op = Get(operation, "op").GetString()?.ToLowerInvariant();
                    if (op is not ("add" or "remove" or "replace")) return null;
                    var value = Get(operation, "value");
                    var path = Get(operation, "path");
                    entry = path.ValueKind == JsonValueKind.Undefined ? Object(entry, group, value, op) :
                        Set(entry, group, path.GetString() ?? throw new FormatException(), value, op);
                }
            }
            else
            {
                entry = Object(entry with { ExternalId = null, Members = [], Active = true, UserName = null,
                    DisplayName = "", Profile = null }, group, body, "replace");
            }
            if (entry.ExternalId is { Length: > 256 } || entry.ExternalId != null &&
                (entry.ExternalId.Trim() != entry.ExternalId || entry.ExternalId.Length == 0) ||
                entry.DisplayName.Length > 200 || entry.Members.Length > 1000) return null;
            if (group) return string.IsNullOrWhiteSpace(entry.DisplayName) ? null : entry;
            if (AccountEmail.Normalize(entry.UserName) is not { } email ||
                !email.EndsWith("@" + domain, StringComparison.OrdinalIgnoreCase)) return null;
            return entry with { UserName = email, DisplayName = string.IsNullOrWhiteSpace(entry.DisplayName)
                ? email.Split('@')[0] : entry.DisplayName };
        }
        catch (Exception error) when (error is InvalidOperationException or FormatException or ArgumentException or KeyNotFoundException) { return null; }
    }

    private static DirectoryEntry Object(DirectoryEntry e, bool group, JsonElement value, string op)
    {
        foreach (var property in value.EnumerateObject())
            e = Set(e, group, property.Name, property.Value, op);
        return e;
    }

    private static DirectoryEntry Set(DirectoryEntry e, bool group, string path, JsonElement value, string op)
    {
        var remove = op == "remove";
        path = ScimFields.Path(path, group);
        if (!group && path == ScimFields.Enterprise.ToLowerInvariant())
        {
            if (remove) return ScimFields.ClearEnterprise(e);
            if (op == "replace") e = ScimFields.ClearEnterprise(e);
            foreach (var item in value.EnumerateObject())
                e = ScimFields.Set(e, item.Name.ToLowerInvariant(), item.Value, false);
            return e;
        }
        switch (path)
        {
            case "schemas" or "id" or "meta" or "groups": return e;
            case "externalid": return e with { ExternalId = remove ? null : value.GetString() };
            case "displayname": return e with { DisplayName = remove ? "" : value.GetString()?.Trim() ?? "" };
            case "username" when !group && !remove:
                var username = value.GetString();
                if (e.UserName != null && e.Version == null && AccountEmail.Normalize(username) != AccountEmail.Normalize(e.UserName))
                    throw new FormatException();
                return e with { UserName = username };
            case "active" when !group && !remove: return e with { Active = value.ValueKind == JsonValueKind.String
                ? bool.Parse(value.GetString()!) : value.GetBoolean() };
            case "name" when !group:
                if (remove) return e with { Profile = (e.Profile ?? new()) with { GivenName = null, FamilyName = null } };
                foreach (var item in value.EnumerateObject())
                    if (item.Name.ToLowerInvariant() is "givenname" or "familyname")
                        e = ScimFields.Set(e, item.Name.ToLowerInvariant(), item.Value, false);
                if (e.DisplayName.Length != 0) return e;
                return e with { DisplayName = string.Join(" ", new[] { "givenName", "familyName" }
                    .Select(key => Get(value, key)).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString())).Trim() };
            case "emails" when !group:
                if (remove) throw new FormatException();
                var email = Get(value.EnumerateArray().Single(), "value").GetString();
                if (e.UserName != null && AccountEmail.Normalize(e.UserName) != AccountEmail.Normalize(email)) throw new FormatException();
                return e with { UserName = email };
            case "members" when group:
                if (remove && value.ValueKind == JsonValueKind.Undefined) return e with { Members = [] };
                var ids = value.EnumerateArray().Select(m => Get(m, "value").GetGuid()).Distinct().ToArray();
                return e with { Members = op == "add" ? e.Members.Union(ids).ToArray() :
                    remove ? e.Members.Except(ids).ToArray() : ids };
            default:
                if (!group) return ScimFields.Set(e, path, value, remove);
                var match = Regex.Match(path, "^members\\[value\\s+eq\\s+\"([a-f0-9-]+)\"\\]$", Match);
                if (!group || !remove || !match.Success) throw new FormatException();
                var id = Guid.Parse(match.Groups[1].Value);
                return e with { Members = e.Members.Where(m => m != id).ToArray() };
        }
    }
}
