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
            var match = Regex.Match(rest, """^([a-z0-9.:_-]+(?:\[\s*type\s+eq\s+"work"\s*\]\.value)?)\s+eq\s+(?:"([^"]+)"|(true|false))(?:\s+and\s+|$)""", Match);
            if (!match.Success || terms.Count == 10) return null;
            var field = ScimFields.Path(match.Groups[1].Value, groups);
            var value = match.Groups[2].Success ? match.Groups[2].Value : match.Groups[3].Value.ToLowerInvariant();
            if (field.Contains('['))
            {
                if (!field.StartsWith("emails[", StringComparison.Ordinal)) return null;
                field = "emails.work.value";
            }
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

    private static string? CheckLimits(JsonElement operations, ScimOptions limits)
    {
        if (operations.GetArrayLength() > limits.MaxPatchOperations) return "tooMany";
        long remaining = limits.MaxPatchTargets;
        static int Count(JsonElement value) => value.ValueKind == JsonValueKind.Array ? Math.Max(1, value.GetArrayLength()) : 1;
        foreach (var operation in operations.EnumerateArray())
        {
            var target = Get(operation, "path");
            var path = target.ValueKind == JsonValueKind.Undefined ? null : target.GetString();
            var value = Get(operation, "value");
            if (path?.Length > limits.MaxPatchPathLength) return "invalidPath";
            if (string.IsNullOrWhiteSpace(path) && value.ValueKind == JsonValueKind.Object)
            {
                foreach (var field in value.EnumerateObject())
                {
                    if (field.Name.Length > limits.MaxPatchPathLength) return "invalidPath";
                    remaining -= Count(field.Value);
                }
            }
            else remaining -= Count(value);
            if (remaining < 0) return "tooMany";
        }
        return null;
    }

    internal static DirectoryEntry? Apply(DirectoryEntry entry, ScimRequest request, bool group, string domain, ScimOptions limits, out string errorCode)
    {
        errorCode = "invalidValue";
        if (request.Body is not { ValueKind: JsonValueKind.Object } body) return null;
        try
        {
            ScimSchema.Validate(body, group, request.Method == "PATCH");
            if (request.Method == "PATCH")
            {
                var operations = Get(body, "Operations");
                if (CheckLimits(operations, limits) is { } failure)
                {
                    errorCode = failure;
                    return null;
                }
                if (operations.GetArrayLength() == 0) return entry;
                foreach (var operation in operations.EnumerateArray())
                {
                    var action = Get(operation, "op");
                    var op = action.ValueKind == JsonValueKind.Undefined ? "replace" : action.GetString()?.ToLowerInvariant();
                    if (op is not ("add" or "remove" or "replace")) return null;
                    var value = Get(operation, "value");
                    var target = Get(operation, "path");
                    var path = target.ValueKind == JsonValueKind.Undefined ? null : target.GetString()?.Trim() ?? throw new FormatException();
                    if (op == "remove" && string.IsNullOrEmpty(path))
                    {
                        errorCode = "noTarget";
                        return null;
                    }
                    if (op != "remove" && value.ValueKind == JsonValueKind.Undefined) return null;
                    entry = string.IsNullOrEmpty(path) ? Object(entry, group, value, op) : Set(entry, group, path, value, op);
                    if (!Valid(entry, group, domain)) return null;
                }
            }
            else
            {
                entry = Object(entry with { ExternalId = null, Members = [], Active = true, UserName = null,
                    DisplayName = "", Profile = null }, group, body, "replace", full: true);
            }
            if (!Valid(entry, group, domain)) return null;
            if (group) return entry;
            var data = entry.Profile?.Attributes;
            if (data?.Emails is { Length: 0 }) return null;
            var email = AccountEmail.Normalize(entry.UserName)!;
            if (data != null)
            {
                data = data with { Emails = data.Emails ?? [new(email, Primary: true)] };
                if (JsonSerializer.Serialize(data).Length > 65535) return null;
                entry = entry with { Profile = entry.Profile! with { Attributes = data } };
            }
            return entry with { UserName = email, DisplayName = string.IsNullOrWhiteSpace(entry.DisplayName)
                ? email.Split('@')[0] : entry.DisplayName };
        }
        catch (ImmutableScimAttributeException) { errorCode = "mutability"; return null; }
        catch (InvalidScimPathException) when (request.Method == "PATCH") { errorCode = "invalidPath"; return null; }
        catch (Exception error) when (error is InvalidOperationException or FormatException or ArgumentException or KeyNotFoundException) { return null; }
    }

    private static bool Valid(DirectoryEntry entry, bool group, string domain)
    {
        if (entry.ExternalId is { } id && (id.Length is 0 or > 256 || id.Trim() != id) ||
            entry.DisplayName.Length > 200 || entry.Members.Length > 1000) return false;
        return group ? !string.IsNullOrWhiteSpace(entry.DisplayName) :
            AccountEmail.Normalize(entry.UserName)?.EndsWith("@" + domain, StringComparison.OrdinalIgnoreCase) == true;
    }

    private static DirectoryEntry Object(DirectoryEntry e, bool group, JsonElement value, string op, bool full = false)
    {
        foreach (var property in value.EnumerateObject())
        {
            if (full && property.Name.ToLowerInvariant() is ("schemas" or "id" or "meta" or "groups")) continue;
            e = Set(e, group, property.Name, property.Value, op, full);
        }
        return e;
    }

    private static DirectoryEntry Set(DirectoryEntry e, bool group, string path, JsonElement value, string op, bool full = false)
    {
        var remove = op == "remove";
        path = ScimSchema.Target(path, group, remove);
        var separator = path.AsSpan().IndexOfAny('[', '.');
        if (!group && MultiValues.Fields.ContainsKey(separator < 0 ? path : path[..separator]))
            return MultiValues.Set(e, path, value, op);
        if (!group && !remove) value = MultiValues.Scalar(value);
        if (!group && path == ScimFields.Enterprise.ToLowerInvariant())
        {
            if (remove || value.ValueKind == JsonValueKind.Null) return ScimFields.ClearEnterprise(e);
            if (op == "replace") e = ScimFields.ClearEnterprise(e);
            foreach (var item in value.EnumerateObject())
            {
                if (!ScimFields.Extension.Contains(item.Name, StringComparer.OrdinalIgnoreCase)) throw new InvalidScimPathException();
                e = ScimFields.Set(e, item.Name.ToLowerInvariant(), item.Value, false, full);
            }
            return e;
        }
        switch (path)
        {
            case "externalid":
                var externalId = remove ? null : value.GetString();
                if (!group && e.ExternalId != null && externalId != e.ExternalId) throw new ImmutableScimAttributeException();
                return e with { ExternalId = externalId };
            case "displayname": return e with { DisplayName = remove ? "" : value.GetString()?.Trim() ?? "" };
            case "username" when !group && !remove:
                return e with { UserName = value.GetString() ?? throw new FormatException() };
            case "active" when !group && !remove: return e with { Active = value.ValueKind == JsonValueKind.String
                ? bool.Parse(value.GetString()!) : value.GetBoolean() };
            case "name" when !group:
                if (remove || op == "replace") e = ScimFields.ClearName(e);
                if (remove || value.ValueKind == JsonValueKind.Null) return e;
                foreach (var item in value.EnumerateObject())
                {
                    if (!ScimFields.Name.Contains(item.Name, StringComparer.OrdinalIgnoreCase)) throw new InvalidScimPathException();
                    e = ScimFields.Set(e, item.Name.ToLowerInvariant(), item.Value, false, full);
                }
                if (e.DisplayName.Length != 0) return e;
                return e with { DisplayName = string.Join(" ", new[] { "givenName", "familyName" }
                    .Select(key => Get(value, key)).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString())).Trim() };
            case "members" when group:
                if (remove && value.ValueKind == JsonValueKind.Undefined) return e with { Members = [] };
                if (value.GetArrayLength() > 1000) throw new FormatException();
                var ids = value.EnumerateArray().Select(m =>
                {
                    var type = Get(m, "type");
                    if (type.ValueKind != JsonValueKind.Undefined &&
                        !string.Equals(type.GetString(), "User", StringComparison.OrdinalIgnoreCase)) throw new FormatException();
                    return Get(m, "value").GetGuid();
                }).Distinct().ToArray();
                return e with { Members = op == "add" ? e.Members.Union(ids).ToArray() :
                    remove ? e.Members.Except(ids).ToArray() : ids };
            default:
                if (!group) return ScimFields.Set(e, path, value, remove, full);
                var match = Regex.Match(path, "^members\\[value\\s+eq\\s+\"([a-f0-9-]+)\"\\]$", Match);
                if (!remove || !match.Success) throw new InvalidScimPathException();
                var id = Guid.Parse(match.Groups[1].Value);
                return e with { Members = e.Members.Where(m => m != id).ToArray() };
        }
    }
}
