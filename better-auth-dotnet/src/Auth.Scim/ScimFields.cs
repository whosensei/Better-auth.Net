namespace Auth.Scim;

using System.Text.Json;

internal static class ScimFields
{
    internal static readonly string[] UserFields =
        ["userName", "displayName", "active", "name", "title", "locale", "preferredLanguage", "userType", "timezone"];
    internal static readonly string[] Name = ["givenName", "familyName", "middleName", "formatted", "honorificPrefix", "honorificSuffix"];
    internal const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    internal static readonly string[] Extension = ["employeeNumber", "costCenter", "organization", "division", "department", "manager"];
    internal static string Path(string path, bool group)
    {
        var core = ScimSchema.Core + (group ? "Group:" : "User:");
        if (path.StartsWith(core, StringComparison.OrdinalIgnoreCase)) path = path[core.Length..];
        if (!group && path.StartsWith(Enterprise + ":", StringComparison.OrdinalIgnoreCase))
            path = path[(Enterprise.Length + 1)..];
        if (path.StartsWith("name.", StringComparison.OrdinalIgnoreCase) &&
            Name.Contains(path[5..], StringComparer.OrdinalIgnoreCase)) path = path[5..];
        return path.ToLowerInvariant();
    }

    internal static bool Filterable(string field) => field is "emails.value" or "emails.work.value" or "active" or "username" or "manager.value" or
        "employeenumber" or "costcenter" or "organization" or "division" or "department" or "givenname" or
        "familyname" or "title" or "usertype" or "locale" or "preferredlanguage" or "timezone";

    internal static DirectoryEntry ClearName(DirectoryEntry e)
    {
        var profile = e.Profile ?? new();
        return e with { Profile = profile with { GivenName = null, FamilyName = null,
            Attributes = profile.Attributes == null ? null : profile.Attributes with {
                MiddleName = null, Formatted = null, HonorificPrefix = null, HonorificSuffix = null } } };
    }

    internal static DirectoryEntry ClearEnterprise(DirectoryEntry e) => e with { Profile = (e.Profile ?? new()) with {
        EmployeeNumber = null, CostCenter = null, Organization = null, Division = null, Department = null, Manager = null } };

    internal static DirectoryEntry Set(DirectoryEntry e, string path, JsonElement value, bool remove, bool full)
    {
        var p = e.Profile ?? new();
        var attributes = p.Attributes ?? new();
        if (!remove) value = MultiValues.Scalar(value);
        if (path == "manager" && !remove && value.ValueKind == JsonValueKind.Object)
        {
            if (!full && value.EnumerateObject().Any(x => x.Name.Equals("displayName", StringComparison.OrdinalIgnoreCase)))
                throw new ImmutableScimAttributeException();
            value = value.EnumerateObject().Single(x => x.Name.Equals("value", StringComparison.OrdinalIgnoreCase)).Value;
        }
        var text = remove ? null : value.GetString();
        if (text?.Length > (path == "formatted" ? 1024 : 256)) throw new FormatException();
        return e with { Profile = path switch
        {
            "employeenumber" => p with { EmployeeNumber = text },
            "costcenter" => p with { CostCenter = text },
            "organization" => p with { Organization = text },
            "division" => p with { Division = text },
            "department" => p with { Department = text },
            "manager" or "manager.value" => p with { Manager = text == null ? null : Guid.Parse(text) },
            "formatted" => p with { Attributes = attributes with { Formatted = text } },
            "middlename" => p with { Attributes = attributes with { MiddleName = text } },
            "honorificprefix" => p with { Attributes = attributes with { HonorificPrefix = text } },
            "honorificsuffix" => p with { Attributes = attributes with { HonorificSuffix = text } },
            "givenname" => p with { GivenName = text },
            "familyname" => p with { FamilyName = text },
            "title" => p with { Title = text },
            "usertype" => p with { UserType = text },
            "locale" => p with { Locale = text },
            "preferredlanguage" => p with { PreferredLanguage = text },
            "timezone" => p with { Timezone = text },
            _ => throw new InvalidScimPathException()
        }};
    }

    internal static void Add(Dictionary<string,object?> fields, DirectoryProfile p)
    {
        var extension = new Dictionary<string,object?>();
        void Put(string field, object? value)
        {
            if (value != null) (Extension.Contains(field) ? extension : fields)[field] = value;
        }
        Put("employeeNumber", p.EmployeeNumber);
        Put("costCenter", p.CostCenter);
        Put("organization", p.Organization);
        Put("division", p.Division);
        Put("department", p.Department);
        if (p.Manager.HasValue) Put("manager", new { value = p.Manager });
        Put("title", p.Title);
        Put("userType", p.UserType);
        Put("locale", p.Locale);
        Put("preferredLanguage", p.PreferredLanguage);
        Put("timezone", p.Timezone);
        var name = new Dictionary<string,object?>();
        if (p.GivenName != null) name["givenName"] = p.GivenName;
        if (p.FamilyName != null) name["familyName"] = p.FamilyName;
        if (p.Attributes?.Formatted != null) name["formatted"] = p.Attributes.Formatted;
        if (p.Attributes?.MiddleName != null) name["middleName"] = p.Attributes.MiddleName;
        if (p.Attributes?.HonorificPrefix != null) name["honorificPrefix"] = p.Attributes.HonorificPrefix;
        if (p.Attributes?.HonorificSuffix != null) name["honorificSuffix"] = p.Attributes.HonorificSuffix;
        if (name.Count > 0) Put("name", name);
        if (extension.Count == 0) return;
        fields["schemas"] = new[] { "urn:ietf:params:scim:schemas:core:2.0:User", Enterprise };
        fields[Enterprise] = extension;
    }

    internal static void Project(Dictionary<string,object?> fields, ScimRequest request)
    {
        var selection = request.Attributes ?? request.ExcludedAttributes;
        if (selection == null) return;
        var paths = selection.Split(',', StringSplitOptions.TrimEntries).Select(p => Path(p, request.Resource.Equals("Groups",
            StringComparison.OrdinalIgnoreCase))).ToHashSet();
        bool Keep(string field) => paths.Contains(field.ToLowerInvariant()) == (request.Attributes != null);
        foreach (var field in fields.Keys.ToArray())
        {
            if (field is "id" or "schemas") continue;
            if (fields[field] is Dictionary<string,JsonElement>[] entries && !paths.Contains(field.ToLowerInvariant()))
            {
                foreach (var item in entries)
                    foreach (var key in item.Keys.Where(k => !Keep(field + "." + k)).ToArray()) item.Remove(key);
                fields[field] = entries.Where(x => x.Count != 0).ToArray();
                if (entries.All(x => x.Count == 0)) fields.Remove(field);
            }
            else if (fields[field] is Dictionary<string,object?> children && !paths.Contains(field.ToLowerInvariant()))
            {
                foreach (var child in children.Keys.Where(k => !Keep(k)).ToArray()) children.Remove(child);
                if (children.Count == 0) fields.Remove(field);
            }
            else if (!Keep(field)) fields.Remove(field);
        }
    }
}
