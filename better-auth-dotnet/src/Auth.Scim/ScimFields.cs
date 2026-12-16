namespace Auth.Scim;

using System.Text.Json;

internal static class ScimFields
{
    internal const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    internal static readonly string[] Extension = ["employeeNumber", "costCenter", "organization", "division", "department", "manager"];
    internal static string Path(string path, bool group)
    {
        var core = "urn:ietf:params:scim:schemas:core:2.0:" + (group ? "Group:" : "User:");
        if (path.StartsWith(core, StringComparison.OrdinalIgnoreCase)) path = path[core.Length..];
        if (!group && path.StartsWith(Enterprise + ":", StringComparison.OrdinalIgnoreCase))
            path = path[(Enterprise.Length + 1)..];
        if (path.StartsWith("name.", StringComparison.OrdinalIgnoreCase)) path = path[5..];
        return path.ToLowerInvariant();
    }

    internal static bool Filterable(string field) => field is "active" or "username" or "manager.value" or
        "employeenumber" or "costcenter" or "organization" or "division" or "department" or "givenname" or
        "familyname" or "title" or "usertype" or "locale" or "preferredlanguage" or "timezone";

    internal static DirectoryEntry ClearEnterprise(DirectoryEntry e) => e with { Profile = (e.Profile ?? new()) with {
        EmployeeNumber = null, CostCenter = null, Organization = null, Division = null, Department = null, Manager = null } };

    internal static DirectoryEntry Set(DirectoryEntry e, string path, JsonElement value, bool remove)
    {
        var p = e.Profile ?? new();
        if (path == "manager" && !remove && value.ValueKind == JsonValueKind.Object) value = value.GetProperty("value");
        var text = remove ? null : value.GetString();
        if (text?.Length > 256) throw new FormatException();
        return e with { Profile = path switch
        {
            "employeenumber" => p with { EmployeeNumber = text },
            "costcenter" => p with { CostCenter = text },
            "organization" => p with { Organization = text },
            "division" => p with { Division = text },
            "department" => p with { Department = text },
            "manager" or "manager.value" => p with { Manager = text == null ? null : Guid.Parse(text) },
            "givenname" => p with { GivenName = text },
            "familyname" => p with { FamilyName = text },
            "title" => p with { Title = text },
            "usertype" => p with { UserType = text },
            "locale" => p with { Locale = text },
            "preferredlanguage" => p with { PreferredLanguage = text },
            "timezone" => p with { Timezone = text },
            _ => throw new FormatException()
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
            if (fields[field] is Dictionary<string,object?> children && !paths.Contains(field.ToLowerInvariant()))
            {
                foreach (var child in children.Keys.Where(k => !Keep(k)).ToArray()) children.Remove(child);
                if (children.Count == 0) fields.Remove(field);
            }
            else if (!Keep(field)) fields.Remove(field);
        }
    }
}
