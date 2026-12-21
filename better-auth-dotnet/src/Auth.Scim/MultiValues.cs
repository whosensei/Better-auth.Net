namespace Auth.Scim;

using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

internal static class MultiValues
{
    internal static readonly Dictionary<string,string[]> Fields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["emails"] = ["value", "type", "primary"],
        ["phoneNumbers"] = ["value", "type", "primary"],
        ["addresses"] = ["formatted", "streetAddress", "locality", "region", "postalCode", "country", "type", "primary"],
        ["roles"] = ["value", "display", "type", "primary"],
        ["entitlements"] = ["value", "display", "type", "primary"]
    };

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static readonly Regex Path = new(
        """^([a-z]+)(?:\[\s*(type|primary|value)\s+eq\s+(?:"([^"]+)"|(true|false))\s*\])?(?:\.([a-z]+))?$""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static DirectoryValue[] Emails(DirectoryEntry e) =>
        e.Profile?.Attributes?.Emails ?? (e.UserName == null ? [] : [new(e.UserName, Primary: true)]);

    internal static void Add(Dictionary<string,object?> fields, DirectoryEntry e)
    {
        var data = e.Profile?.Attributes;
        void Put(string key, DirectoryValue[]? items)
        {
            if (items is { Length: > 0 }) fields[key] = items.Select(item =>
                JsonSerializer.SerializeToElement(item, Json).EnumerateObject()
                    .ToDictionary(p => p.Name, p => p.Value)).ToArray();
        }
        Put("emails", Emails(e));
        Put("phoneNumbers", data?.PhoneNumbers);
        Put("addresses", data?.Addresses);
        Put("roles", data?.Roles);
        Put("entitlements", data?.Entitlements);
    }

    internal static DirectoryEntry Set(DirectoryEntry e, string path, JsonElement input, string op)
    {
        var match = Path.Match(path);
        var root = match.Groups[1].Value;
        var selector = match.Groups[2].Value;
        var key = match.Groups[3].Success ? match.Groups[3].Value : match.Groups[4].Value;
        var child = match.Groups[5].Value;
        if (!Fields.TryGetValue(root, out var allowed) ||
            child != "" && !allowed.Contains(child, StringComparer.OrdinalIgnoreCase) ||
            selector == "primary" && key is not ("true" or "false") ||
            selector != "primary" && match.Groups[4].Success || selector == "value" && root == "addresses" ||
            selector == "type" && (key.Length > 256 || key.Trim() != key))
            throw new InvalidScimPathException();

        var profile = e.Profile ?? new();
        var data = profile.Attributes ?? new();
        var list = new List<DirectoryValue>(root switch
        {
            "emails" => Emails(e), "phonenumbers" => data.PhoneNumbers ?? [], "addresses" => data.Addresses ?? [],
            "roles" => data.Roles ?? [], _ => data.Entitlements ?? []
        });
        var limit = root == "emails" ? 20 : 10;
        if (selector == "" && child == "")
        {
            if (op != "add") list.Clear();
            if (op != "remove" && input.ValueKind != JsonValueKind.Null)
            {
                if (input.ValueKind == JsonValueKind.Array && input.GetArrayLength() > limit) throw new FormatException();
                var added = input.ValueKind == JsonValueKind.Array ? input.EnumerateArray().Select(x => Parse(x)).ToArray() : [Parse(input)];
                if (added.Any(x => x.Primary == true)) Demote();
                foreach (var item in added)
                {
                    var existing = op == "add" && root == "emails" ? list.FindIndex(x => x.Type == item.Type &&
                        string.Equals(x.Value, item.Value, StringComparison.OrdinalIgnoreCase)) : -1;
                    if (existing < 0) list.Add(item);
                    else if (item.Primary == true) list[existing] = item;
                }
            }
        }
        else
        {
            bool Matches(DirectoryValue item) => selector switch
            {
                "type" => item.Type == key,
                "primary" => item.Primary == (key == "true"),
                "value" => string.Equals(item.Value, key, StringComparison.OrdinalIgnoreCase),
                _ => true
            };
            var targets = Enumerable.Range(0, list.Count).Where(i => Matches(list[i])).ToArray();
            if (op == "remove" && (child == "" || child == "value")) list.RemoveAll(Matches);
            else if (op != "remove" || targets.Length != 0)
            {
                // Entra replaces filtered values before they exist.
                if (targets.Length == 0)
                {
                    var seed = new DirectoryValue(Type: selector == "type" ? key : null,
                        Primary: selector == "primary" ? key == "true" : null, Value: selector == "value" ? key : null);
                    list.Add(seed);
                    targets = [list.Count - 1];
                }
                foreach (var index in targets)
                {
                    var target = list[index];
                    var updated = child == "" ? Parse(Scalar(input), op == "add" ? target : null)
                        : Change(target, child, op == "remove" ? default : Scalar(input));
                    if (child == "") updated = updated with { Type = updated.Type ?? target.Type, Primary = updated.Primary ?? target.Primary };
                    if (updated.Primary == true && target.Primary != true) Demote();
                    list[index] = updated;
                }
            }
        }

        Validate(root, list, limit);
        var values = list.ToArray();
        data = root switch
        {
            "emails" => data with { Emails = values },
            "phonenumbers" => data with { PhoneNumbers = values },
            "addresses" => data with { Addresses = values },
            "roles" => data with { Roles = values },
            _ => data with { Entitlements = values }
        };
        return e with { Profile = profile with { Attributes = data } };

        void Demote()
        {
            for (var i = 0; i < list.Count; i++)
                if (list[i].Primary == true) list[i] = list[i] with { Primary = false };
        }

        DirectoryValue Parse(JsonElement element, DirectoryValue? original = null)
        {
            var item = original ?? new DirectoryValue();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject())
            {
                if (!seen.Add(property.Name) || !allowed.Contains(property.Name, StringComparer.OrdinalIgnoreCase))
                    throw new FormatException();
                item = Change(item, property.Name.ToLowerInvariant(), property.Value);
            }
            return item;
        }
    }

    private static void Validate(string root, List<DirectoryValue> list, int limit)
    {
        if (list.Count > limit || list.Count(x => x.Primary == true) > 1 ||
            list.Where(x => x.Type != null).GroupBy(x => x.Type).Any(g => g.Count() > 1)) throw new FormatException();
        for (var i = 0; i < list.Count; i++)
        {
            var item = list[i];
            if (root == "addresses")
            {
                if ((item with { Type = null, Primary = null }) == new DirectoryValue()) throw new FormatException();
            }
            else if (item.Value == null) throw new FormatException();
            if (root == "emails") list[i] = item with
            {
                Value = AccountEmail.Normalize(item.Value) ?? throw new FormatException(),
                Primary = item.Primary ?? false
            };
        }
        if (root == "emails" && list.Count > 0)
        {
            if (list.GroupBy(x => (x.Type, x.Value)).Any(g => g.Count() > 1)) throw new FormatException();
            if (!list.Any(x => x.Primary == true)) list[0] = list[0] with { Primary = true };
        }
    }

    internal static JsonElement Scalar(JsonElement input) =>
        input.ValueKind == JsonValueKind.Array ? input.EnumerateArray().Single() : input;

    private static DirectoryValue Change(DirectoryValue item, string field, JsonElement input)
    {
        var clear = input.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;
        if (field == "primary") return item with { Primary = clear ? null : input.GetBoolean() };
        var text = clear ? null : input.GetString()?.Trim();
        var limit = field is "value" or "display" or "formatted" or "streetaddress" ? 1024 : 256;
        if (text?.Length == 0 || text?.Length > limit) throw new FormatException();
        return field switch
        {
            "type" => item with { Type = text?.ToLowerInvariant() },
            "value" => item with { Value = text },
            "display" => item with { Display = text },
            "formatted" => item with { Formatted = text },
            "streetaddress" => item with { StreetAddress = text },
            "locality" => item with { Locality = text },
            "region" => item with { Region = text },
            "postalcode" => item with { PostalCode = text },
            _ => item with { Country = text }
        };
    }
}
