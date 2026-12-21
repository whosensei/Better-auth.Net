using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    [Fact]
    public async Task DirectoryAttributesRoundTripAndPatchAtomically()
    {
        using var client = fixture.Client("one");
        using var other = fixture.Client("two");
        client.DefaultRequestHeaders.Authorization = new("Bearer", Secret + "one");
        other.DefaultRequestHeaders.Authorization = new("Bearer", Secret + "two");
        async Task<JsonElement> Send(string method, string path, object? body = null, int status = 200,
            HttpClient? caller = null)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), "scim/v2/" + path);
            if (body != null) request.Content = new StringContent(ScimDocument(method, path, body).GetRawText(), Encoding.UTF8, "application/scim+json");
            using var response = await (caller ?? client).SendAsync(request, Ct);
            ((int)response.StatusCode).ShouldBe(status);
            return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        }

        const string core = "urn:ietf:params:scim:schemas:core:2.0:User";
        var schema = await Send("GET", "Schemas/" + core);
        schema.GetProperty("attributes").EnumerateArray().Single(x => x.GetProperty("name").GetString() == "addresses")
            .GetProperty("subAttributes").EnumerateArray().Any(x => x.GetProperty("name").GetString() == "postalCode").ShouldBeTrue();
        const string login = "rich@example.test";
        var created = await Send("POST", "Users", new
        {
            userName = login, externalId = login,
            name = new { formatted = "Dr Ada L King", givenName = "Ada", middleName = "L", familyName = "King",
                honorificPrefix = "Dr", honorificSuffix = "PhD" },
            emails = new object[] { new { type = "WORK", value = login, primary = true }, new { type = "home", value = "home@other.test" } },
            addresses = new[] { new { type = "work", formatted = "HQ", streetAddress = "1 Lane", locality = "City",
                region = "CA", postalCode = "90001", country = "US" } },
            phoneNumbers = new[] { new { type = "mobile", value = "+15005550001" } },
            roles = new[] { new { type = "work", value = "Analyst", display = "Analyst", primary = true } }
        }, 201);
        var path = "Users/" + created.GetProperty("id").GetString();
        var read = await Send("GET", path);
        read.GetProperty("name").GetProperty("middleName").GetString().ShouldBe("L");
        read.GetProperty("emails")[0].GetProperty("type").GetString().ShouldBe("work");
        await Send("GET", path, status: 404, caller: other);
        static object Replace(string path, object value) => new { op = "Replace", path, value };
        static object Remove(string path) => new { op = "Remove", path };
        Task<JsonElement> Patch(params object[] operations) => Send("PATCH", path, new { operations });
        await Patch(Replace(core + ":phoneNumbers[type eq \"work\"].value", new[] { "+15005550002" }),
            Replace("addresses[type eq \"WORK\"].postalCode", "90002"), Replace("roles[primary eq \"true\"].value", "Lead"),
            Replace("entitlements[type eq \"work\"].value", "reports"), Replace("emails[type eq \"work\"].value", "alias@example.test"),
            Replace("emails[type eq \"home\"].primary", true), Replace("name.middleName", "Byron"),
            Replace("title", new[] { "Engineer" }));
        var updated = await Send("GET", path);
        updated.GetProperty("phoneNumbers")[1].GetProperty("value").GetString().ShouldBe("+15005550002");
        updated.GetProperty("addresses")[0].GetProperty("postalCode").GetString().ShouldBe("90002");
        updated.GetProperty("roles")[0].GetProperty("value").GetString().ShouldBe("Lead");
        updated.GetProperty("entitlements")[0].GetProperty("value").GetString().ShouldBe("reports");
        updated.GetProperty("emails")[0].GetProperty("primary").GetBoolean().ShouldBeFalse();
        updated.GetProperty("userName").GetString().ShouldBe(login);
        (await Login(login, provider: "managed")).StatusCode.ShouldBe(200);
        var selected = await Send("GET", path + "?attributes=emails.value,name.middleName");
        selected.GetProperty("emails")[0].EnumerateObject().Single().Value.GetString().ShouldBe("alias@example.test");
        selected.GetProperty("name").EnumerateObject().Single().Value.GetString().ShouldBe("Byron");
        (await Send("GET", path + "?excludedAttributes=addresses.streetAddress"))
            .GetProperty("addresses")[0].TryGetProperty("streetAddress", out _).ShouldBeFalse();
        async Task<int> Count(string filter, HttpClient? caller = null) =>
            (await Send("GET", "Users?filter=" + Uri.EscapeDataString(filter), caller: caller)).GetProperty("totalResults").GetInt32();
        const string work = "emails[type eq \"work\"].value eq \"alias@example.test\"";
        (await Count(work + " and active eq true")).ShouldBe(1);
        (await Count(work, other)).ShouldBe(0);
        (await Count("emails.value eq \"home@other.test\"")).ShouldBe(1);
        (await Count("emails[type eq \"work\"].value eq \"home@other.test\"")).ShouldBe(0);

        var noTarget = await Send("PATCH", path, new { operations = new[] { new { op = "remove", value = new { title = "x" } } } }, 400);
        noTarget.GetProperty("scimType").GetString().ShouldBe("noTarget");
        foreach (var invalid in new[]
        {
            Replace("addresses[type eq \"work\"].value", "x"),
            Replace("emails[type co \"work\"].value", "a@example.test"),
            Replace("emails[type eq \"work\"].value", "invalid"),
            Replace("roles", new[] { new { type = "one", value = "a" }, new { type = "ONE", value = "b" } }),
            Replace("phoneNumbers", new[] { new { value = "a", primary = true }, new { value = "b", primary = true } }),
            Replace("addresses", new[] { new { type = "home" } }),
            Replace("roles", Enumerable.Range(1, 11).Select(i => new { value = i.ToString() })),
            Replace("entitlements", new[] { new { value = new string('a', 1025) } }),
            Replace("roles[primary eq false].unknown", "bad")
        })
            await Send("PATCH", path, new { operations = new[] { Replace("active", false), invalid } }, 400);
        (await Send("GET", path)).GetProperty("meta").GetProperty("version").GetString()
            .ShouldBe(updated.GetProperty("meta").GetProperty("version").GetString());

        var cleaned = await Patch(new { op = "add", path = "emails", value = new[] { new { value = "extra@example.test", type = "other" } } },
            Remove("emails[type eq \"home\"].value"), Remove("addresses[type eq \"work\"].region"),
            Remove("roles[value eq \"Lead\"]"), Remove("phoneNumbers[type eq \"mobile\"]"),
            Remove("entitlements"), Replace("phoneNumbers[type eq \"work\"]", new { value = "+15005550003" }));
        cleaned.GetProperty("emails").GetArrayLength().ShouldBe(2);
        cleaned.GetProperty("phoneNumbers").EnumerateArray().Single().GetProperty("value").GetString().ShouldBe("+15005550003");
        cleaned.GetProperty("addresses")[0].TryGetProperty("region", out _).ShouldBeFalse();
        cleaned.TryGetProperty("roles", out _).ShouldBeFalse();
        cleaned.TryGetProperty("entitlements", out _).ShouldBeFalse();
        await Send("PUT", path, new { userName = login, externalId = login });
        (await Send("GET", path)).TryGetProperty("addresses", out _).ShouldBeFalse();
        (await Count(work)).ShouldBe(0);
        (await Count("emails.value eq \"rich@example.test\"")).ShouldBe(1);
        var seeded = await Patch(Replace("roles[primary eq true].value", "Staff"),
            Replace("addresses[type eq \"work\"].postalCode", "12345"),
            Replace("emails[type eq \"other\"].value", "third@other.test"),
            new { op = "add", path = "addresses[type eq \"work\"]", value = new { country = "US" } });
        seeded.GetProperty("roles")[0].GetProperty("primary").GetBoolean().ShouldBeTrue();
        seeded.GetProperty("addresses")[0].GetProperty("postalCode").GetString().ShouldBe("12345");
        seeded.GetProperty("emails")[1].GetProperty("primary").GetBoolean().ShouldBeFalse();
    }
}
