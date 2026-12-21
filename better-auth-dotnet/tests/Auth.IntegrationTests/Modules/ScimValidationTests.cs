using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Auth.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private const string UserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
    private const string GroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
    private const string EnterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    private const string PatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

    private static JsonElement ScimDocument(string method, string path, object body)
    {
        var schema = method == "PATCH" ? PatchSchema : path.StartsWith("Groups", StringComparison.Ordinal) ? GroupSchema : UserSchema;
        var document = JsonSerializer.SerializeToNode(body)!.AsObject();
        document.Add("schemas", JsonSerializer.SerializeToNode(new[] { schema }));
        return JsonSerializer.SerializeToElement(document);
    }

    [Fact]
    public async Task ScimPatchAuthorizesBeforeReadingAndHonorsConfiguredLimits()
    {
        using var host = fixture.Factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.PostConfigure<Auth.Scim.ScimOptions>(options =>
            {
                options.MaxPatchDocumentBytes = 512;
                options.MaxPatchOperations = 3;
                options.MaxPatchTargets = 5;
                options.MaxPatchPathLength = 40;
            })));
        using var client = host.CreateClient();
        client.BaseAddress = new("https://one.example.test/api/auth/scim/v2/");
        using var unauthorized = await client.PatchAsync("Users/unknown", new StringContent(new string('x', 513)), Ct);
        ((int)unauthorized.StatusCode).ShouldBe(401);
        unauthorized.Headers.WwwAuthenticate.Single().Scheme.ShouldBe("Bearer");
        client.DefaultRequestHeaders.Authorization = new("Bearer", Secret + "one");
        using var create = await client.PostAsJsonAsync("Groups", ScimDocument("POST", "Groups", new { displayName = "Limits" }), Ct);
        var group = await create.Content.ReadFromJsonAsync<JsonElement>(Ct);
        var path = "Groups/" + group.GetProperty("id").GetString();
        async Task Reject(string error, params object[] operations)
        {
            using var result = await client.PatchAsJsonAsync(path, ScimDocument("PATCH", path, new { Operations = operations }), Ct);
            ((int)result.StatusCode).ShouldBe(400);
            (await result.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("scimType").GetString().ShouldBe(error);
        }
        var change = new { op = "replace", path = "displayName", value = "Changed" };
        await Reject("tooMany", change, change, change, change);
        await Reject("tooMany", change, new { op = "add", path = "members", value = new int[5] });
        await Reject("tooMany", new { op = "replace", value = new { a = 1, b = 2, c = 3, d = 4, e = 5, f = 6 } });
        await Reject("invalidPath", new { op = "remove", path = new string('a', 41) });
        using var oversized = await client.PatchAsJsonAsync(path, new { value = new string('x', 513) }, Ct);
        ((int)oversized.StatusCode).ShouldBe(413);
        var unchanged = await client.GetFromJsonAsync<JsonElement>(path, Ct);
        unchanged.GetProperty("displayName").GetString().ShouldBe("Limits");
    }

    [Fact]
    public async Task ScimRejectsInvalidDocumentsBeforeWriting()
    {
        using var client = fixture.Client("one");
        client.DefaultRequestHeaders.Authorization = new("Bearer", Secret + "one");
        async Task<JsonElement> Send(string method, string path, object body, int status, string? error = null)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), "scim/v2/" + path);
            request.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/scim+json");
            using var response = await client.SendAsync(request, Ct);
            ((int)response.StatusCode).ShouldBe(status);
            response.Content.Headers.ContentType!.MediaType.ShouldBe("application/scim+json");
            var json = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
            if (error != null)
            {
                json.GetProperty("schemas")[0].GetString().ShouldBe("urn:ietf:params:scim:api:messages:2.0:Error");
                json.GetProperty("scimType").GetString().ShouldBe(error);
                json.GetProperty("status").GetString().ShouldBe(status.ToString());
            }
            return json;
        }

        const string userName = "validation@example.test";
        await Send("POST", "Users", "{", 400, "invalidSyntax");
        await Send("POST", "Users", new { userName }, 400, "invalidValue");
        foreach (var schemas in new object[] { UserSchema, Array.Empty<string>(), new[] { UserSchema, UserSchema },
            new[] { GroupSchema }, new[] { EnterpriseSchema }, new[] { UserSchema, "unknown" } })
            await Send("POST", "Users", new { schemas, userName }, 400, "invalidValue");
        await Send("POST", "Users", new { schemas = new[] { UserSchema }, emails = new[] { new { value = userName } } },
            400, "invalidValue");
        await Send("POST", "Groups", new { schemas = new[] { UserSchema }, displayName = "wrong" }, 400, "invalidValue");
        var document = new Dictionary<string,object>
        {
            ["schemas"] = new[] { UserSchema }, ["userName"] = userName, ["externalId"] = userName,
            [EnterpriseSchema] = new { department = "Ops" }
        };
        await Send("POST", "Users", document, 400, "invalidValue");
        document["schemas"] = new[] { EnterpriseSchema, UserSchema };
        var created = await Send("POST", "Users", document, 201);
        var path = "Users/" + created.GetProperty("id").GetString();
        await Send("POST", "Users", document, 409, "uniqueness");
        await Send("PUT", path, new { userName }, 400, "invalidValue");
        await Send("PATCH", path, new { Operations = Array.Empty<object>() }, 400, "invalidValue");
        await Send("PATCH", path, new { schemas = new[] { PatchSchema, UserSchema }, Operations = Array.Empty<object>() }, 400, "invalidValue");
        await Send("PATCH", path, new { schemas = new[] { PatchSchema }, Operations = new[] { new { op = "remove" } } }, 400, "noTarget");

        static object Patch(params object[] operations) => new { schemas = new[] { PatchSchema }, Operations = operations };
        static object Replace(string path, object value) => new { op = "replace", path, value };
        var disable = Replace("active", false);
        await Send("PATCH", path, Patch(Enumerable.Repeat(disable, 2001).ToArray()), 400, "tooMany");
        await Send("PATCH", path, Patch(disable, Replace("emails", new int[4000])), 400, "tooMany");
        await Send("PATCH", path, Patch(Replace(new string('x', 1025), true)), 400, "invalidPath");
        await Send("PATCH", path, Patch(new { value = new Dictionary<string,bool> { [new string('x', 1025)] = true } }),
            400, "invalidPath");
        foreach (var invalid in new[] { Replace("id", "other"), Replace("schemas", new[] { UserSchema }),
            Replace(UserSchema + ":meta.version", "wrong"), Replace("externalId", "other"),
            Replace(EnterpriseSchema + ":manager.displayName", "Other"), new { op = "remove", path = "userName" },
            new { op = "add", value = new { Id = "other" } } })
        {
            await Send("PATCH", path, Patch(invalid, disable), 400, "mutability");
            await Send("PATCH", path, Patch(disable, invalid), 400, "mutability");
        }
        foreach (var invalid in new[] { Replace("badField", new { key = "x" }), Replace("name.unknown", "x"),
            Replace("name", new { bad = "x" }), Replace("department", "x"), Replace(EnterpriseSchema + ":title", "x"),
            Replace(EnterpriseSchema, new { title = "x" }), Replace("roles.bad", "x"), Replace("groups", "x") })
            await Send("PATCH", path, Patch(disable, invalid), 400, "invalidPath");
        await Send("PATCH", path, Patch(Replace("userName", "invalid"), Replace("userName", userName)), 400, "invalidValue");
        await Send("PATCH", path, Patch(new { op = "replace", value = new Dictionary<string,bool> { ["active"] = false, ["ACTIVE"] = true } }), 400, "invalidValue");
        var unchanged = await Send("PATCH", path, Patch(), 200);
        static string? Version(JsonElement entry) => entry.GetProperty("meta").GetProperty("version").GetString();
        Version(unchanged).ShouldBe(Version(created));
        var read = await client.GetFromJsonAsync<JsonElement>("scim/v2/" + path, Ct);
        Version(read).ShouldBe(Version(created));
        read.GetProperty("active").GetBoolean().ShouldBeTrue();
        (await Login(userName, provider: "managed")).StatusCode.ShouldBe(200);
        var changed = await Send("PATCH", path, Patch(new { path = EnterpriseSchema + ":department", value = "IT" }), 200);
        changed.GetProperty(EnterpriseSchema).GetProperty("department").GetString().ShouldBe("IT");

        // Entra sends filtered replacements before the selected values exist.
        var entra = await Send("PATCH", path, Patch(
            Replace("phoneNumbers[type eq \"work\"].value", "+1-555-0100"),
            Replace("name.familyName", "King"), Replace("addresses[type eq \"work\"].postalCode", "94105"),
            Replace("roles[type eq \"work\"].value", "engineer"), Replace("entitlements[type eq \"work\"].value", "vpn"),
            Replace("emails[type eq \"other\"].value", "secondary@example.test")), 200);
        entra.GetProperty("name").GetProperty("familyName").GetString().ShouldBe("King");
        entra.GetProperty("addresses")[0].GetProperty("postalCode").GetString().ShouldBe("94105");
        entra.GetProperty("phoneNumbers")[0].GetProperty("value").GetString().ShouldBe("+1-555-0100");
        entra.GetProperty("roles")[0].GetProperty("value").GetString().ShouldBe("engineer");
        entra.GetProperty("entitlements")[0].GetProperty("value").GetString().ShouldBe("vpn");
        entra.GetProperty("emails")[0].GetProperty("primary").GetBoolean().ShouldBeTrue();
        entra.GetProperty("emails")[1].GetProperty("primary").GetBoolean().ShouldBeFalse();

        var group = await Send("POST", "Groups", new { schemas = new[] { GroupSchema }, displayName = "Validation" }, 201);
        var groupPath = "Groups/" + group.GetProperty("id").GetString();
        var members = Replace("members", new[] { new { value = created.GetProperty("id").GetString() } });
        await Send("PATCH", groupPath, Patch(members, Replace("meta", new { })), 400, "mutability");
        await Send("PATCH", groupPath, Patch(members, new { op = "remove", path = "displayName" }), 400, "mutability");
        await Send("PATCH", groupPath, Patch(members, Replace("active", true)), 400, "invalidPath");
        await Send("PATCH", groupPath, Patch(Replace("members",
            new[] { new { type = "Group", value = created.GetProperty("id").GetString() } })), 400, "invalidValue");
        var current = await client.GetFromJsonAsync<JsonElement>("scim/v2/" + groupPath, Ct);
        current.GetProperty("members").GetArrayLength().ShouldBe(0);
        Version(current).ShouldBe(Version(group));

        using var scope = Scope();
        var service = scope.ServiceProvider.GetRequiredService<IScimService>();
        var failure = await service.ExecuteAsync(new(Secret + "one", "Users", "PATCH",
            created.GetProperty("id").GetString(), JsonSerializer.SerializeToElement(Patch(disable, Replace("id", "x")))), Ct);
        failure.StatusCode.ShouldBe(400);
        failure.ErrorCode.ShouldBe("mutability");
    }
}
