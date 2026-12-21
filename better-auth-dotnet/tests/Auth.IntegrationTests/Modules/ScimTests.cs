using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Auth.Abstractions;
using Auth.Enterprise;
using Auth.Core.Credentials;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    [Fact]
    public async Task DirectoryLifecycleControlsFederationAndMembership()
    {
        using var client = fixture.Client("one");
        const string root = "scim/v2/";
        (await client.GetAsync(root + "Users", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        client.DefaultRequestHeaders.Authorization = new("Bearer", Secret + "one");
        foreach (var type in new[] { "ServiceProviderConfig", "Schemas", "ResourceTypes", "ResourceTypes/User" })
            (await client.GetAsync(root + type, Ct)).EnsureSuccessStatusCode();

        async Task<JsonElement> Send(string method, string path, object? body = null, int status = 200, string? version = null)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), root + path);
            if (body != null) request.Content = new StringContent(ScimDocument(method, path, body).GetRawText(), Encoding.UTF8, "application/scim+json");
            if (version != null) request.Headers.TryAddWithoutValidation("If-Match", version);
            using var reply = await client.SendAsync(request, Ct);
            ((int)reply.StatusCode).ShouldBe(status);
            return status == 204 ? default : await reply.Content.ReadFromJsonAsync<JsonElement>(Ct);
        }

        // Okta probes discovery, empty searches, case folding and duplicate creation.
        await Send("GET", "Users/" + Guid.NewGuid(), status: 404);
        (await Send("GET", "Users?filter=userName%20eq%20%22absent@example.test%22"))
            .GetProperty("totalResults").GetInt32().ShouldBe(0);
        const string email = "managed@example.test";
        var user = new { userName = email, externalId = email, name = new { givenName = "First", familyName = "Last" },
            emails = new[] { new { value = email } }, active = true };
        var created = await Send("POST", "Users", user, 201);
        var id = created.GetProperty("id").GetString();
        var path = "Users/" + id;
        var version = created.GetProperty("meta").GetProperty("version").GetString();
        await Send("POST", "Users", user, 409);
        await Send("POST", "Users", new { userName = "person@wrong.test" }, 400);
        await Send("GET", path);
        (await Send("GET", "Users?filter=userName%20eq%20%22MANAGED@EXAMPLE.TEST%22"))
            .GetProperty("Resources")[0].GetProperty("id").GetString().ShouldBe(id);
        await Send("GET", "Users?filter=userName%20co%20%22example%22", status: 400);
        (await Send("GET", "Users?filter=userName%20eq%20%22managed@example.test%22")).GetProperty("totalResults").GetInt32().ShouldBe(1);
        (await Login(email, provider: "managed")).IsSuccess.ShouldBeTrue();
        (await Login(email)).StatusCode.ShouldBe(403);
        using var scope = Scope();
        var passwordless = scope.ServiceProvider.GetRequiredService<IPasswordlessService>();
        await passwordless.SendAsync(new(email), Ct);
        (await passwordless.SignInAsync(new(email, fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp)),
            false, Ct)).StatusCode.ShouldBe(403);
        var group = await Send("POST", "Groups", new { displayName = "Staff", externalId = "group" }, 201);
        var groupPath = "Groups/" + group.GetProperty("id").GetString();
        var members = new[] { new { value = id } };
        await Send("PATCH", groupPath, new { Operations = new[] { new { op = "add", path = "members", value = members } } });
        (await Send("GET", groupPath)).GetProperty("members").GetArrayLength().ShouldBe(1);
        await Send("GET", "Groups?filter=displayName%20eq%20%22Staff%22");
        await Send("PATCH", groupPath, new { Operations = new[] { new { op = "remove", path = $"members[value eq \"{id}\"]" } } });
        await Send("PUT", groupPath, new { displayName = "Renamed", members });
        await Send("PUT", groupPath, new { displayName = "Unknown", members = new[] { new { value = Guid.NewGuid() } } }, 400);
        var disable = new { Operations = new[] { new { op = "replace", path = "active", value = "False" } } };
        await Send("PATCH", path, disable, version: version);
        await Send("PATCH", path, disable, 412, version);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(403);
        await Send("PUT", path, user);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(200);
        await Send("DELETE", path, status: 204);
        await Send("GET", path, status: 404);
        (await Send("GET", groupPath)).GetProperty("members").GetArrayLength().ShouldBe(0);
        (await Send("GET", "Users?filter=userName%20eq%20%22managed@example.test%22")).GetProperty("totalResults").GetInt32().ShouldBe(0);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(403);
        await Send("POST", "Users", new { userName = email, externalId = "different" }, 409);
        var attempts = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ =>
            client.PostAsync(root + "Users", new StringContent(ScimDocument("POST", "Users", user).GetRawText(), Encoding.UTF8, "application/scim+json"), Ct)));
        var winner = attempts.Single(a => a.StatusCode == HttpStatusCode.Created);
        attempts.Single(a => a != winner).StatusCode.ShouldBeOneOf(HttpStatusCode.Conflict, HttpStatusCode.PreconditionFailed);
        (await winner.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("id").GetString().ShouldBe(id);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(200);
        // Google may delete directly or after suspending a still-listed member.
        await Send("PUT", groupPath, new { displayName = "Renamed", members });
        await Send("PATCH", path, disable);
        (await Send("GET", groupPath)).GetProperty("members").GetArrayLength().ShouldBe(1);
        await Send("DELETE", path, status: 204);
        (await Send("GET", groupPath)).GetProperty("members").GetArrayLength().ShouldBe(0);
        await Send("DELETE", groupPath, status: 204);
        await Send("GET", path, status: 404);
        (await Login(email, provider: "managed")).StatusCode.ShouldBe(403);
    }
}
