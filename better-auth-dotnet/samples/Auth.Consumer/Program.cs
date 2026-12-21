using Auth.GuestAccess;
using System.Net;
using Auth.Abstractions;
using Auth.AspNetCore;
using Auth.Security;
using Auth.Social;
using Auth.Passwordless;
using Auth.ApiKeys;
using Auth.Enterprise;
using Auth.Scim;
using Auth.TwoFactor;
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddLogging();
services.AddAuth("Server=localhost;Database=Unused", "example.test");
services.AddAuthSecurity();
// A console host has no WebApplicationBuilder to register endpoint routing.
services.AddRouting();
services.AddAuthentication("Auth").AddAuthSession();
services.AddAuthGuestAccess();
services.AddTwoFactor();
services.AddPasswordless(options => options.ForTenant = (_, _) => null);
services.AddApiKeys(options => options.ForTenant = (_, _) => null);
services.AddEnterprise(options => options.ForTenant = (_, _) => []);
services.AddScim(options => options.ForTenant = (_, _) => []);
services.AddGenericOAuth(options => options.ForTenant = (_, _) => null);
await using var provider = services.BuildServiceProvider(new ServiceProviderOptions
{
    ValidateScopes = true,
    ValidateOnBuild = true
});
await using var scope = provider.CreateAsyncScope();
var client = scope.ServiceProvider;
client.GetRequiredService<IAuthContext>().UsePlatform(IPAddress.Loopback);
client.GetRequiredService<ITwoFactorService>();
client.GetRequiredService<IPasswordlessService>();
client.GetRequiredService<IApiKeyService>();
client.GetRequiredService<IEnterpriseService>();
client.GetRequiredService<IScimService>();
client.GetRequiredService<ISocialLoginService>();
var invitations = client.GetRequiredService<IInvitationService>();
var tenants = client.GetRequiredService<ITenantService>();
var policies = client.GetRequiredService<ITenantPolicyService>();
// A platform binding alone cannot grant administrator privileges. No database connection is needed here.
var denied = await tenants.GetTenantAsync("studio");
if (denied.StatusCode != 401) throw new InvalidOperationException("Expected a platform session check.");
Console.WriteLine("Resolved platform services and verified unauthenticated access is denied.");
