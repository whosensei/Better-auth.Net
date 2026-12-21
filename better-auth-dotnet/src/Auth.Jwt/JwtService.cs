using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;

namespace Auth.Jwt;

internal sealed class JwtService(IPluginRunner runner, JwtRoutes routes) : IJwtService, IJwtServerService
{
    public Task<AuthResult<JwtResponse>> GetTokenAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<JwtHandler, JwtResponse>(new("/token", Write: false),
            (handler, client, ct) => handler.TokenAsync(client, ct), cancellation);

    public Task<AuthResult<JwtKeySet>> GetJwksAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<JwtHandler, JwtKeySet>(new(routes.JwksPath, Write: false),
            (handler, client, ct) => handler.KeysAsync(ct), cancellation);

    public Task<AuthResult<JwtResponse>> SignJwtAsync(JwtSignRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<JwtHandler, JwtResponse>(new("/jwt/sign"),
            (handler, client, ct) => handler.SignAsync(request, null, ct), cancellation);

    public Task<AuthResult<JsonElement>> VerifyJwtAsync(string token, CancellationToken cancellation = default) =>
        runner.RunAsync<JwtHandler, JsonElement>(new("/jwt/verify", Write: false),
            (handler, client, ct) => handler.VerifyAsync(token, ct), cancellation);
}
