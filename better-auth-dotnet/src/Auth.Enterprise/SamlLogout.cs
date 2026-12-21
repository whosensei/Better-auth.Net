namespace Auth.Enterprise;

using System.Security.Cryptography;
using System.Xml;
using System.Xml.Linq;
using static LogoutXml;

internal sealed class SamlLogout(IPluginRunner runner) : ISamlLogout
{
    internal const string Cookie = "__Host-saml-subject";
    internal static string Endpoint(EnterpriseProvider p) =>
        new Uri(p.Callback, "/api/auth/sso/saml2/slo/" + p.Id).AbsoluteUri;

    internal static void Remember(IPluginClient client, IPluginProtection keys, EnterpriseProvider p, Guid user,
        string subject, string? format, string? index)
    {
        var name = new XElement(Assertion + "NameID", format == null ? null : new XAttribute("Format", format), subject);
        if (index != null) name.SetAttributeValue("SessionIndex", index);
        client.State.Store(Cookie, keys.Seal(name.ToString(), Cookie, p.Policy, user.ToString()));
    }

    public Task<AuthResult<SamlPost>> BeginAsync(string providerId, CancellationToken cancellation) =>
        runner.RunAsync<LogoutHandler,SamlPost>(new("/sso/saml2/logout"), (h, client, _) =>
            h.RunAsync(providerId, null, "", client), cancellation);

    public Task<AuthResult<SamlPost>> ReceiveAsync(string providerId, string message, string relayState, CancellationToken cancellation) =>
        runner.RunAsync<LogoutHandler,SamlPost>(new("/sso/saml2/slo"), (h, client, _) =>
            h.RunAsync(providerId, message ?? "", relayState, client), cancellation);
}

internal sealed class LogoutHandler(Registry registry, IProviderStore providers, IFederationStore store,
    IPluginProtection keys, TimeProvider clock)
{
    internal async Task<AuthResult<SamlPost>> RunAsync(string id, string? message, string relay, IPluginClient client)
    {
        if (registry.Get(id) is not { Logout: not null, Oidc: null } p ||
            registry.Certificate(id) is not { HasPrivateKey: true } certificate) return new(404, null);
        var ct = client.Cancellation;
        var now = clock.GetUtcNow();
        client.Audit.Provider = p.Id;
        var requestId = "_" + OpaqueToken.Generate();
        var scope = OpaqueToken.Hash("slo:" + p.Policy);
        if (message == null)
        {
            if (client.HasAuthorization || await client.CurrentAsync() is not { } session || session.SocialProvider != p.Policy ||
                client.State.Read(SamlLogout.Cookie) is not { } value ||
                keys.Open(value, SamlLogout.Cookie, p.Policy, session.User.Id.ToString()) is not { } name) return new(401, null);
            relay = OpaqueToken.Generate();
            var identifier = XElement.Parse(name);
            var index = (string?)identifier.Attribute("SessionIndex");
            identifier.Attribute("SessionIndex")?.Remove();
            var post = Sign(p, certificate, relay, now, requestId, identifier, index: index);
            await store.BeginAsync(OpaqueToken.Hash(relay), scope, requestId[1..], now, p.Lifetime, ct);
            await providers.RevokeAsync(p.Policy, session.User.Id, ct, index == null ? null : [OpaqueToken.Hash(index)]);
            client.ClearSession();
            client.State.Clear(SamlLogout.Cookie);
            return new(200, post);
        }
        if (message.Length is 0 or > 262144 || relay.Length > 80) return new(400, null);
        try
        {
            if (Verify(p, message, now) is not { } xml) return new(401, null);
            if (xml.Name == Protocol + "LogoutResponse")
            {
                var status = xml.Element(Protocol + "Status")?.Element(Protocol + "StatusCode");
                if ((string?)status?.Attribute("Value") != Success ||
                    await store.ConsumeAsync(OpaqueToken.Hash(relay), scope, now, ct) is not { } nonce ||
                    (string?)xml.Attribute("InResponseTo") != "_" + nonce) return new(401, null);
                return new(204, null);
            }
            var subject = xml.Elements(Assertion + "NameID").Single().Value;
            var indexes = xml.Elements(Protocol + "SessionIndex").Select(x => x.Value).ToArray();
            if (indexes.Length > 128 || indexes.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 256)) return new(401, null);
            var incoming = xml.Attribute("ID")!.Value;
            if (!await providers.ReserveAsync(OpaqueToken.Hash(p.Issuer + "\n" + incoming), now + p.Lifetime + p.Skew + p.Skew + TimeSpan.FromSeconds(31), now, ct))
                return new(401, null);
            if (await store.ResolveAsync(p.Authority, subject, p.Mapping?.DirectoryExternalId == null ? p.Directory : null, ct) is Guid user)
            {
                client.Audit.UserId = user;
                await providers.RevokeAsync(p.Policy, user, ct, indexes.Select(x => OpaqueToken.Hash(x)).ToArray());
            }
            return new(200, Sign(p, certificate, relay, now, requestId, null, incoming));
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException or InvalidOperationException or XmlException)
        {
            return new(401, null);
        }
    }
}
