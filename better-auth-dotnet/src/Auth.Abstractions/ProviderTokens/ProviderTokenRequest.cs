using System.Text.Json.Serialization;

namespace Auth.Abstractions;

/// <summary>Select the signed-in user's Google or Microsoft connection. No caller-supplied credentials.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ProviderTokenRequest(string? ProviderId = null, Guid? AccountId = null);
