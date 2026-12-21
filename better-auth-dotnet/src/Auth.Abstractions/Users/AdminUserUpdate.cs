using System.Text.Json.Serialization;

namespace Auth.Abstractions;

/// <summary>Partial administrative edit. Changing email resets verification and revokes access.</summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record AdminUserUpdate(string? Name = null, string? Email = null, bool? EmailVerified = null,
    string? Image = null, bool RemoveImage = false,
    string? Username = null, string? DisplayUsername = null);
