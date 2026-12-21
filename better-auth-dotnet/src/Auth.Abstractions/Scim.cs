namespace Auth.Abstractions;

using System.Text.Json;

/// <summary>One directory operation. POST and PUT require resource schemas and PATCH requires PatchOp in Body. Bearer credentials and profile data must remain private.</summary>
public sealed record ScimRequest(string Bearer, string Resource, string Method, string? Id = null,
    JsonElement? Body = null, string? Filter = null, int StartIndex = 1, int Count = 100, string? IfMatch = null,
    string? Attributes = null, string? ExcludedAttributes = null)
{
    /// <summary>Optional transport reader called after authorization with the maximum UTF-8 document size.</summary>
    public Func<int,CancellationToken,Task<AuthResult<JsonElement?>>>? ReadDocument { get; init; }
    /// <inheritdoc/>
    public override string ToString() => nameof(ScimRequest);
}

/// <summary>Authenticated SCIM v2 resource operations and discovery.</summary>
public interface IScimService
{
    /// <summary>Execute a request within the configured directory.</summary>
    Task<AuthResult<JsonElement?>> ExecuteAsync(ScimRequest request, CancellationToken cancellation = default);
}
