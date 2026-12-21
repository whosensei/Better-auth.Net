using System.Text.Json.Serialization;

namespace Auth.Abstractions;

/// <summary>Omit unchanged fields. An explicit null image clears the saved URL.</summary>
[JsonConverter(typeof(ProfileRequestConverter))]
public sealed class UpdateProfileRequest
{
    /// <summary>New sign-in identifier.</summary>
    public string? Username { get; init; }
    /// <summary>Public rendering of the sign-in identifier.</summary>
    public string? DisplayUsername { get; init; }

    /// <summary>Replacement display name.</summary>
    public string? Name { get; init; }

    /// <summary>HTTPS profile image URL.</summary>
    public string? Image { get => field; init { field = value; HasImage = true; } }

    /// <summary>Whether the caller supplied the image field.</summary>
    public bool HasImage { get; private init; }
}
