using System.Text.Json;
using System.Text.Json.Serialization;

namespace Auth.Abstractions;

// Preserve omitted vs explicit null on both sides of a typed HTTP request.
internal sealed class ProfileRequestConverter : JsonConverter<UpdateProfileRequest>
{
    public override UpdateProfileRequest Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        if (document.RootElement.ValueKind != JsonValueKind.Object) throw new JsonException();
        string? name = null, image = null, username = null, display = null;
        var hasImage = false;
        foreach (var field in document.RootElement.EnumerateObject())
        {
            if (field.NameEquals("name") && name == null && field.Value.ValueKind == JsonValueKind.String)
                name = field.Value.GetString();
            else if (field.NameEquals("image") && !hasImage && field.Value.ValueKind is JsonValueKind.String or JsonValueKind.Null)
            {
                image = field.Value.GetString();
                hasImage = true;
            }
            else if (field.NameEquals("username") && username == null && field.Value.ValueKind == JsonValueKind.String)
                username = field.Value.GetString();
            else if (field.NameEquals("displayUsername") && display == null && field.Value.ValueKind == JsonValueKind.String)
                display = field.Value.GetString();
            else throw new JsonException();
        }
        return hasImage
            ? new() { Name = name, Image = image, Username = username, DisplayUsername = display }
            : new() { Name = name, Username = username, DisplayUsername = display };
    }

    public override void Write(Utf8JsonWriter writer, UpdateProfileRequest value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        if (value.Name != null) writer.WriteString("name", value.Name);
        if (value.HasImage) writer.WriteString("image", value.Image);
        if (value.Username != null) writer.WriteString("username", value.Username);
        if (value.DisplayUsername != null) writer.WriteString("displayUsername", value.DisplayUsername);
        writer.WriteEndObject();
    }
}
