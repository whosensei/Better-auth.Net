using System.Text.Json;
using Auth.Abstractions;
using Auth.AspNetCore;
using Shouldly;

namespace Auth.UnitTests;

public class AccountContractTests
{
    [Fact]
    public void TypedProfilePatchesPreserveOmissionAndExplicitRemoval()
    {
        var name = new UpdateProfileRequest { Name = "Lee" };
        var remove = new UpdateProfileRequest { Image = null };
        JsonSerializer.Serialize(name).ShouldBe("""{"name":"Lee"}""");
        JsonSerializer.Serialize(remove).ShouldBe("""{"image":null}""");
        JsonSerializer.Deserialize<UpdateProfileRequest>(JsonSerializer.Serialize(name))!.HasImage.ShouldBeFalse();
        JsonSerializer.Deserialize<UpdateProfileRequest>(JsonSerializer.Serialize(remove))!.HasImage.ShouldBeTrue();
    }

    [Theory]
    [InlineData("""{"image":1}""")]
    [InlineData("""{"image":null,"image":"https://example.test"}""")]
    [InlineData("""{"email":"other@example.test"}""")]
    [InlineData("""{"name":null}""")]
    [InlineData("[]")]
    public void InvalidProfileFieldsFailClosed(string json) =>
        Should.Throw<JsonException>(() => JsonSerializer.Deserialize<UpdateProfileRequest>(json));

    [Fact]
    public void DeletionDefaultsOffAndDoesNotLogProof()
    {
        new AccountOptions().AllowDeletion(Guid.NewGuid(), "one").ShouldBeFalse();
        new DeleteAccountRequest("secret").ToString().ShouldBe(nameof(DeleteAccountRequest));
    }
}
