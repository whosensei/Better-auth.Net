#if SOCIAL_TESTS
using Auth.AspNetCore;
using System.Security.Cryptography;
using System.Text.Json;

internal static class TestAdmin
{
    internal static async Task CreateAsync(IServiceProvider services, IHostEnvironment host)
    {
        var email = $"platform-{Guid.NewGuid():N}@example.test";
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await services.CreatePlatformAdminAsync(email, password);
        var folder = Path.Combine(host.ContentRootPath, ".test-inbox");
        Directory.CreateDirectory(folder);
        var file = Path.Combine(folder, "platform-test.json");
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        await using var stream = new FileStream(file, options);
        await JsonSerializer.SerializeAsync(stream, new { email, password });
    }
}
#endif
