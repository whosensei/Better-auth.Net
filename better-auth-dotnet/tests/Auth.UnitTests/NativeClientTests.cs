using System.Net;
using Auth.AspNetCore;
using Microsoft.AspNetCore.Http;
using Shouldly;

namespace Auth.UnitTests;

public class NativeClientTests
{
    [Fact]
    public void StateIsLocalToOneClientAndHonorsExpiryAndRemoval()
    {
        var accessor = new HttpContextAccessor();
        AuthContext Create()
        {
            var caller = new AuthContext(accessor, new Domain("example.test"), TimeProvider.System);
            caller.UseTenant("one", IPAddress.Loopback);
            return caller;
        }

        var caller = Create();
        var operation = caller.Open();
        operation.Store("session", "value", maxAge: TimeSpan.FromMinutes(1));
        caller.Open().Read("session").ShouldBeNull();
        operation.Publish();
        caller.Open().Read("session").ShouldBe("value");
        Create().Open().Read("session").ShouldBeNull();
        var removal = caller.Open();
        removal.Clear("session");
        caller.Open().Read("session").ShouldBe("value");
        removal.Publish();
        caller.Open().Read("session").ShouldBeNull();
        var expired = caller.Open();
        expired.Store("session", "expired", DateTimeOffset.UnixEpoch);
        expired.Publish();
        caller.Open().Read("session").ShouldBeNull();
        accessor.HttpContext.ShouldBeNull();
    }
}
