using Microsoft.AspNetCore.Http;

namespace Auth.AspNetCore;

internal sealed record AuthError(string Code);

internal static class OperationResult
{
    internal static async Task<IResult> ToHttp<T>(this Task<AuthResult<T>> operation, HttpContext http)
    {
        return (await operation).ToHttp(http);
    }

    internal static IResult ToHttp<T>(this AuthResult<T> result, HttpContext http)
    {
        if (result.RetryAfterSeconds is int seconds)
        {
            http.Response.Headers.RetryAfter = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return Results.Json(new { code = result.ErrorCode, retryAfter = seconds }, statusCode: result.StatusCode);
        }
        if (!result.IsSuccess)
            return result.ErrorCode == null ? Results.StatusCode(result.StatusCode)
                : Results.Json(new AuthError(result.ErrorCode), statusCode: result.StatusCode);
        if (result.Value is SignInOutcome { Redirect: true, Url: { } url })
            http.Response.Headers.Location = url;
        return result.Value == null ? Results.Text("null", "application/json")
            : Results.Json(result.Value, statusCode: result.StatusCode);
    }
}
