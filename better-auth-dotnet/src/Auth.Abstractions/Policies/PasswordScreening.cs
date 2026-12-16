namespace Auth.Abstractions;

/// <summary>Optional remote breach screening. Local checks remain enabled.</summary>
public sealed record PasswordScreening(bool? CheckPwnedPasswords = null);
