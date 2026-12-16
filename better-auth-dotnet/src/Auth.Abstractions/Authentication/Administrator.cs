namespace Auth.Abstractions;

/// <summary>Authenticated platform identity.</summary>
public sealed record Administrator(Guid Id, string Email);
