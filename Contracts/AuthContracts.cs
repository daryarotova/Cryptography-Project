using System;

namespace CryptoProject.Contracts;

public sealed record RegisterRequest(
    string Login,
    string Password);

public sealed record RegisterResponse(
    Guid UserId,
    string Login);

public sealed record LoginRequest(
    string Login,
    string Password);

public sealed record LoginResponse(
    string AccessToken,
    DateTimeOffset ExpiresAt);