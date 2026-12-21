using System.Security.Cryptography;
using System.Text;
using CryptoProject.Contracts;
using CryptoProject.Server.Data;
using CryptoProject.Server.Middleware;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CryptoProject.Server.Services;

public interface IAuthService
{
    Task<RegisterResponse> RegisterAsync(RegisterRequest request, CancellationToken ct);
    Task<LoginResponse> LoginAsync(LoginRequest request, CancellationToken ct);
    Task<Guid?> ValidateTokenAsync(string token, CancellationToken ct);
    Task<RegisterResponse> GetUserAsync(Guid userId, CancellationToken ct);
}

public sealed class AuthService(
    AppDbContext db,
    IPasswordHasher<UserAccount> hasher,
    ServerSettings settings) : IAuthService
{
    public async Task<RegisterResponse> RegisterAsync(RegisterRequest request, CancellationToken ct)
    {
        string login = Validate(request.Login, request.Password);
        var user = new UserAccount
        {
            Id = Guid.NewGuid(),
            Login = login,
            NormalizedLogin = login.ToUpperInvariant()
        };
        user.PasswordHash = hasher.HashPassword(user, request.Password);
        db.Users.Add(user);

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (
            ex.InnerException is SqliteException { SqliteExtendedErrorCode: 2067 })
        {
            throw new ApiException(409, "Этот логин уже занят.");
        }

        return new RegisterResponse(user.Id, user.Login);
    }

    public async Task<LoginResponse> LoginAsync(LoginRequest request, CancellationToken ct)
    {
        string normalized = Validate(request.Login, request.Password).ToUpperInvariant();
        var user = await db.Users.SingleOrDefaultAsync(x => x.NormalizedLogin == normalized, ct);

        if (user is null)
            throw new ApiException(401, "Неверный логин или пароль.");

        var result = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
        if (result == PasswordVerificationResult.Failed)
            throw new ApiException(401, "Неверный логин или пароль.");

        if (result == PasswordVerificationResult.SuccessRehashNeeded)
            user.PasswordHash = hasher.HashPassword(user, request.Password);

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long expires = checked(now + settings.SessionMinutes * 60L);
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

        await db.Sessions.Where(x => x.ExpiresAt <= now).ExecuteDeleteAsync(ct);
        db.Sessions.Add(new UserSession
        {
            TokenHash = HashToken(token),
            UserId = user.Id,
            ExpiresAt = expires
        });
        await db.SaveChangesAsync(ct);
        return new LoginResponse(token, DateTimeOffset.FromUnixTimeSeconds(expires));
    }

    public async Task<Guid?> ValidateTokenAsync(string token, CancellationToken ct)
    {
        if (token.Length != 64 || token.Any(c => !Uri.IsHexDigit(c)))
            return null;

        string hash = HashToken(token);
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return await db.Sessions.AsNoTracking()
            .Where(x => x.TokenHash == hash && x.ExpiresAt > now)
            .Select(x => (Guid?)x.UserId).SingleOrDefaultAsync(ct);
    }

    public async Task<RegisterResponse> GetUserAsync(Guid userId, CancellationToken ct)
    {
        return await db.Users.AsNoTracking().Where(x => x.Id == userId)
            .Select(x => new RegisterResponse(x.Id, x.Login)).SingleAsync(ct);
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    private static string Validate(string? login, string? password)
    {
        login = login?.Trim();
        if (login is null || login.Length is < 3 or > 32 ||
            login.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')))
            throw new ApiException(400, "Логин: 3–32 символа, латинские буквы, цифры, _, - или .");

        if (string.IsNullOrWhiteSpace(password) || password.Length is < 8 or > 128)
            throw new ApiException(400, "Пароль должен содержать от 8 до 128 символов.");

        return login;
    }
}