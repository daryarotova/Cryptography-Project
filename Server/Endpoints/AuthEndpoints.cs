using System.Security.Claims;
using CryptoProject.Contracts;
using CryptoProject.Server.Services;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace CryptoProject.Server.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuth(this WebApplication app)
    {
        var group = app.MapGroup("/api/auth")
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));
        group.MapPost("/register", RegisterAsync).WithName("Register")
            .WithSummary("Регистрация пользователя").ProducesProblem(400).ProducesProblem(409);
        group.MapPost("/login", LoginAsync).WithName("Login")
            .WithSummary("Создание сессии").ProducesProblem(400).ProducesProblem(401);
        group.MapGet("/me", MeAsync).RequireAuthorization().WithName("CurrentUser")
            .WithSummary("Текущий пользователь").ProducesProblem(401);
    }

    private static async Task<Created<RegisterResponse>> RegisterAsync(
        RegisterRequest request, IAuthService service, CancellationToken ct) =>
        TypedResults.Created("/api/auth/me", await service.RegisterAsync(request, ct));

    private static async Task<Ok<LoginResponse>> LoginAsync(
        LoginRequest request, IAuthService service, CancellationToken ct) =>
        TypedResults.Ok(await service.LoginAsync(request, ct));

    private static async Task<Ok<RegisterResponse>> MeAsync(
        ClaimsPrincipal user, IAuthService service, CancellationToken ct) =>
        TypedResults.Ok(await service.GetUserAsync(GetUserId(user), ct));

    internal static Guid GetUserId(ClaimsPrincipal user) =>
        Guid.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!);
}