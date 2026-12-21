using System.Security.Claims;
using CryptoProject.Contracts;
using CryptoProject.Server.Middleware;
using CryptoProject.Server.Services;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;

namespace CryptoProject.Server.Endpoints;

public static class FileEndpoints
{
    public static void MapFiles(this WebApplication app)
    {
        var group = app.MapGroup("/api/files").RequireAuthorization();
        group.MapGet("", ListAsync).WithName("ListFiles")
            .WithSummary("Список файлов пользователя").ProducesProblem(401);
        group.MapPost("", UploadAsync).DisableAntiforgery().WithName("UploadFile")
            .WithSummary("Загрузка зашифрованного контейнера")
            .ProducesProblem(400).ProducesProblem(401).ProducesProblem(413);
        group.MapGet("/{id:guid}", DownloadAsync).WithName("DownloadFile")
            .WithSummary("Скачивание зашифрованного контейнера")
            .Produces(200, contentType: "application/octet-stream")
            .ProducesProblem(401).ProducesProblem(404);
        group.MapDelete("/{id:guid}", DeleteAsync).WithName("DeleteFile")
            .WithSummary("Удаление файла пользователя")
            .ProducesProblem(401).ProducesProblem(404);
    }

    private static async Task<Ok<StoredFileResponse[]>> ListAsync(
        ClaimsPrincipal user, IFileService service, CancellationToken ct) =>
        TypedResults.Ok(await service.ListAsync(AuthEndpoints.GetUserId(user), ct));

    private static async Task<Created<StoredFileResponse>> UploadAsync(
        IFormFile file, [FromForm] string originalName,
        ClaimsPrincipal user, IFileService service, CancellationToken ct)
    {
        if (file.Length > ServerSettings.MaxFileBytes)
            throw new ApiException(413, "Размер контейнера превышает 128 МиБ.");
        await using var stream = file.OpenReadStream();
        var result = await service.UploadAsync(AuthEndpoints.GetUserId(user), originalName, stream, ct);
        return TypedResults.Created($"/api/files/{result.Id}", result);
    }

    private static async Task<FileStreamHttpResult> DownloadAsync(
        Guid id, ClaimsPrincipal user, IFileService service, CancellationToken ct)
    {
        var file = await service.DownloadAsync(AuthEndpoints.GetUserId(user), id, ct);
        return TypedResults.File(file.Stream, "application/octet-stream", file.DownloadName);
    }

    private static async Task<NoContent> DeleteAsync(
        Guid id, ClaimsPrincipal user, IFileService service, CancellationToken ct)
    {
        await service.DeleteAsync(AuthEndpoints.GetUserId(user), id, ct);
        return TypedResults.NoContent();
    }
}