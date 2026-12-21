
using CryptoProject.Contracts;
using CryptoProject.Server.Data;
using CryptoProject.Server.Middleware;
using Microsoft.EntityFrameworkCore;

namespace CryptoProject.Server.Services;

public sealed record FileDownload(FileStream Stream, string DownloadName);

public interface IFileService
{
    Task InitializeAsync(CancellationToken ct);
    Task<StoredFileResponse[]> ListAsync(Guid userId, CancellationToken ct);
    Task<StoredFileResponse> UploadAsync(Guid userId, string originalName, Stream input, CancellationToken ct);
    Task<FileDownload> DownloadAsync(Guid userId, Guid fileId, CancellationToken ct);
    Task DeleteAsync(Guid userId, Guid fileId, CancellationToken ct);
}

public sealed class FileService(
    IDbContextFactory<AppDbContext> factory,
    ServerSettings settings,
    ILogger<FileService> logger) : IFileService, IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task InitializeAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(settings.FilesDirectory);
        Directory.CreateDirectory(settings.TemporaryDirectory);
        await using var db = await factory.CreateDbContextAsync(ct);
        await db.Database.EnsureCreatedAsync(ct);
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;", ct);

        foreach (string path in Directory.EnumerateFiles(settings.TemporaryDirectory))
        {
            ct.ThrowIfCancellationRequested();
            File.Delete(path);
        }

        var files = await db.Files.ToListAsync(ct);
        foreach (var file in files)
        {
            if (!File.Exists(GetPath(file)))
            {
                logger.LogWarning("Removing metadata for missing file {FileId}", file.Id);
                db.Files.Remove(file);
            }
        }
        await db.SaveChangesAsync(ct);

        var expected = files.Select(GetPath).ToHashSet(StringComparer.Ordinal);
        foreach (string path in Directory.EnumerateFiles(settings.FilesDirectory, "*.rcfs", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();
            if (!expected.Contains(path))
                File.Delete(path);
        }

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        await db.Sessions.Where(x => x.ExpiresAt <= now).ExecuteDeleteAsync(ct);
    }

    public async Task<StoredFileResponse[]> ListAsync(Guid userId, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var files = await db.Files.AsNoTracking().Where(x => x.UserId == userId)
            .OrderByDescending(x => x.UploadedAt).ThenBy(x => x.Id).ToArrayAsync(ct);
        return files.Select(ToResponse).ToArray();
    }

    public async Task<StoredFileResponse> UploadAsync(
        Guid userId, string originalName, Stream input, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(originalName) || originalName.Length > 255 ||
            originalName is "." or ".." ||
            originalName.Any(c => char.IsControl(c) || c is '/' or '\\'))
            throw new ApiException(400, "Укажите имя файла без пути, длиной до 255 символов.");

        string temporary = Path.Combine(settings.TemporaryDirectory, Guid.NewGuid().ToString("N") + ".part");
        try
        {
            long length = 0;
            await using (var output = new FileStream(temporary, FileMode.CreateNew,
                FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous))
            {
                byte[] buffer = new byte[65536];
                int count;
                while ((count = await input.ReadAsync(buffer, ct)) > 0)
                {
                    if (length + count > ServerSettings.MaxFileBytes)
                        throw new ApiException(413, "Размер контейнера превышает 128 МиБ.");
                    await output.WriteAsync(buffer.AsMemory(0, count), ct);
                    length += count;
                }
                if (length == 0)
                    throw new ApiException(400, "Зашифрованный контейнер не может быть пустым.");
                await output.FlushAsync(ct);
                output.Flush(flushToDisk: true);
            }

            var file = new StoredFile
            {
                Id = Guid.NewGuid(),
                UserId = userId,
                OriginalName = originalName,
                SizeBytes = length,
                UploadedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            };

            await _gate.WaitAsync(ct);
            try
            {
                string target = GetPath(file);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Move(temporary, target);
                await using var db = await factory.CreateDbContextAsync(ct);
                db.Files.Add(file);
                await db.SaveChangesAsync(ct);
                return ToResponse(file);
            }
            finally
            {
                _gate.Release();
            }
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    public async Task<FileDownload> DownloadAsync(Guid userId, Guid fileId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var file = await FindAsync(db, userId, fileId, ct);
            try
            {
                return new FileDownload(new FileStream(GetPath(file), FileMode.Open,
                    FileAccess.Read, FileShare.Read | FileShare.Delete, 65536,
                    FileOptions.Asynchronous | FileOptions.SequentialScan), $"{file.Id:N}.rcfs");
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                throw new ApiException(404, "Файл не найден.");
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task DeleteAsync(Guid userId, Guid fileId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var file = await FindAsync(db, userId, fileId, ct);
            db.Files.Remove(file);
            await db.SaveChangesAsync(ct);
            TryDelete(GetPath(file));
        }
        finally
        {
            _gate.Release();
        }
    }

    private static async Task<StoredFile> FindAsync(
        AppDbContext db, Guid userId, Guid fileId, CancellationToken ct) =>
        await db.Files.SingleOrDefaultAsync(x => x.Id == fileId && x.UserId == userId, ct)
        ?? throw new ApiException(404, "Файл не найден.");

    private string GetPath(StoredFile file) => Path.Combine(
        settings.FilesDirectory, file.UserId.ToString("N"), $"{file.Id:N}.rcfs");

    private static StoredFileResponse ToResponse(StoredFile file) => new(
        file.Id, file.OriginalName, $"/files/{file.UserId:N}/{file.Id:N}.rcfs",
        file.SizeBytes, DateTimeOffset.FromUnixTimeSeconds(file.UploadedAt));

    private void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "File cleanup deferred until restart: {Path}", path);
        }
    }

    public void Dispose() => _gate.Dispose();
}