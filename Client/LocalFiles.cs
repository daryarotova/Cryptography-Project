using System.Security.Cryptography;

namespace CryptoProject.Client;

public static class LocalFiles
{
    public static FileStream CreateNew(string path, bool deleteOnClose = false)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = 65536,
            Options = FileOptions.Asynchronous |
                (deleteOnClose ? FileOptions.DeleteOnClose : FileOptions.None)
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    public static async Task SaveKeyAsync(string path, byte[] key, CancellationToken ct)
    {
        bool created = false;
        try
        {
            await using var file = CreateNew(path);
            created = true;
            await file.WriteAsync(key, ct);
            await file.FlushAsync(ct);
            file.Flush(flushToDisk: true);
        }
        catch
        {
            if (created)
                TryDelete(path);
            throw;
        }
    }

    public static async Task<byte[]> ReadKeyAsync(string path, CancellationToken ct)
    {
        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.Read, 4096, FileOptions.Asynchronous);
        if (file.Length is not (16 or 24 or 32))
            throw new InvalidDataException("Файл ключа должен содержать 16, 24 или 32 байта.");
        byte[] key = new byte[(int)file.Length];
        try
        {
            await file.ReadExactlyAsync(key, ct);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    public static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Не удалось удалить временный файл: {path}");
        }
    }
}