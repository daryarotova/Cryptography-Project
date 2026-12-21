using System.Security.Cryptography;
using CryptoProject.Contracts;
using CryptoProject.Crypto;
using CryptoProject.Crypto.Containers;

namespace CryptoProject.Client;

public sealed class FileOperations(ApiClient api)
{
    private const long MaxContainerBytes = 128L * 1024 * 1024;

    public async Task<StoredFileResponse> UploadAsync(
        string sourcePath, string keyPath, CipherParameters parameters, CancellationToken ct)
    {
        if (api.User is null)
            throw new InvalidOperationException("Сначала выполните вход.");
        sourcePath = Path.GetFullPath(sourcePath);
        keyPath = Path.GetFullPath(keyPath);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(15));
        ct = timeout.Token;

        await using var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read,
            FileShare.Read, 65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
        long encryptedLength = checked((source.Length / parameters.BlockSizeBytes + 1) *
            parameters.BlockSizeBytes + ContainerFormat.HeaderSizeBytes + ContainerFormat.SaltSizeBytes +
            parameters.InitializationVectorSizeBytes + ContainerFormat.AuthenticationTagSizeBytes);
        if (encryptedLength > MaxContainerBytes)
            throw new InvalidDataException("Контейнер превысит ограничение сервера: 128 МиБ.");

        byte[] key = RandomNumberGenerator.GetBytes(parameters.KeySizeBytes);
        try
        {
            await LocalFiles.SaveKeyAsync(keyPath, key, ct);
            string temporary = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            await using var container = LocalFiles.CreateNew(temporary, deleteOnClose: true);
            await Encryptor.EncryptAsync(source, container, key, parameters, ct);
            if (container.Length > MaxContainerBytes)
                throw new InvalidDataException("Контейнер превысил ограничение сервера: 128 МиБ.");
            container.Position = 0;
            return await api.UploadAsync(Path.GetFileName(sourcePath), container, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public async Task DownloadAsync(Guid fileId, string keyPath, string targetPath, CancellationToken ct)
    {
        if (api.User is null)
            throw new InvalidOperationException("Сначала выполните вход.");
        targetPath = Path.GetFullPath(targetPath);
        if (File.Exists(targetPath) || Directory.Exists(targetPath))
            throw new IOException("Путь назначения уже занят. Укажите новое имя файла.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(15));
        ct = timeout.Token;
        byte[] key = await LocalFiles.ReadKeyAsync(Path.GetFullPath(keyPath), ct);
        string temporary = Path.Combine(Path.GetDirectoryName(targetPath)!, $".rcfs-{Guid.NewGuid():N}.part");
        bool created = false;
        try
        {
            using var response = await api.DownloadAsync(fileId, ct);
            await using var input = await response.Content.ReadAsStreamAsync(ct);
            await using (var output = LocalFiles.CreateNew(temporary))
            {
                created = true;
                await Encryptor.DecryptAsync(input, output, key, ct);
                await output.FlushAsync(ct);
                output.Flush(flushToDisk: true);
            }
            ct.ThrowIfCancellationRequested();
            File.Move(temporary, targetPath, overwrite: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (created)
                LocalFiles.TryDelete(temporary);
        }
    }
}