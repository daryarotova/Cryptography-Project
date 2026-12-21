using System.Net;
using System.Security.Cryptography;
using CryptoProject.Client;
using CryptoProject.Crypto;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;

using System.Net.Http.Json;
using CryptoProject.Contracts;

internal static class ClientTests
{
    public static async Task RunAsync(Uri address, string data, Func<Task> restart)
    {
        Directory.CreateDirectory(data);
        var checks = new TestChecks();
        void Check(bool value, string message) => checks.That(value, message);
        Task Expect<T>(Func<Task> action, string message) where T : Exception => checks.ThrowsAsync<T>(action);
        async Task ExpectStatus(Func<Task> action, HttpStatusCode status)
        {
            try { await action(); }
            catch (ApiException ex) { Check(ex.Status == status, "API status"); return; }
            throw new InvalidOperationException("Expected API error " + status);
        }
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = address, Timeout = TimeSpan.FromSeconds(30)
        };
        var api = new ApiClient(http);
        await Expect<ApiException>(() => api.ListAsync(default), "not logged in");
        var user = await api.RegisterAsync("ClientAlice", "Password123!", default);
        await Expect<ApiException>(() => api.RegisterAsync("CLIENTALICE", "Password123!", default), "duplicate");
        await Expect<ApiException>(() => api.LoginAsync("ClientAlice", "WrongPass123!", default), "wrong password");
        Check(api.User is null, "failed login state");
        await api.LoginAsync("ClientAlice", "Password123!", default);
        Check(api.User?.UserId == user.UserId, "me");
        var operations = new FileOperations(api);
        var entries = new List<(Guid Id, string Source, string Key)>();
        foreach (var algorithm in new[] { CipherAlgorithm.Rc5, CipherAlgorithm.Rc6 })
        foreach (var mode in new[] { BlockCipherMode.Cbc, BlockCipherMode.Ecb })
        foreach (var padding in new[] { PaddingKind.Pkcs7, PaddingKind.AnsiX923 })
        foreach (int length in new[] { 0, 65537 })
        {
            string name = Guid.NewGuid().ToString("N");
            string source = Path.Combine(data, name + ".txt");
            string key = source + ".key";
            byte[] plain = RandomNumberGenerator.GetBytes(length);
            await File.WriteAllBytesAsync(source, plain);
            var parameters = new CipherParameters(algorithm, 64, 20, 32, mode, padding);
            var uploaded = await operations.UploadAsync(source, key, parameters, default);
            Check(File.Exists(key) && new FileInfo(key).Length == 32, "persist key");
            if (!OperatingSystem.IsWindows())
                Check((File.GetUnixFileMode(key) & (UnixFileMode.GroupRead | UnixFileMode.OtherRead)) == 0, "private key permissions");
            string target = source + ".restored";
            await operations.DownloadAsync(uploaded.Id, key, target, default);
            Check(Enumerable.SequenceEqual(plain, await File.ReadAllBytesAsync(target)), "round trip");
            entries.Add((uploaded.Id, source, key));
        }
        Check((await api.ListAsync(default)).Length == 16, "list all");
        var first = entries[1];
        byte[] originalKey = await File.ReadAllBytesAsync(first.Key);
        await Expect<IOException>(() => operations.UploadAsync(first.Source, first.Key,
            new CipherParameters(CipherAlgorithm.Rc5, 32, 12, 16, BlockCipherMode.Cbc, PaddingKind.Pkcs7), default), "existing key");
        Check(Enumerable.SequenceEqual(originalKey, await File.ReadAllBytesAsync(first.Key)), "existing key unchanged");
        string occupied = Path.Combine(data, "occupied.txt");
        await File.WriteAllTextAsync(occupied, "KEEP");
        await Expect<IOException>(() => operations.DownloadAsync(first.Id, first.Key, occupied, default), "existing output");
        Check(await File.ReadAllTextAsync(occupied) == "KEEP", "output unchanged");
        string wrong = Path.Combine(data, "wrong.key");
        await File.WriteAllBytesAsync(wrong, originalKey.Select(b => (byte)(b ^ 1)).ToArray());
        string absent = Path.Combine(data, "must-not-exist.txt");
        await Expect<CryptographicException>(() => operations.DownloadAsync(first.Id, wrong, absent, default), "wrong key");
        Check(!File.Exists(absent), "no output for wrong key");
        Check(!Directory.EnumerateFiles(data, ".rcfs-*.part").Any(), "temporary plaintext cleaned");
        using (var canceled = new CancellationTokenSource())
        {
            canceled.Cancel();
            await Expect<OperationCanceledException>(() => operations.DownloadAsync(first.Id, first.Key, absent, canceled.Token), "cancellation");
            Check(!File.Exists(absent), "no canceled output");
        }
        var bob = new ApiClient(http);
        await bob.RegisterAsync("ClientBob", "Password123!", default);
        await bob.LoginAsync("ClientBob", "Password123!", default);
        Check((await bob.ListAsync(default)).Length == 0, "bob list");
        await ExpectStatus(() => new FileOperations(bob).DownloadAsync(first.Id, first.Key, absent, default), HttpStatusCode.NotFound);
        await ExpectStatus(() => bob.DeleteAsync(first.Id, default), HttpStatusCode.NotFound);
        await restart();
        Check((await api.ListAsync(default)).Length == 16, "session after restart");
        api.Logout();
        Check(api.User is null && api.ExpiresAt is null, "logout");
        var newClient = new ApiClient(http);
        await newClient.LoginAsync("ClientAlice", "Password123!", default);
        await new FileOperations(newClient).DownloadAsync(first.Id, first.Key, absent, default);
        Check(Enumerable.SequenceEqual(await File.ReadAllBytesAsync(first.Source), await File.ReadAllBytesAsync(absent)), "new client restores exact file using persisted key");
        await newClient.DeleteAsync(first.Id, default);
        Check((await newClient.ListAsync(default)).Length == 15, "delete");
        Check(File.Exists(first.Key), "key retained after delete");
        await Expect<ApiException>(() => newClient.DeleteAsync(first.Id, default), "repeated delete");

        string invalidKey = Path.Combine(data, "invalid.key");
        await File.WriteAllBytesAsync(invalidKey, new byte[15]);
        await Expect<InvalidDataException>(() => new FileOperations(newClient).DownloadAsync(entries[2].Id, invalidKey,
            Path.Combine(data, "invalid-result"), default), "invalid key length");
        Check(!File.Exists(Path.Combine(data, "invalid-result")), "invalid key creates no output");

        var parametersForFailure = new CipherParameters(CipherAlgorithm.Rc6, 32, 20, 32,
            BlockCipherMode.Cbc, PaddingKind.Pkcs7);
        using var failureHandler = new FailingHandler();
        using var failureHttp = new HttpClient(failureHandler) { BaseAddress = new Uri("https://unit-test.invalid/") };
        var failureApi = new ApiClient(failureHttp);
        await failureApi.LoginAsync("Offline", "Password123!", default);
        var failureOperations = new FileOperations(failureApi);
        string retainedKey = Path.Combine(data, "retained.key");
        await Expect<HttpRequestException>(() => failureOperations.UploadAsync(first.Source, retainedKey,
            parametersForFailure, default), "upload connection failure");
        Check(new FileInfo(retainedKey).Length == 32, "key retained after uncertain upload");
        string failedTarget = Path.Combine(data, "failed-download");
        await Expect<HttpRequestException>(() => failureOperations.DownloadAsync(first.Id, first.Key,
            failedTarget, default), "download connection failure");
        Check(!File.Exists(failedTarget), "connection failure creates no output");
        Check(!Directory.EnumerateFiles(data, ".rcfs-*.part").Any(), "no plaintext staging files remain");

        failureHandler.Unauthorized = true;
        await ExpectStatus(() => failureApi.ListAsync(default), HttpStatusCode.Unauthorized);
        Check(failureApi.User is null && failureApi.ExpiresAt is null, "401 clears client session");

        Console.WriteLine($"PASS Client: {checks.Count} assertions; 16 file round trips; restart; local files; connection failures.");
    }

    private sealed class FailingHandler : HttpMessageHandler
    {
        public bool Unauthorized { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (request.RequestUri!.AbsolutePath == "/api/auth/login")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new LoginResponse("test-token", DateTimeOffset.UtcNow.AddMinutes(5)))
                });
            if (request.RequestUri.AbsolutePath == "/api/auth/me")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new RegisterResponse(Guid.NewGuid(), "Offline"))
                });
            if (Unauthorized)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = JsonContent.Create(new { title = "Session expired" })
                });
            throw new HttpRequestException("Simulated connection failure");
        }
    }
}