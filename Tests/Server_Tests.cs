using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CryptoProject.Contracts;
using CryptoProject.Crypto;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;
using Microsoft.Data.Sqlite;

await CryptoTests.RunAsync();

string root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../.."));
string data = Path.Combine(Path.GetTempPath(), "rcfs-tests-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(data);
string configuration = new DirectoryInfo(AppContext.BaseDirectory).Parent!.Name;
string serverDll = Path.Combine(root, "Server", "bin", configuration, "net10.0", "Server.dll");
object logGate = new();
void Log(string? line)
{
    if (line is null) return;
    lock (logGate) File.AppendAllText(Path.Combine(data, "server-test.log"), line + Environment.NewLine);
}
using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5), BaseAddress = new Uri("http://127.0.0.1:18543") };
Process? server = null;
int assertions = 0;
void Check(bool condition, string message)
{
    if (!condition) throw new Exception(message);
    assertions++;
}
async Task Start()
{
    var info = new ProcessStartInfo(Environment.ProcessPath is { } p && Path.GetFileName(p) == "dotnet" ? p : "dotnet")
    {
        WorkingDirectory = Path.Combine(root, "Server"),
        RedirectStandardOutput = true, RedirectStandardError = true
    };
    info.ArgumentList.Add(serverDll);
    info.ArgumentList.Add("--urls=http://127.0.0.1:18543");
    info.ArgumentList.Add("--Storage:Directory=" + data);
    info.Environment["ASPNETCORE_ENVIRONMENT"] = "Development";
    server = Process.Start(info)!;
    server.OutputDataReceived += (_, e) => Log(e.Data);
    server.ErrorDataReceived += (_, e) => Log(e.Data);
    server.BeginOutputReadLine(); server.BeginErrorReadLine();
    for (int i = 0; i < 100; i++)
    {
        if (server.HasExited) throw new Exception("Server exited");
        try
        {
            using var response = await client.GetAsync("/openapi/v1.json");
            if (response.IsSuccessStatusCode) return;
        }
        catch (HttpRequestException) { }
        catch (TaskCanceledException) { }
        await Task.Delay(100);
    }
    throw new Exception("Server startup timed out");
}
async Task Stop()
{
    if (server is not null && !server.HasExited)
    {
        server.Kill();
        await server.WaitForExitAsync();
        server.WaitForExit();
    }
    server?.Dispose(); server = null;
}
void Token(string? value) => client.DefaultRequestHeaders.Authorization =
    value is null ? null : new AuthenticationHeaderValue("Bearer", value);
async Task<LoginResponse> Login(string login)
{
    using var response = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest(login, "CoursePass123!"));
    Check(response.StatusCode == HttpStatusCode.OK, "login");
    return (await response.Content.ReadFromJsonAsync<LoginResponse>())!;
}
async Task<StoredFileResponse> Upload(string name, byte[] bytes)
{
    using var form = new MultipartFormDataContent();
    form.Add(new StringContent(name), "originalName");
    form.Add(new ByteArrayContent(bytes), "file", "container.rcfs");
    using var response = await client.PostAsync("/api/files", form);
    Check(response.StatusCode == HttpStatusCode.Created, "upload: " + await response.Content.ReadAsStringAsync());
    Check(response.Headers.Location is not null, "upload location");
    return (await response.Content.ReadFromJsonAsync<StoredFileResponse>())!;
}
async Task Sql(string sql)
{
    await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(data, "storage.db") }.ToString());
    await connection.OpenAsync();
    using var command = connection.CreateCommand(); command.CommandText = sql;
    await command.ExecuteNonQueryAsync();
}
try
{
    await Start();
    using (var response = await client.GetAsync("/api/files"))
    {
        Check(response.StatusCode == HttpStatusCode.Unauthorized, "unauthorized");
        Check(response.Content.Headers.ContentType?.MediaType == "application/problem+json", "problem details");
    }
    foreach (string login in new[] { "Alice", "Bob" })
    {
        using var response = await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest(login, "CoursePass123!"));
        Check(response.StatusCode == HttpStatusCode.Created, "register");
        Check(response.Headers.Location?.ToString() == "/api/auth/me", "register location");
    }
    using (var duplicate = await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest("ALICE", "CoursePass123!")))
        Check(duplicate.StatusCode == HttpStatusCode.Conflict, "duplicate");
    var concurrent = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => client.PostAsJsonAsync("/api/auth/register", new RegisterRequest("Concurrent", "CoursePass123!"))));
    Check(concurrent.Count(x => x.StatusCode == HttpStatusCode.Created) == 1, "concurrent unique");
    Check(concurrent.Count(x => x.StatusCode == HttpStatusCode.Conflict) == 3, "concurrent conflicts");
    foreach (var response in concurrent) response.Dispose();
    using (var invalid = await client.PostAsJsonAsync("/api/auth/register", new { Login = (string?)null, Password = "tiny" }))
        Check(invalid.StatusCode == HttpStatusCode.BadRequest, "invalid registration");
    using (var invalid = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest("Alice", "WrongPass123")))
        Check(invalid.StatusCode == HttpStatusCode.Unauthorized, "bad password");
    var alice = await Login("alice");
    var bob = await Login("Bob");
    Token(alice.AccessToken);
    using (var me = await client.GetAsync("/api/auth/me")) Check(me.IsSuccessStatusCode, "me");
    var files = new List<(StoredFileResponse File, byte[] Plain, byte[] Key)>();
    foreach (var algorithm in new[] { CipherAlgorithm.Rc5, CipherAlgorithm.Rc6 })
    {
        byte[] plain = RandomNumberGenerator.GetBytes(70001);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        using var encrypted = new MemoryStream();
        await Encryptor.EncryptAsync(new MemoryStream(plain), encrypted, key,
            new CipherParameters(algorithm, 32, 20, 32, BlockCipherMode.Cbc, PaddingKind.Pkcs7));
        var uploaded = await Upload("пример.txt", encrypted.ToArray());
        Check(uploaded.SizeBytes == encrypted.Length, "stored size");
        files.Add((uploaded, plain, key));
    }
    using (var form = new MultipartFormDataContent())
    {
        form.Add(new StringContent("../file"), "originalName");
        form.Add(new ByteArrayContent(new byte[8]), "file", "file");
        using var response = await client.PostAsync("/api/files", form);
        Check(response.StatusCode == HttpStatusCode.BadRequest, "path rejected");
    }
    using (var form = new MultipartFormDataContent())
    {
        form.Add(new StringContent("empty"), "originalName");
        form.Add(new ByteArrayContent([]), "file", "file");
        using var response = await client.PostAsync("/api/files", form);
        Check(response.StatusCode == HttpStatusCode.BadRequest, "empty rejected");
    }
    Token(bob.AccessToken);
    Check((await client.GetFromJsonAsync<StoredFileResponse[]>("/api/files"))!.Length == 0, "owner list");
    using (var response = await client.GetAsync("/api/files/" + files[0].File.Id)) Check(response.StatusCode == HttpStatusCode.NotFound, "owner download");
    using (var response = await client.DeleteAsync("/api/files/" + files[0].File.Id)) Check(response.StatusCode == HttpStatusCode.NotFound, "owner delete");
    await Stop();
    File.WriteAllBytes(Path.Combine(data, "temporary", "interrupted.part"), [1, 2]);
    File.WriteAllBytes(Path.Combine(data, "files", "orphan.rcfs"), [3, 4]);
    await Start();
    Check(!File.Exists(Path.Combine(data, "temporary", "interrupted.part")), "temporary recovery");
    Check(!File.Exists(Path.Combine(data, "files", "orphan.rcfs")), "orphan recovery");
    Token(alice.AccessToken);
    Check((await client.GetFromJsonAsync<StoredFileResponse[]>("/api/files"))!.Length == 2, "session and metadata persist");
    foreach (var item in files)
    {
        byte[] container = await client.GetByteArrayAsync("/api/files/" + item.File.Id);
        using var output = new MemoryStream();
        await Encryptor.DecryptAsync(new MemoryStream(container), output, item.Key);
        Check(output.ToArray().SequenceEqual(item.Plain), "download decrypt exact");
    }
    using (var response = await client.DeleteAsync("/api/files/" + files[0].File.Id)) Check(response.StatusCode == HttpStatusCode.NoContent, "delete");
    using (var response = await client.GetAsync("/api/files/" + files[0].File.Id)) Check(response.StatusCode == HttpStatusCode.NotFound, "deleted");
    await Stop();
    await Sql("UPDATE Sessions SET ExpiresAt=0;");
    await Start();
    using (var response = await client.GetAsync("/api/files")) Check(response.StatusCode == HttpStatusCode.Unauthorized, "expired session");
    Token(null);
    var newLogin = await Login("Alice");
    Token(newLogin.AccessToken);
    Check((await client.GetFromJsonAsync<StoredFileResponse[]>("/api/files"))!.Length == 1, "delete persists");
    await Stop();
    await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(data, "storage.db") }.ToString()))
    {
        await connection.OpenAsync();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT PasswordHash FROM Users WHERE Login='Alice'";
        var hash = (string)(await command.ExecuteScalarAsync())!;
        Check(hash != "CoursePass123!" && hash.Length > 40, "password hashed");
        command.CommandText = "SELECT TokenHash FROM Sessions LIMIT 1";
        var tokenHash = (string)(await command.ExecuteScalarAsync())!;
        Check(tokenHash != newLogin.AccessToken && tokenHash.Length == 64, "token hashed");
    }
    Console.WriteLine($"PASS Server: {assertions} assertions; real file round trips; two forced restarts.");
    await Start();
    await ClientTests.RunAsync(client.BaseAddress!, Path.Combine(data, "client"), async () =>
    {
        await Stop();
        await Start();
    });
    Console.WriteLine("PASS: all checks completed.");
}
finally
{
    await Stop();
    Console.WriteLine("Test data and log: " + data);
}