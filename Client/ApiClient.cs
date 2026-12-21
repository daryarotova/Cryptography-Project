using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CryptoProject.Contracts;

namespace CryptoProject.Client;

public sealed class ApiException(HttpStatusCode status, string message) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
}

public sealed class ApiClient(HttpClient http)
{
    private string? _token;
    public RegisterResponse? User { get; private set; }
    public DateTimeOffset? ExpiresAt { get; private set; }

    public async Task<RegisterResponse> RegisterAsync(string login, string password, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/auth/register")
        {
            Content = JsonContent.Create(new RegisterRequest(login, password))
        };
        using var response = await SendAsync(request, false, ct);
        return await ReadAsync<RegisterResponse>(response, ct);
    }

    public async Task LoginAsync(string login, string password, CancellationToken ct)
    {
        Logout();
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "api/auth/login")
            {
                Content = JsonContent.Create(new LoginRequest(login, password))
            };
            using var response = await SendAsync(request, false, ct);
            var session = await ReadAsync<LoginResponse>(response, ct);
            if (string.IsNullOrWhiteSpace(session.AccessToken))
                throw new InvalidDataException("Сервер вернул пустой токен.");
            _token = session.AccessToken;
            ExpiresAt = session.ExpiresAt;
            using var meRequest = new HttpRequestMessage(HttpMethod.Get, "api/auth/me");
            using var meResponse = await SendAsync(meRequest, true, ct);
            User = await ReadAsync<RegisterResponse>(meResponse, ct);
        }
        catch
        {
            Logout();
            throw;
        }
    }

    public void Logout()
    {
        _token = null;
        User = null;
        ExpiresAt = null;
    }

    public async Task<StoredFileResponse[]> ListAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "api/files");
        using var response = await SendAsync(request, true, ct);
        return await ReadAsync<StoredFileResponse[]>(response, ct);
    }

    public async Task<StoredFileResponse> UploadAsync(
        string name, Stream container, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/files");
        var form = new MultipartFormDataContent();
        request.Content = form;
        form.Add(new StringContent(name), "originalName");
        var content = new StreamContent(container);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(content, "file", "container.rcfs");
        using var response = await SendAsync(request, true, ct);
        return await ReadAsync<StoredFileResponse>(response, ct);
    }

    public async Task<HttpResponseMessage> DownloadAsync(Guid id, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"api/files/{id}");
        return await SendAsync(request, true, ct);
    }

    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, $"api/files/{id}");
        using var response = await SendAsync(request, true, ct);
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, bool authorized, CancellationToken ct)
    {
        if (authorized)
        {
            if (_token is null || ExpiresAt <= DateTimeOffset.UtcNow)
            {
                Logout();
                throw new ApiException(HttpStatusCode.Unauthorized, "Выполните вход заново.");
            }
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        }

        var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.IsSuccessStatusCode)
            return response;

        using (response)
        {
            if (authorized && response.StatusCode == HttpStatusCode.Unauthorized)
                Logout();
            string message = $"Ошибка сервера: HTTP {(int)response.StatusCode}.";
            try
            {
                var problem = await response.Content.ReadFromJsonAsync<ProblemResponse>(ct);
                if (!string.IsNullOrWhiteSpace(problem?.Title))
                    message = problem.Title;
            }
            catch (Exception ex) when (ex is JsonException or NotSupportedException)
            {
            }
            throw new ApiException(response.StatusCode, message);
        }
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken ct) =>
        await response.Content.ReadFromJsonAsync<T>(ct)
        ?? throw new InvalidDataException("Сервер вернул пустой ответ.");

    private sealed record ProblemResponse(string? Title);
}