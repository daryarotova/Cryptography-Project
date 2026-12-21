using System.Text.Json.Serialization;
using CryptoProject.Server;
using CryptoProject.Server.Data;
using CryptoProject.Server.Endpoints;
using CryptoProject.Server.Middleware;
using CryptoProject.Server.Security;
using CryptoProject.Server.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var settings = new ServerSettings(
    Path.GetFullPath(builder.Configuration["Storage:Directory"] ?? "data",
        builder.Environment.ContentRootPath),
    builder.Configuration.GetValue("Sessions:LifetimeMinutes", 120));

if (settings.SessionMinutes is < 1 or > 10080)
    throw new InvalidOperationException("Session lifetime must be between 1 and 10080 minutes.");

Directory.CreateDirectory(settings.DataDirectory);
using var instanceLock = new FileStream(Path.Combine(settings.DataDirectory, "server.lock"),
    FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

var connection = new SqliteConnectionStringBuilder
{
    DataSource = Path.Combine(settings.DataDirectory, "storage.db"),
    ForeignKeys = true,
    DefaultTimeout = 30
}.ToString();

builder.WebHost.ConfigureKestrel(options =>
    options.Limits.MaxRequestBodySize = ServerSettings.MaxRequestBytes);
builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = ServerSettings.MaxRequestBytes;
    options.ValueLengthLimit = 1024;
});
builder.Services.Configure<RouteHandlerOptions>(options => options.ThrowOnBadRequest = true);
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter()));
builder.Services.AddSingleton(settings);
builder.Services.AddDbContextFactory<AppDbContext>(options => options.UseSqlite(connection));
builder.Services.Configure<PasswordHasherOptions>(options => options.IterationCount = 210000);
builder.Services.AddScoped<IPasswordHasher<UserAccount>, PasswordHasher<UserAccount>>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddSingleton<IFileService, FileService>();
builder.Services.AddAuthentication(SessionAuthenticationHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, SessionAuthenticationHandler>(
        SessionAuthenticationHandler.SchemeName, _ => { });
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.Services.AddExceptionHandler<ApiExceptionHandler>();
builder.Services.AddOpenApi();

var app = builder.Build();
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

if (app.Environment.IsDevelopment())
    app.MapOpenApi();

app.MapAuth();
app.MapFiles();
await app.Services.GetRequiredService<IFileService>().InitializeAsync(CancellationToken.None);
await app.RunAsync();