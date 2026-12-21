namespace CryptoProject.Server;

public sealed record ServerSettings(string DataDirectory, int SessionMinutes)
{
    public const long MaxFileBytes = 128L * 1024 * 1024;
    public const long MaxRequestBytes = MaxFileBytes + 1024 * 1024;
    public string FilesDirectory => Path.Combine(DataDirectory, "files");
    public string TemporaryDirectory => Path.Combine(DataDirectory, "temporary");
}