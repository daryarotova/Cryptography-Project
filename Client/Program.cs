using System.Text;
using CryptoProject.Client;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

string address = args.Length == 0 ? "https://localhost:7043/" : args[0];
if (args.Length > 1 || !Uri.TryCreate(address, UriKind.Absolute, out var server) ||
    server.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(server.UserInfo) ||
    server.AbsolutePath != "/" || server.Query.Length != 0 || server.Fragment.Length != 0)
{
    Console.Error.WriteLine("Укажите HTTPS-адрес сервера, например https://localhost:7043/");
    return 1;
}

using var handler = new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    ConnectTimeout = TimeSpan.FromSeconds(10),
    UseProxy = !server.IsLoopback
};
using var http = new HttpClient(handler)
{
    BaseAddress = server,
    Timeout = TimeSpan.FromMinutes(15)
};
var api = new ApiClient(http);
Console.WriteLine($"Файловое хранилище RC5 / RC6 | {server}");
await new ConsoleMenu(api, new FileOperations(api)).RunAsync();
return 0;