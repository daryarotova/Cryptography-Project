using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CryptoProject.Contracts;
using CryptoProject.Crypto;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;

namespace CryptoProject.Client;

public sealed class ConsoleMenu(ApiClient api, FileOperations files)
{
    public async Task RunAsync()
    {
        while (true)
        {
            Console.WriteLine();
            Console.WriteLine(api.User is null ? "Вход не выполнен." : $"Пользователь: {api.User.Login}");
            Console.WriteLine("1 — Регистрация   2 — Вход   3 — Список файлов");
            Console.WriteLine("4 — Загрузить     5 — Скачать   6 — Удалить");
            Console.WriteLine("7 — Выйти из аккаунта   0 — Завершить");
            Console.Write("Выбор: ");
            string? choice = Console.ReadLine()?.Trim();
            if (choice is null or "0")
                return;

            using var operation = new CancellationTokenSource();
            ConsoleCancelEventHandler cancel = (_, e) =>
            {
                e.Cancel = true;
                operation.Cancel();
            };
            try
            {
                if (choice is "3" or "4" or "5" or "6" && api.User is null)
                    throw new InvalidOperationException("Сначала выполните вход.");

                switch (choice)
                {
                    case "1":
                    {
                        ShowCredentialsRules();
                        string login = Read("Новый логин: ");
                        string password = ReadPassword();
                        if (password != ReadPassword("Повторите пароль: "))
                            throw new ArgumentException("Пароли не совпадают.");
                        Console.CancelKeyPress += cancel;
                        var user = await api.RegisterAsync(login, password, operation.Token);
                        Console.WriteLine($"Пользователь {user.Login} зарегистрирован. Теперь выполните вход.");
                        break;
                    }
                    case "2":
                    {
                        ShowCredentialsRules();
                        string login = Read("Логин: ");
                        string password = ReadPassword();
                        Console.CancelKeyPress += cancel;
                        await api.LoginAsync(login, password, operation.Token);
                        Console.WriteLine($"Вход выполнен. Сессия действует до {api.ExpiresAt?.ToLocalTime():g}.");
                        break;
                    }
                    case "3":
                        Console.CancelKeyPress += cancel;
                        Show(await api.ListAsync(operation.Token));
                        break;
                    case "4":
                    {
                        string source = Path.GetFullPath(Read("Путь исходного файла: "));
                        var parameters = ReadParameters();
                        string keyPath = Path.GetFullPath(Read("Путь нового файла ключа (.key): "));
                        Console.WriteLine($"Ключ: {keyPath}");
                        Console.WriteLine("Сохраните файл ключа: без него скачать с расшифрованием не получится.");
                        Console.CancelKeyPress += cancel;
                        var result = await files.UploadAsync(source, keyPath, parameters, operation.Token);
                        Console.WriteLine($"Загружен: {result.OriginalName}");
                        Console.WriteLine($"ID: {result.Id}");
                        Console.WriteLine($"Контейнер: {result.SizeBytes} байт. Ключ: {keyPath}");
                        break;
                    }
                    case "5":
                    {
                        var selected = await SelectFileAsync(operation.Token);
                        if (selected is null)
                            break;
                        string keyPath = Read("Путь сохранённого файла ключа: ");
                        string target = Path.GetFullPath(Read("Полный путь нового расшифрованного файла: "));
                        Console.CancelKeyPress += cancel;
                        await files.DownloadAsync(selected.Id, keyPath, target, operation.Token);
                        Console.WriteLine($"Файл сохранён: {target}");
                        break;
                    }
                    case "6":
                    {
                        var selected = await SelectFileAsync(operation.Token);
                        if (selected is null)
                            break;
                        if (!Read($"Удалить {selected.OriginalName}? Введите ДА: ")
                            .Equals("ДА", StringComparison.OrdinalIgnoreCase))
                            break;
                        Console.CancelKeyPress += cancel;
                        await api.DeleteAsync(selected.Id, operation.Token);
                        Console.WriteLine("Файл удалён с сервера. Локальный ключ сохранён.");
                        break;
                    }
                    case "7":
                        api.Logout();
                        Console.WriteLine("Локальная сессия завершена.");
                        break;
                    default:
                        Console.WriteLine("Выберите пункт от 0 до 7.");
                        break;
                }
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Операция отменена или истекло время ожидания. При загрузке сохраните созданный файл ключа.");
            }
            catch (HttpRequestException)
            {
                Console.WriteLine("Ошибка соединения. Проверьте адрес; запуск сервера.");
                Console.WriteLine("Если загрузка уже началась, проверьте список файлов и сохраните созданный ключ.");
            }
            catch (CryptographicException)
            {
                Console.WriteLine("Не удалось расшифровать файл: ключ не подходит или контейнер повреждён.");
            }
            catch (Exception ex) when (ex is ApiException or IOException or InvalidDataException or
                UnauthorizedAccessException or ArgumentException or InvalidOperationException or JsonException)
            {
                Console.WriteLine($"Ошибка: {ex.Message}");
            }
            finally
            {
                Console.CancelKeyPress -= cancel;
            }
        }
    }

    private async Task<StoredFileResponse?> SelectFileAsync(CancellationToken ct)
    {
        var list = await api.ListAsync(ct);
        Show(list);
        if (list.Length == 0)
            return null;
        int number = ReadChoice("Номер файла (0 — отмена)", Enumerable.Range(0, list.Length + 1).ToArray());
        return number == 0 ? null : list[number - 1];
    }

    private static void Show(StoredFileResponse[] list)
    {
        if (list.Length == 0)
            Console.WriteLine("Файлов пока нет.");
        for (int i = 0; i < list.Length; i++)
        {
            var file = list[i];
            Console.WriteLine($"{i + 1}. {file.OriginalName} | {file.SizeBytes} байт | {file.UploadedAt.ToLocalTime():g}");
            Console.WriteLine($"   ID: {file.Id} | {file.StoragePath}");
        }
    }

    private static void ShowCredentialsRules()
    {
        Console.WriteLine("\nЛогин: 3–32 символа. Допустимы A–Z, a–z, 0–9, _, - и точка; без пробелов.");
        Console.WriteLine("Регистр букв в логине не учитывается.");
        Console.WriteLine("Пароль: 8–128 символов. Допустимы буквы, цифры, знаки и пробелы.");
        Console.WriteLine("Пароль не должен состоять только из пробелов. Регистр букв и пробелы учитываются.\n");
    }

    private static CipherParameters ReadParameters()
    {
        int algorithm = ReadChoice("Алгоритм: 1 — RC5, 2 — RC6", [1, 2]);
        int word = ReadChoice("Размер слова, бит", [32, 64]); 
        int rounds = ReadChoice("Количество раундов", algorithm == 1 ? [12, 16, 20] : [20, 24]);
        int keyBytes = ReadChoice("Длина ключа, байт", [32, 24, 16]);
        int mode = ReadChoice("Режим: 1 — CBC, 2 — ECB", [1, 2]);
        int padding = ReadChoice("Набивка: 1 — PKCS#7, 2 — ANSI X.923", [1, 2]);
        return new CipherParameters((CipherAlgorithm)algorithm, word, rounds, keyBytes,
            (BlockCipherMode)mode, (PaddingKind)padding);
    }

    private static int ReadChoice(string prompt, int[] values)
    {
        while (true)
        {
            Console.Write($"{prompt} [{string.Join(", ", values)}], Enter = {values[0]}: ");
            string line = Console.ReadLine()?.Trim() ?? throw new EndOfStreamException("Ввод завершён.");
            if (line.Length == 0)
                return values[0];
            if (int.TryParse(line, out int value) && values.Contains(value))
                return value;
            Console.WriteLine("Недопустимый вариант.");
        }
    }

    private static string Read(string prompt)
    {
        Console.Write(prompt);
        string value = Console.ReadLine()?.Trim() ?? throw new EndOfStreamException("Ввод завершён.");
        if (value.Length == 0)
            throw new ArgumentException("Значение не должно быть пустым.");
        return value;
    }

    private static string ReadPassword(string prompt = "Пароль: ")
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? throw new EndOfStreamException("Ввод завершён.");
        var value = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return value.ToString();
            }
            if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            {
                value.Length--;
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar) && value.Length < 128)
            {
                value.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }
}