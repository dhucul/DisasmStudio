using System.IO;
using System.Text.Json;
using DisasmStudio.Debug;
using DisasmStudio.Wpf.Services;

namespace DisasmStudio.Wpf;

/// <summary>Loads/saves the debugger's <see cref="ExceptionFilter"/> to a per-user JSON file
/// (<c>%AppData%\DisasmStudio\exceptions.json</c>) so the exception policy persists across sessions.</summary>
internal static class ExceptionStore
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private static bool _loadFailed;

    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "DisasmStudio", "exceptions.json");

    public static ExceptionFilter Load() => Load(FilePath, out _loadFailed);

    internal static ExceptionFilter Load(string path, out bool loadFailed)
    {
        loadFailed = false;
        try
        {
            if (File.Exists(path))
            {
                var f = JsonSerializer.Deserialize<ExceptionFilter>(File.ReadAllText(path));
                if (f?.Default is null || f.Rules is null || f.Rules.Exists(rule => rule is null))
                    throw new InvalidDataException("Exception policy contains a missing default or rule.");
                UpgradeDefaults(f);
                return f;
            }
        }
        catch (Exception ex)
        {
            loadFailed = true;
            System.Diagnostics.Debug.WriteLine($"Could not load exception policy '{path}': {ex}");
        }
        return ExceptionFilter.CreateDefault();   // first run (or unreadable): sensible starter policy
    }

    /// <summary>Seed newer default rows into a config saved by an older build, so an existing user still gains
    /// the .NET-friendly policy — only added when the code isn't already present (a deliberate user edit wins).</summary>
    private static void UpgradeDefaults(ExceptionFilter f)
    {
        if (!f.Rules.Any(r => r.CodeLow <= 0xE0434352 && r.CodeHigh >= 0xE0434352))
            f.SetCode(0xE0434352, "CLR/.NET exception", breakFirst: false, breakSecond: true, pass: true);
        // Cosmetic parity with CreateDefault (the engine swallows 0x04242420 before the filter, but show it too).
        if (!f.Rules.Any(r => r.CodeLow <= 0x04242420 && r.CodeHigh >= 0x04242420))
            f.SetCode(0x04242420, "CLR debugger notification", breakFirst: false, breakSecond: false, pass: false);
    }

    public static void Save(ExceptionFilter filter)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        if (_loadFailed && File.Exists(FilePath))
        {
            string backup = FilePath + ".unreadable.bak";
            File.Copy(FilePath, backup, overwrite: true);
            _loadFailed = false;
        }
        AtomicFile.WriteAllText(FilePath, JsonSerializer.Serialize(filter, Opts));
    }
}
