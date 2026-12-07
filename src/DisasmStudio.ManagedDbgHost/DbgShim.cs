using System.Runtime.InteropServices;

namespace DisasmStudio.ManagedDbgHost;

internal static class DbgShim
{
    private const string Library = "dbgshim.dll";
    private static readonly Lazy<nint> ShimHandle = new(LoadShim);

    static DbgShim()
    {
        NativeLibrary.SetDllImportResolver(typeof(DbgShim).Assembly, (name, _, _) => name == Library ? ShimHandle.Value : 0);
    }

    private static nint LoadShim()
    {
        string root = AppContext.BaseDirectory;
        string published = Path.Combine(root, Library);
        if (File.Exists(published)) return NativeLibrary.Load(published);
        string rid = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "win-x64",
            Architecture.X86 => "win-x86",
            _ => throw new PlatformNotSupportedException("The managed debug host requires x86 or x64."),
        };
        return NativeLibrary.Load(Path.Combine(root, "runtimes", rid, "native", Library));
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void StartupCallback(nint debugger, nint parameter, int result);

    public static unsafe (int ProcessId, nint ResumeHandle) CreateSuspended(string commandLine, string directory)
    {
        fixed (char* buffer = (commandLine + '\0').ToCharArray())
        {
            Marshal.ThrowExceptionForHR(CreateProcessForLaunch((nint)buffer, true, 0, directory, out int id, out nint handle));
            return (id, handle);
        }
    }

    [DllImport(Library, ExactSpelling = true)]
    private static extern int CreateProcessForLaunch(nint commandLine, [MarshalAs(UnmanagedType.Bool)] bool suspend,
        nint environment, [MarshalAs(UnmanagedType.LPWStr)] string directory, out int processId, out nint resumeHandle);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int RegisterForRuntimeStartup(int processId, StartupCallback callback, nint parameter, out nint token);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int UnregisterForRuntimeStartup(nint token);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int ResumeProcess(nint resumeHandle);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int CloseResumeHandle(nint resumeHandle);
}
