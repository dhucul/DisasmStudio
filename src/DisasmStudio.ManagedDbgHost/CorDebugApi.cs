using System.Runtime.InteropServices;

namespace DisasmStudio.ManagedDbgHost;

internal static class CorDebugApi
{
    private static readonly Guid MetaHostClass = new("9280188d-0e8e-4867-b30c-7fa83884e8de");
    private static readonly Guid LegacyDebuggerClass = new("df8395b5-a4ba-450b-a77c-a9a47762c520");

    [DllImport("mscoree.dll", ExactSpelling = true)]
    private static extern int CLRCreateInstance(in Guid clsid, in Guid iid, out IClrMetaHost host);

    public static ICorDebug CreateDesktopDebugger(string target, ref string version)
    {
        Marshal.ThrowExceptionForHR(CLRCreateInstance(MetaHostClass, typeof(IClrMetaHost).GUID, out var host));
        try
        {
            string builtFor = FileRuntime(host, target);
            if (!string.IsNullOrEmpty(builtFor)) version = builtFor;
        }
        catch (COMException) { }

        IClrRuntimeInfo runtime;
        try { host.GetRuntime(version, typeof(IClrRuntimeInfo).GUID, out runtime); }
        catch (COMException) when (version != "v4.0.30319")
        {
            version = "v4.0.30319";
            host.GetRuntime(version, typeof(IClrRuntimeInfo).GUID, out runtime);
        }
        runtime.GetInterface(LegacyDebuggerClass, typeof(ICorDebug).GUID, out var debugger);
        return debugger;
    }

    private static unsafe string FileRuntime(IClrMetaHost host, string target)
    {
        const int MaxVersionLength = 64;
        Span<char> buffer = stackalloc char[MaxVersionLength];
        int length = buffer.Length;
        fixed (char* text = buffer)
            host.GetVersionFromFile(target, (nint)text, ref length);
        return buffer[..Math.Clamp(length, 0, buffer.Length)].TrimEnd('\0').ToString();
    }

    public static unsafe ICorDebugProcess LaunchDesktop(ICorDebug debugger, string target, string commandLine,
        string directory, ref ProcessInformation info)
    {
        var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>() };
        fixed (char* buffer = (commandLine + '\0').ToCharArray())
        {
            debugger.CreateProcess(target, (nint)buffer, 0, 0, false, 0, 0, directory, startup, ref info, 0, out var process);
            return process;
        }
    }

    public static unsafe string ModuleName(ICorDebugModule module)
    {
        module.GetName(0, out int length, 0);
        if (length <= 0) return "";
        var buffer = new char[length];
        fixed (char* name = buffer)
            module.GetName(buffer.Length, out length, (nint)name);
        return buffer.AsSpan(0, Math.Clamp(length, 0, buffer.Length)).TrimEnd('\0').ToString();
    }

    public static unsafe string TypeName(IMetaDataImport metadata, int token)
    {
        metadata.GetTypeDefProps(token, 0, 0, out int length, out _, out _);
        if (length <= 0) return "";
        var buffer = new char[length];
        fixed (char* name = buffer)
            metadata.GetTypeDefProps(token, (nint)name, buffer.Length, out length, out _, out _);
        return buffer.AsSpan(0, Math.Clamp(length, 0, buffer.Length)).TrimEnd('\0').ToString();
    }

    public delegate int NextItem<T>(uint count, out T item, out uint fetched);

    public static IEnumerable<T> Enumerate<T>(NextItem<T> next)
    {
        while (true)
        {
            Marshal.ThrowExceptionForHR(next(1, out var item, out uint fetched));
            if (fetched == 0) yield break;
            yield return item;
        }
    }
}
