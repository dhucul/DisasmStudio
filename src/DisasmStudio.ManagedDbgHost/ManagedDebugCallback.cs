using System.Runtime.InteropServices;
using DisasmStudio.ManagedDebug;

namespace DisasmStudio.ManagedDbgHost;

// Public COM interfaces let the runtime query the callback's CCW for each supported version.
// Interface pointers are borrowed for the duration of each callback. Only values used by the host
// are converted to RCWs. The method order and argument widths follow cordebug.idl.
[ComImport, Guid("3d6f5f60-7538-11d3-8d5b-00104b35e7ef"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ICorDebugManagedCallback
{
    [PreserveSig] int Breakpoint(nint domain, nint thread, nint breakpoint);
    [PreserveSig] int StepComplete(nint domain, nint thread, nint stepper, uint reason);
    [PreserveSig] int Break(nint domain, nint thread);
    [PreserveSig] int Exception(nint domain, nint thread, int unhandled);
    [PreserveSig] int EvalComplete(nint domain, nint thread, nint eval);
    [PreserveSig] int EvalException(nint domain, nint thread, nint eval);
    [PreserveSig] int CreateProcess(nint process);
    [PreserveSig] int ExitProcess(nint process);
    [PreserveSig] int CreateThread(nint domain, nint thread);
    [PreserveSig] int ExitThread(nint domain, nint thread);
    [PreserveSig] int LoadModule(nint domain, nint module);
    [PreserveSig] int UnloadModule(nint domain, nint module);
    [PreserveSig] int LoadClass(nint domain, nint type);
    [PreserveSig] int UnloadClass(nint domain, nint type);
    [PreserveSig] int DebuggerError(nint process, int error, uint code);
    [PreserveSig] int LogMessage(nint domain, nint thread, int level, nint logSwitch, nint message);
    [PreserveSig] int LogSwitch(nint domain, nint thread, int level, uint reason, nint logSwitch, nint parent);
    [PreserveSig] int CreateAppDomain(nint process, nint domain);
    [PreserveSig] int ExitAppDomain(nint process, nint domain);
    [PreserveSig] int LoadAssembly(nint domain, nint assembly);
    [PreserveSig] int UnloadAssembly(nint domain, nint assembly);
    [PreserveSig] int ControlCTrap(nint process);
    [PreserveSig] int NameChange(nint domain, nint thread);
    [PreserveSig] int UpdateModuleSymbols(nint domain, nint module, nint stream);
    [PreserveSig] int EditAndContinueRemap(nint domain, nint thread, nint function, int accurate);
    [PreserveSig] int BreakpointSetError(nint domain, nint thread, nint breakpoint, uint error);
}

[ComImport, Guid("250e5eea-db5c-4c76-b6f3-8c46f12e3203"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ICorDebugManagedCallback2
{
    [PreserveSig] int FunctionRemapOpportunity(nint domain, nint thread, nint oldFunction, nint newFunction, uint offset);
    [PreserveSig] int CreateConnection(nint process, uint id, nint name);
    [PreserveSig] int ChangeConnection(nint process, uint id);
    [PreserveSig] int DestroyConnection(nint process, uint id);
    [PreserveSig] int Exception(nint domain, nint thread, nint frame, uint offset, uint eventType, uint flags);
    [PreserveSig] int ExceptionUnwind(nint domain, nint thread, uint eventType, uint flags);
    [PreserveSig] int FunctionRemapComplete(nint domain, nint thread, nint function);
    [PreserveSig] int MdaNotification(nint controller, nint thread, nint mda);
}

[ComImport, Guid("264ea0fc-2591-49aa-868e-835e6515323f"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ICorDebugManagedCallback3
{
    [PreserveSig] int CustomNotification(nint thread, nint domain);
}

[ComImport, Guid("322911ae-16a5-49ba-84a3-ed69678138a3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ICorDebugManagedCallback4
{
    [PreserveSig] int BeforeGarbageCollection(nint process);
    [PreserveSig] int AfterGarbageCollection(nint process);
    [PreserveSig] int DataBreakpoint(nint process, nint thread, nint context, uint size);
}

[ComVisible(true), ClassInterface(ClassInterfaceType.None)]
internal sealed class ManagedDebugCallback(
    Action<ICorDebugModule> onModule,
    Action<ICorDebugController, ICorDebugThread, string> onStop,
    Action onExit,
    Action<string> onError)
    : ICorDebugManagedCallback, ICorDebugManagedCallback2, ICorDebugManagedCallback3, ICorDebugManagedCallback4
{
    private const uint UnhandledException = 4; // DEBUG_EXCEPTION_UNHANDLED

    public int Breakpoint(nint domain, nint thread, nint breakpoint) => Stop(domain, thread, Mdbg.ReasonBreakpoint);
    public int StepComplete(nint domain, nint thread, nint stepper, uint reason) => Stop(domain, thread, Mdbg.ReasonStep);
    public int Break(nint domain, nint thread) => Resume(domain);
    public int Exception(nint domain, nint thread, int unhandled) => Resume(domain);
    public int EvalComplete(nint domain, nint thread, nint eval) => Resume(domain);
    public int EvalException(nint domain, nint thread, nint eval) => Resume(domain);
    public int CreateProcess(nint process) => Resume(process);
    public int ExitProcess(nint process) => Notify(onExit);
    public int CreateThread(nint domain, nint thread) => Resume(domain);
    public int ExitThread(nint domain, nint thread) => Resume(domain);
    public int LoadModule(nint domain, nint module)
    {
        Notify(() => onModule(FromPointer<ICorDebugModule>(module)));
        return Resume(domain);
    }
    public int UnloadModule(nint domain, nint module) => Resume(domain);
    public int LoadClass(nint domain, nint type) => Resume(domain);
    public int UnloadClass(nint domain, nint type) => Resume(domain);
    public int DebuggerError(nint process, int error, uint code) => Resume(process);
    public int LogMessage(nint domain, nint thread, int level, nint logSwitch, nint message) => Resume(domain);
    public int LogSwitch(nint domain, nint thread, int level, uint reason, nint logSwitch, nint parent) => Resume(domain);
    public int CreateAppDomain(nint process, nint domain)
    {
        // Desktop CLR can require an explicit attach to newly created application domains.
        Notify(() =>
        {
            try { FromPointer<ICorDebugAppDomain>(domain).Attach(); } catch (COMException) { }
        });
        return Resume(process);
    }
    public int ExitAppDomain(nint process, nint domain) => Resume(process);
    public int LoadAssembly(nint domain, nint assembly) => Resume(domain);
    public int UnloadAssembly(nint domain, nint assembly) => Resume(domain);
    public int ControlCTrap(nint process) => Resume(process);
    public int NameChange(nint domain, nint thread) => Resume(domain);
    public int UpdateModuleSymbols(nint domain, nint module, nint stream) => Resume(domain);
    public int EditAndContinueRemap(nint domain, nint thread, nint function, int accurate) => Resume(domain);
    public int BreakpointSetError(nint domain, nint thread, nint breakpoint, uint error) => Resume(domain);

    public int FunctionRemapOpportunity(nint domain, nint thread, nint oldFunction, nint newFunction, uint offset) => Resume(domain);
    public int CreateConnection(nint process, uint id, nint name) => Resume(process);
    public int ChangeConnection(nint process, uint id) => Resume(process);
    public int DestroyConnection(nint process, uint id) => Resume(process);
    public int Exception(nint domain, nint thread, nint frame, uint offset, uint eventType, uint flags) =>
        eventType == UnhandledException ? Stop(domain, thread, Mdbg.ReasonException) : Resume(domain);
    public int ExceptionUnwind(nint domain, nint thread, uint eventType, uint flags) => Resume(domain);
    public int FunctionRemapComplete(nint domain, nint thread, nint function) => Resume(domain);
    public int MdaNotification(nint controller, nint thread, nint mda) => Resume(controller);
    public int CustomNotification(nint thread, nint domain) => Resume(domain);
    public int BeforeGarbageCollection(nint process) => Resume(process);
    public int AfterGarbageCollection(nint process) => Resume(process);
    public int DataBreakpoint(nint process, nint thread, nint context, uint size) => Resume(process);

    private int Stop(nint controller, nint thread, string reason) =>
        Notify(() => onStop(FromPointer<ICorDebugController>(controller), FromPointer<ICorDebugThread>(thread), reason));

    private int Resume(nint controller)
    {
        try { FromPointer<ICorDebugController>(controller).Continue(false); }
        catch (Exception ex) { onError("continue failed: " + ex.Message); }
        return 0;
    }

    private int Notify(Action action)
    {
        try { action(); }
        catch (Exception ex) { onError(ex.GetType().Name + ": " + ex.Message); }
        return 0;
    }

    private static T FromPointer<T>(nint pointer) => (T)Marshal.GetObjectForIUnknown(pointer);
}
