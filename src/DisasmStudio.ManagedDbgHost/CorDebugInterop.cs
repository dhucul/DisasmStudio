using System.Runtime.InteropServices;

namespace DisasmStudio.ManagedDbgHost;

// These declarations follow the .NET runtime's cordebug.idl, metahost.idl and cor.h.
// A vtable gap reserves the omitted COM slots. Each imported interface declares its full prefix,
// including slots inherited in the native ABI, because COM interop lays out C# interfaces independently.
[ComImport, Guid("3d6f5f61-7538-11d3-8d5b-00104b35e7ef"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebug
{
    void Initialize();
    void Terminate();
    void SetManagedHandler(ICorDebugManagedCallback callback);
    void _VtblGap1_1();
    void CreateProcess([MarshalAs(UnmanagedType.LPWStr)] string application, nint commandLine,
        nint processAttributes, nint threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint flags, nint environment, [MarshalAs(UnmanagedType.LPWStr)] string directory,
        in StartupInfo startup, ref ProcessInformation info, uint debugFlags, out ICorDebugProcess process);
    void DebugActiveProcess(int pid, [MarshalAs(UnmanagedType.Bool)] bool native, out ICorDebugProcess process);
}

[ComImport, Guid("3d6f5f62-7538-11d3-8d5b-00104b35e7ef"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugController
{
    void Stop(uint timeout);
    void Continue([MarshalAs(UnmanagedType.Bool)] bool outOfBand);
    void _VtblGap1_2();
    void EnumerateThreads(out ICorDebugThreadEnum threads);
    void _VtblGap2_1();
    void Detach();
    void Terminate(uint exitCode);
}

[ComImport, Guid("3d6f5f64-7538-11d3-8d5b-00104b35e7ef"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugProcess
{
}

[ComImport, Guid("3d6f5f63-7538-11d3-8d5b-00104b35e7ef"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugAppDomain
{
    void _VtblGap1_18(); // ICorDebugController and the first eight app-domain methods
    void Attach();
}

[ComImport, Guid("dba2d8c1-e5c5-4069-8c13-10a7c6abf43d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugModule
{
    void _VtblGap1_3();
    void GetName(int capacity, out int length, nint name);
    void _VtblGap2_2();
    void GetFunctionFromToken(int token, out ICorDebugFunction function);
    void _VtblGap3_4();
    void GetMetaDataInterface(in Guid iid, [MarshalAs(UnmanagedType.IUnknown)] out object metadata);
}

[ComImport, Guid("7fcc5fb5-49c0-41de-9938-3b88b5b9add7"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugModule2
{
    void SetJmcStatus([MarshalAs(UnmanagedType.Bool)] bool isUserCode, uint count, nint tokens);
}

[ComImport, Guid("cc7bcaf3-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugFunction
{
    void GetModule(out ICorDebugModule module);
    void _VtblGap1_2();
    void GetIlCode(out ICorDebugCode code);
}

[ComImport, Guid("cc7bcaf4-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugCode
{
    void _VtblGap1_4();
    void CreateBreakpoint(int offset, out ICorDebugFunctionBreakpoint breakpoint);
}

[ComImport, Guid("cc7bcae9-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugFunctionBreakpoint
{
    void Activate([MarshalAs(UnmanagedType.Bool)] bool active); // ICorDebugBreakpoint
}

[ComImport, Guid("938c6d66-7fb6-4f69-b389-425b8987329b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugThread
{
    void _VtblGap1_1();
    void GetId(out int id);
    void _VtblGap2_5();
    void GetCurrentException(out ICorDebugValue? value);
    void _VtblGap3_1();
    void CreateStepper(out ICorDebugStepper stepper);
    void EnumerateChains(out ICorDebugChainEnum chains);
    void _VtblGap4_1();
    void GetActiveFrame(out ICorDebugFrame? frame);
}

[StructLayout(LayoutKind.Sequential)]
internal readonly record struct StepRange(int StartOffset, int EndOffset);

[ComImport, Guid("cc7bcaec-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugStepper
{
    void _VtblGap1_1();
    void Deactivate();
    void _VtblGap2_1();
    void SetUnmappedStopMask(uint mask);
    void Step([MarshalAs(UnmanagedType.Bool)] bool into);
    void StepRange([MarshalAs(UnmanagedType.Bool)] bool into, in StepRange range, uint count);
    void StepOut();
    void SetRangeIl([MarshalAs(UnmanagedType.Bool)] bool il);
}

[ComImport, Guid("c5b6e9c3-e7d1-4a8e-873b-7f047f0706f7"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugStepper2
{
    void SetJmc([MarshalAs(UnmanagedType.Bool)] bool isUserCode);
}

[ComImport, Guid("cc7bcaee-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugChain
{
    void _VtblGap1_8();
    void EnumerateFrames(out ICorDebugFrameEnum frames);
}

[ComImport, Guid("cc7bcaef-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugFrame
{
    void _VtblGap1_2();
    void GetFunction(out ICorDebugFunction function);
    void GetFunctionToken(out int token);
}

[ComImport, Guid("03e26311-4f76-11d3-88c6-006097945418"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugIlFrame
{
    void _VtblGap1_8(); // ICorDebugFrame
    void GetIp(out int offset, out uint mapping);
    void _VtblGap2_1();
    void EnumerateLocalVariables(out ICorDebugValueEnum values);
    void _VtblGap3_1();
    void EnumerateArguments(out ICorDebugValueEnum values);
}

// The caller requests a single item, so each Next receives storage for one interface pointer.
[ComImport, Guid("cc7bcb06-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugThreadEnum
{
    void _VtblGap1_4(); // ICorDebugEnum
    [PreserveSig] int Next(uint count, out ICorDebugThread thread, out uint fetched);
}

[ComImport, Guid("cc7bcb08-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugChainEnum
{
    void _VtblGap1_4(); // ICorDebugEnum
    [PreserveSig] int Next(uint count, out ICorDebugChain chain, out uint fetched);
}

[ComImport, Guid("cc7bcb07-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugFrameEnum
{
    void _VtblGap1_4(); // ICorDebugEnum
    [PreserveSig] int Next(uint count, out ICorDebugFrame frame, out uint fetched);
}

[ComImport, Guid("cc7bcb0a-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugValueEnum
{
    void _VtblGap1_4(); // ICorDebugEnum
    [PreserveSig] int Next(uint count, out ICorDebugValue value, out uint fetched);
}

internal enum CorElementType
{
    End = 0, Void, Boolean, Char, I1, U1, I2, U2, I4, U4, I8, U8, R4, R8, String,
    Ptr, ByRef, ValueType, Class, Var, Array, GenericInst, TypedByRef,
    I = 0x18, U, FnPtr = 0x1b, Object, SzArray, MVar, CModReqd, CModOpt, Internal,
}

[ComImport, Guid("cc7bcaf7-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugValue
{
    void GetType(out CorElementType type);
    void GetSize(out int size);
}

[ComImport, Guid("5e0b54e7-d88a-4626-9420-a691e0a78b49"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugValue2
{
    void GetExactType(out ICorDebugType type);
}

[ComImport, Guid("cc7bcaf9-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugReferenceValue
{
    void _VtblGap1_4(); // ICorDebugValue
    void IsNull([MarshalAs(UnmanagedType.Bool)] out bool isNull);
    void _VtblGap2_2();
    void Dereference(out ICorDebugValue value);
}

[ComImport, Guid("cc7bcafd-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugStringValue
{
    void _VtblGap1_6(); // ICorDebugHeapValue
    void GetLength(out int length);
    void GetString(int capacity, out int length, nint text);
}

[ComImport, Guid("0405b0df-a660-11d2-bd02-0000f80849bd"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugArrayValue
{
    void _VtblGap1_6(); // ICorDebugHeapValue
    void GetElementType(out CorElementType type);
    void _VtblGap2_1();
    void GetCount(out uint count);
}

[ComImport, Guid("cc7bcafc-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugBoxValue
{
    void _VtblGap1_6(); // ICorDebugHeapValue
    void GetObject(out ICorDebugObjectValue value);
}

[ComImport, Guid("18ad3d6e-b7d2-11d2-bd04-0000f80849bd"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugObjectValue
{
    void _VtblGap1_4(); // ICorDebugValue
    void GetClass(out ICorDebugClass valueClass);
    void GetFieldValue(ICorDebugClass declaringClass, int token, out ICorDebugValue value);
    void _VtblGap2_2();
    void IsValueClass([MarshalAs(UnmanagedType.Bool)] out bool isValueClass);
}

[ComImport, Guid("cc7bcaf5-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugClass
{
    void GetModule(out ICorDebugModule module);
    void GetToken(out int token);
}

[ComImport, Guid("d613f0bb-ace1-4c19-bd72-e4c08d5da7f5"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugType
{
    void _VtblGap1_1();
    void GetClass(out ICorDebugClass valueClass);
    void _VtblGap2_2();
    void GetBase(out ICorDebugType? baseType);
}

[ComImport, Guid("cc7bcaf8-8a68-11d2-983c-0000f808342d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface ICorDebugGenericValue
{
    void _VtblGap1_4(); // ICorDebugValue
    void GetValue(nint destination);
}

[ComImport, Guid("7dac8207-d3ae-4c75-9b67-92801a497d44"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IMetaDataImport
{
    [PreserveSig] void CloseEnum(nint handle);
    void _VtblGap1_8();
    void GetTypeDefProps(int token, nint name, int capacity, out int length, out uint attributes, out int baseToken);
    void _VtblGap2_8();
    void EnumFieldsWithName(ref nint handle, int type, [MarshalAs(UnmanagedType.LPWStr)] string name,
        out int field, uint capacity, out uint count);
}

[ComImport, Guid("d332db9e-b9b3-4125-8207-a14884f53216"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IClrMetaHost
{
    void GetRuntime([MarshalAs(UnmanagedType.LPWStr)] string version, in Guid iid, out IClrRuntimeInfo runtime);
    void GetVersionFromFile([MarshalAs(UnmanagedType.LPWStr)] string path, nint version, ref int capacity);
}

[ComImport, Guid("bd39d1d2-ba2f-486a-89b0-b4b0cb466891"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IClrRuntimeInfo
{
    void _VtblGap1_6();
    void GetInterface(in Guid clsid, in Guid iid, out ICorDebug debugger);
}

[StructLayout(LayoutKind.Sequential)]
internal struct StartupInfo
{
    public int Size;
    private nint _reserved, _desktop, _title;
    private uint _x, _y, _width, _height, _charsX, _charsY, _fill, _flags;
    private ushort _show, _reservedSize;
    private nint _reservedBytes, _input, _output, _error;
}

[StructLayout(LayoutKind.Sequential)]
internal struct ProcessInformation
{
    public nint ProcessHandle, ThreadHandle;
    public int ProcessId, ThreadId;
}
