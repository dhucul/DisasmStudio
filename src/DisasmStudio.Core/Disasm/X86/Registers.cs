namespace DisasmStudio.Core.Disasm.X86;

public enum Register : ushort
{
    None,
    AL, CL, DL, BL, AH, CH, DH, BH, SPL, BPL, SIL, DIL,
    R8L, R9L, R10L, R11L, R12L, R13L, R14L, R15L,
    AX, CX, DX, BX, SP, BP, SI, DI, R8W, R9W, R10W, R11W, R12W, R13W, R14W, R15W,
    EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, R8D, R9D, R10D, R11D, R12D, R13D, R14D, R15D,
    RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15,
    EIP, RIP,
    ES, CS, SS, DS, FS, GS,
    XMM0, XMM1, XMM2, XMM3, XMM4, XMM5, XMM6, XMM7, XMM8, XMM9, XMM10, XMM11, XMM12, XMM13, XMM14, XMM15,
    XMM16, XMM17, XMM18, XMM19, XMM20, XMM21, XMM22, XMM23, XMM24, XMM25, XMM26, XMM27, XMM28, XMM29, XMM30, XMM31,
    YMM0, YMM1, YMM2, YMM3, YMM4, YMM5, YMM6, YMM7, YMM8, YMM9, YMM10, YMM11, YMM12, YMM13, YMM14, YMM15,
    YMM16, YMM17, YMM18, YMM19, YMM20, YMM21, YMM22, YMM23, YMM24, YMM25, YMM26, YMM27, YMM28, YMM29, YMM30, YMM31,
    ZMM0, ZMM1, ZMM2, ZMM3, ZMM4, ZMM5, ZMM6, ZMM7, ZMM8, ZMM9, ZMM10, ZMM11, ZMM12, ZMM13, ZMM14, ZMM15,
    ZMM16, ZMM17, ZMM18, ZMM19, ZMM20, ZMM21, ZMM22, ZMM23, ZMM24, ZMM25, ZMM26, ZMM27, ZMM28, ZMM29, ZMM30, ZMM31,
    MM0, MM1, MM2, MM3, MM4, MM5, MM6, MM7,
    ST0, ST1, ST2, ST3, ST4, ST5, ST6, ST7,
    K0, K1, K2, K3, K4, K5, K6, K7,
    CR0, CR1, CR2, CR3, CR4, CR5, CR6, CR7, CR8, CR9, CR10, CR11, CR12, CR13, CR14, CR15,
    DR0, DR1, DR2, DR3, DR4, DR5, DR6, DR7, DR8, DR9, DR10, DR11, DR12, DR13, DR14, DR15,
    TMM0, TMM1, TMM2, TMM3, TMM4, TMM5, TMM6, TMM7,
    BND0, BND1, BND2, BND3,
    R16B, R17B, R18B, R19B, R20B, R21B, R22B, R23B, R24B, R25B, R26B, R27B, R28B, R29B, R30B, R31B,
    R16W, R17W, R18W, R19W, R20W, R21W, R22W, R23W, R24W, R25W, R26W, R27W, R28W, R29W, R30W, R31W,
    R16D, R17D, R18D, R19D, R20D, R21D, R22D, R23D, R24D, R25D, R26D, R27D, R28D, R29D, R30D, R31D,
    R16, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26, R27, R28, R29, R30, R31,
    BSR0, SSP,
}

public static class RegisterExtensions
{
    private static readonly string[] Names = Enum.GetValues<Register>().Select(register =>
        register is >= Register.R8L and <= Register.R15L
            ? $"r{8 + (register - Register.R8L)}b"
            : register.ToString().ToLowerInvariant()).ToArray();

    internal static string DisplayName(this Register register) => Names[(int)register];

    public static bool IsExtendedGpr(this Register register) => register is >= Register.R16B and <= Register.R31;

    public static bool IsGPR(this Register register) => register is >= Register.AL and <= Register.R15 || register.IsExtendedGpr();

    public static int GetSize(this Register register) => register switch
    {
        >= Register.AL and <= Register.R15L or >= Register.R16B and <= Register.R31B => 1,
        >= Register.AX and <= Register.R15W or >= Register.ES and <= Register.GS or >= Register.R16W and <= Register.R31W => 2,
        >= Register.EAX and <= Register.R15D or Register.EIP or >= Register.R16D and <= Register.R31D => 4,
        >= Register.RAX and <= Register.R15 or Register.RIP or >= Register.MM0 and <= Register.MM7
            or >= Register.K0 and <= Register.DR15 or >= Register.R16 and <= Register.R31 => 8,
        >= Register.ST0 and <= Register.ST7 => 10,
        >= Register.XMM0 and <= Register.XMM31 or >= Register.BND0 and <= Register.BND3 => 16,
        >= Register.YMM0 and <= Register.YMM31 => 32,
        >= Register.ZMM0 and <= Register.ZMM31 => 64,
        >= Register.TMM0 and <= Register.TMM7 => 1024,
        Register.BSR0 => 128,
        Register.SSP => 8,
        _ => 0,
    };

    public static Register GetFullRegister(this Register register) => register switch
    {
        >= Register.AL and <= Register.BL => At(Register.RAX, (register - Register.AL)),
        >= Register.AH and <= Register.BH => At(Register.RAX, (register - Register.AH)),
        >= Register.SPL and <= Register.R15L => At(Register.RSP, (register - Register.SPL)),
        >= Register.AX and <= Register.R15W => At(Register.RAX, (register - Register.AX)),
        >= Register.EAX and <= Register.R15D => At(Register.RAX, (register - Register.EAX)),
        >= Register.R16B and <= Register.R31B => At(Register.R16, register - Register.R16B),
        >= Register.R16W and <= Register.R31W => At(Register.R16, register - Register.R16W),
        >= Register.R16D and <= Register.R31D => At(Register.R16, register - Register.R16D),
        >= Register.XMM0 and <= Register.XMM31 => At(Register.ZMM0, (register - Register.XMM0)),
        >= Register.YMM0 and <= Register.YMM31 => At(Register.ZMM0, (register - Register.YMM0)),
        Register.EIP => Register.RIP,
        _ => register,
    };

    internal static Register At(Register first, int index) => (Register)((int)first + index);

    internal static Register General(int number, int size, bool rex) => (number >= 16, size) switch
    {
        (true, 1) => At(Register.R16B, number - 16),
        (true, 2) => At(Register.R16W, number - 16),
        (true, 4) => At(Register.R16D, number - 16),
        (true, 8) => At(Register.R16, number - 16),
        (false, 1) => At(Register.AL, rex && number >= 4 ? number + 4 : number),
        (false, 2) => At(Register.AX, number),
        (false, 4) => At(Register.EAX, number),
        (false, 8) => At(Register.RAX, number),
        _ => Register.None,
    };

    internal static Register Vector(int number, int size) => size switch
    {
        16 => At(Register.XMM0, number),
        32 => At(Register.YMM0, number),
        64 => At(Register.ZMM0, number),
        _ => Register.None,
    };
}
