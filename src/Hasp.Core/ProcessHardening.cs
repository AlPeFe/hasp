using System.Runtime.InteropServices;

namespace Hasp.Core;

/// <summary>
/// Best-effort OS process hardening for <c>haspd</c>.
/// On Linux, calls <c>prctl(PR_SET_DUMPABLE, 0)</c> to block core dumps and prevent same-user
/// processes from inspecting broker memory via <c>/proc/&lt;pid&gt;/mem</c> or <c>ptrace</c>.
/// </summary>
public static class ProcessHardening
{
    private const int PrSetDumpable = 4;

    [DllImport("libc", EntryPoint = "prctl", SetLastError = true)]
    private static extern int Prctl(int option, nuint arg2, nuint arg3, nuint arg4, nuint arg5);

    public static bool TryDisableProcessDumping()
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        try
        {
            return Prctl(PrSetDumpable, 0, 0, 0, 0) == 0;
        }
        catch
        {
            return false;
        }
    }
}
