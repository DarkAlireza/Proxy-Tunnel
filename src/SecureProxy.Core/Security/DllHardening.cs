using System.Runtime.InteropServices;

namespace SecureProxy.Core.Security;

/// <summary>
/// Mitigates DLL search-order hijacking by restricting unmanaged DLL searches
/// to the application directory and System32.
/// </summary>
public static class DllHardening
{
    private const uint LOAD_LIBRARY_SEARCH_APPLICATION_DIR = 0x00000200;
    private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetDefaultDllDirectories(uint DirectoryFlags);

    public static bool Apply()
    {
        try
        {
            return SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
        catch
        {
            return false;
        }
    }
}
