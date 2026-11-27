using System.Runtime.InteropServices;
using SecureProxy.Core.Models;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Native Windows Filtering Platform (fwpuclnt.dll) dynamic-session kill-switch.
/// When running elevated, blocks targeted executables from making direct non-loopback
/// outbound connections while allowing connections to SecureProxy's local loopback port.
/// Because FWPM_SESSION_FLAG_DYNAMIC is set, Windows automatically removes all filters on process exit/crash.
/// </summary>
public sealed class WfpKillSwitchManager : IDisposable
{
    private const uint RPC_C_AUTHN_WINNT = 10;
    private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x00000001;
    private const uint FWP_ACTION_BLOCK = 0x00000001 | 0x00001000; // FWP_ACTION_FLAG_TERMINATING | BLOCK (0x1001)
    private const uint FWP_ACTION_PERMIT = 0x00000002 | 0x00001000; // FWP_ACTION_FLAG_TERMINATING | PERMIT (0x1002)

    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid FWPM_CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid FWPM_CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    private const uint FWP_MATCH_EQUAL = 0;
    private const uint FWP_UINT16 = 2;
    private const uint FWP_UINT32 = 3;
    private const uint FWP_BYTE_BLOB_TYPE = 8;
    private const uint FWP_BYTE_ARRAY16_TYPE = 11;
    private const uint FWP_UINT8 = 1;

    private readonly object _lock = new();
    private IntPtr _engineHandle;
    private readonly Guid _subLayerKey = Guid.NewGuid();
    private readonly List<ulong> _filterIds = [];
    private bool _subLayerAdded;

    public bool IsActive
    {
        get { lock (_lock) return _engineHandle != IntPtr.Zero && _filterIds.Count > 0; }
    }

    public string LastStatus { get; private set; } = "Inactive";

    public bool ApplyRules(IReadOnlyList<TargetRule> rules, int localProxyPort)
    {
        lock (_lock)
        {
            ClearFiltersOnly();

            if (!PrivilegeHelper.IsAdministrator())
            {
                LastStatus = "WFP Kill-Switch requires Administrator privileges (skipped).";
                return false;
            }

            if (localProxyPort <= 0)
            {
                LastStatus = "WFP Kill-Switch inactive (invalid local port).";
                return false;
            }

            var targetPaths = rules
                .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.ExecutablePath) && File.Exists(r.ExecutablePath))
                .Select(r => Path.GetFullPath(r.ExecutablePath!))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (targetPaths.Count == 0)
            {
                LastStatus = "WFP Kill-Switch standby (no executable path targets).";
                return true;
            }

            if (_engineHandle == IntPtr.Zero)
            {
                var session = new FWPM_SESSION0
                {
                    sessionKey = Guid.NewGuid(),
                    displayData = new FWPM_DISPLAY_DATA0
                    {
                        name = Marshal.StringToCoTaskMemUni("SecureProxy Dynamic WFP Session"),
                        description = Marshal.StringToCoTaskMemUni("Fail-closed outbound kill-switch for targeted executables")
                    },
                    flags = FWPM_SESSION_FLAG_DYNAMIC
                };
                try
                {
                    uint openErr = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _engineHandle);
                    if (openErr != 0)
                    {
                        _engineHandle = IntPtr.Zero;
                        LastStatus = $"WFP engine open failed (0x{openErr:X8}).";
                        return false;
                    }
                }
                finally
                {
                    Marshal.FreeCoTaskMem(session.displayData.name);
                    Marshal.FreeCoTaskMem(session.displayData.description);
                }
            }

            if (!_subLayerAdded)
            {
                var subLayer = new FWPM_SUBLAYER0
                {
                    subLayerKey = _subLayerKey,
                    displayData = new FWPM_DISPLAY_DATA0
                    {
                        name = Marshal.StringToCoTaskMemUni("SecureProxy KillSwitch Sublayer"),
                        description = Marshal.StringToCoTaskMemUni("Forces targeted apps through loopback proxy")
                    },
                    weight = 0x7FFF
                };
                try
                {
                    uint subErr = FwpmSubLayerAdd0(_engineHandle, ref subLayer, IntPtr.Zero);
                    if (subErr != 0)
                    {
                        LastStatus = $"WFP sublayer add failed (0x{subErr:X8}).";
                        return false;
                    }
                    _subLayerAdded = true;
                }
                finally
                {
                    Marshal.FreeCoTaskMem(subLayer.displayData.name);
                    Marshal.FreeCoTaskMem(subLayer.displayData.description);
                }
            }

            int protectedCount = 0;
            foreach (var exePath in targetPaths)
            {
                if (AddFiltersForExecutable(exePath, (ushort)localProxyPort))
                {
                    protectedCount++;
                }
            }

            LastStatus = $"WFP Kill-Switch protecting {protectedCount} executable(s) (dynamic session).";
            return true;
        }
    }

    private bool AddFiltersForExecutable(string exePath, ushort localProxyPort)
    {
        uint err = FwpmGetAppIdFromFileName0(exePath, out IntPtr appIdPtr);
        if (err != 0 || appIdPtr == IntPtr.Zero)
            return false;

        try
        {
            // Weight 100: Permit 127.0.0.1:localProxyPort (V4)
            AddPermitLoopbackV4Filter(appIdPtr, localProxyPort);
            // Weight 100: Permit [::1]:localProxyPort (V6)
            AddPermitLoopbackV6Filter(appIdPtr, localProxyPort);
            // Weight 10: Block all other outbound V4/V6 connect attempts for this app
            AddBlockAllFilter(appIdPtr, FWPM_LAYER_ALE_AUTH_CONNECT_V4);
            AddBlockAllFilter(appIdPtr, FWPM_LAYER_ALE_AUTH_CONNECT_V6);
            return true;
        }
        finally
        {
            FwpmFreeMemory0(ref appIdPtr);
        }
    }

    private void AddPermitLoopbackV4Filter(IntPtr appIdPtr, ushort localProxyPort)
    {
        var conditions = new FWPM_FILTER_CONDITION0[3];
        conditions[0] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = FWPM_CONDITION_ALE_APP_ID,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_BYTE_BLOB_TYPE, valuePtr = appIdPtr }
        };
        conditions[1] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_UINT32, valuePtr = (IntPtr)0x7F000001 } // 127.0.0.1 host order
        };
        conditions[2] = new FWPM_FILTER_CONDITION0
        {
            fieldKey = FWPM_CONDITION_IP_REMOTE_PORT,
            matchType = FWP_MATCH_EQUAL,
            conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_UINT16, valuePtr = (IntPtr)localProxyPort }
        };

        AddFilterInternal(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, weight: 100, conditions, "SecureProxy Permit Loopback V4");
    }

    private void AddPermitLoopbackV6Filter(IntPtr appIdPtr, ushort localProxyPort)
    {
        var loopbackV6 = new byte[16];
        loopbackV6[15] = 1;
        var addrPtr = Marshal.AllocHGlobal(16);
        try
        {
            Marshal.Copy(loopbackV6, 0, addrPtr, 16);
            var conditions = new FWPM_FILTER_CONDITION0[3];
            conditions[0] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_BYTE_BLOB_TYPE, valuePtr = appIdPtr }
            };
            conditions[1] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, valuePtr = addrPtr }
            };
            conditions[2] = new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_UINT16, valuePtr = (IntPtr)localProxyPort }
            };

            AddFilterInternal(FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT, weight: 100, conditions, "SecureProxy Permit Loopback V6");
        }
        finally
        {
            Marshal.FreeHGlobal(addrPtr);
        }
    }

    private void AddBlockAllFilter(IntPtr appIdPtr, Guid layerKey)
    {
        var conditions = new[]
        {
            new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_CONDITION_VALUE0 { type = FWP_BYTE_BLOB_TYPE, valuePtr = appIdPtr }
            }
        };

        AddFilterInternal(layerKey, FWP_ACTION_BLOCK, weight: 10, conditions, "SecureProxy Block Direct Leak");
    }

    private void AddFilterInternal(Guid layerKey, uint actionType, byte weight, FWPM_FILTER_CONDITION0[] conditions, string name)
    {
        int condSize = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
        IntPtr condArrayPtr = Marshal.AllocHGlobal(condSize * conditions.Length);
        IntPtr namePtr = Marshal.StringToCoTaskMemUni(name);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
            {
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condArrayPtr, i * condSize), false);
            }

            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayData = new FWPM_DISPLAY_DATA0 { name = namePtr },
                layerKey = layerKey,
                subLayerKey = _subLayerKey,
                weight = new FWP_VALUE0 { type = FWP_UINT8, valuePtr = (IntPtr)weight },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condArrayPtr,
                action = new FWPM_ACTION0 { type = actionType }
            };

            uint err = FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out ulong filterId);
            if (err == 0 && filterId != 0)
            {
                _filterIds.Add(filterId);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(namePtr);
            Marshal.FreeHGlobal(condArrayPtr);
        }
    }

    private void ClearFiltersOnly()
    {
        if (_engineHandle == IntPtr.Zero) return;
        foreach (var id in _filterIds)
        {
            FwpmFilterDeleteById0(_engineHandle, id);
        }
        _filterIds.Clear();
    }

    public void Stop()
    {
        lock (_lock)
        {
            ClearFiltersOnly();
            if (_engineHandle != IntPtr.Zero)
            {
                if (_subLayerAdded)
                {
                    var key = _subLayerKey;
                    FwpmSubLayerDeleteByKey0(_engineHandle, ref key);
                    _subLayerAdded = false;
                }
                FwpmEngineClose0(_engineHandle);
                _engineHandle = IntPtr.Zero;
            }
            LastStatus = "Inactive";
        }
    }

    public void Dispose() => Stop();

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(
        [MarshalAs(UnmanagedType.LPWStr)] string? serverName,
        uint authnService,
        IntPtr authIdentity,
        ref FWPM_SESSION0 session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmGetAppIdFromFileName0([MarshalAs(UnmanagedType.LPWStr)] string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        public int kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public ushort flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_VALUE0
    {
        public uint type;
        public IntPtr valuePtr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_CONDITION_VALUE0
    {
        public uint type;
        public IntPtr valuePtr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_CONDITION_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public Guid providerContextKey;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }
}
