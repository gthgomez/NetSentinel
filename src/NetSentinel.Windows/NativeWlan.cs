using System.Runtime.InteropServices;

namespace NetSentinel.Windows;

/// <summary>Documented WLAN API (wlanapi.dll) interop. No scanning, no RF sweeps, no profile XML access.</summary>
internal static class NativeWlan
{
    public const uint WlanNotificationSourceAcm = 0x00000008;
    public const uint WlanNotificationSourceMsm = 0x00000010;
    public const uint WlanNotificationSourceSecurity = 0x00000020;
    public const uint WlanNotificationSourceAll = 0x0000FFFF;

    public const uint OpcodeRadioState = 4;
    public const uint OpcodeCurrentConnection = 7;
    public const uint OpcodeSecondaryStaInterfaces = 17;
    public const uint OpcodeRealtimeConnectionQuality = 19;

    public const int WlanMaxNameLength = 256;

    [DllImport("wlanapi.dll")]
    public static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);

    [DllImport("wlanapi.dll")]
    public static extern uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);

    [DllImport("wlanapi.dll")]
    public static extern uint WlanFreeMemory(IntPtr memory);

    [DllImport("wlanapi.dll")]
    public static extern uint WlanEnumInterfaces(IntPtr clientHandle, IntPtr reserved, out IntPtr interfaceList);

    [DllImport("wlanapi.dll")]
    public static extern uint WlanQueryInterface(IntPtr clientHandle, ref Guid interfaceGuid, uint opcode, IntPtr reserved, out uint dataSize, out IntPtr data, out uint opcodeValue);

    [DllImport("wlanapi.dll")]
    public static extern uint WlanRegisterNotification(IntPtr clientHandle, uint notifSource, bool ignoreDuplicate, WlanNotificationCallback callback, IntPtr context, IntPtr reserved, out uint previousNotifSource);

    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    public static extern uint WlanConnect(IntPtr clientHandle, ref Guid interfaceGuid, ref WlanConnectionParameters connectionParameters, IntPtr reserved);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void WlanNotificationCallback(IntPtr notificationData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WlanConnectionParameters
    {
        public uint ConnectionMode;
        [MarshalAs(UnmanagedType.LPWStr)] public string Profile;
        public IntPtr Dot11Ssid;
        public IntPtr DesiredBssidList;
        public uint BssType;
        public uint Flags;
    }

    public const uint WlanConnectionModeProfile = 0;
    public const uint Dot11BssTypeInfrastructure = 1;
    public const int WlanInterfaceStateConnected = 1;
    public const int WlanInterfaceStateDisconnected = 4;
    public const int Dot11RadioStateOff = 2;

    public static uint Query(IntPtr client, Guid interfaceGuid, uint opcode, out IntPtr data, out uint size)
    {
        var result = WlanQueryInterface(client, ref interfaceGuid, opcode, IntPtr.Zero, out size, out data, out _);
        return result;
    }
}
