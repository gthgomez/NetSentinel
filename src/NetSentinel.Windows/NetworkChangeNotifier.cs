using System.Runtime.InteropServices;

namespace NetSentinel.Windows;

/// <summary>
/// Read-only change hints from Windows: IP interface, unicast address and route notifications via
/// NotifyIpInterfaceChange / NotifyUnicastIpAddressChange / NotifyRouteChange2 and WLAN
/// notifications via WlanRegisterNotification. Callbacks only raise the Changed event and return
/// immediately; the owner coalesces hints (500 ms, max 2 s) and re-enumerates state. Registration
/// failures degrade silently to 5-minute reconciliation polling.
/// </summary>
public sealed class NetworkChangeNotifier : IDisposable
{
    private readonly Action _onChanged;
    private readonly List<IntPtr> _ipHandles = [];
    private IntPtr _wlanHandle;
    private GCHandle _self;
    private bool _disposed;

    // Delegates must stay rooted for the lifetime of registrations.
    private readonly IpInterfaceChangeCallback _interfaceCallback;
    private readonly UnicastIpAddressChangeCallback _addressCallback;
    private readonly RouteChangeCallback _routeCallback;
    private readonly NativeWlan.WlanNotificationCallback _wlanCallback;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void IpInterfaceChangeCallback(IntPtr context, IntPtr row, int notificationType);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void UnicastIpAddressChangeCallback(IntPtr context, IntPtr address, int notificationType, bool initialNotification);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void RouteChangeCallback(IntPtr context, IntPtr row, int notificationType);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint NotifyIpInterfaceChange(ushort family, IpInterfaceChangeCallback callback, IntPtr context, bool initialNotification, out IntPtr handle);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint NotifyUnicastIpAddressChange(ushort family, UnicastIpAddressChangeCallback callback, IntPtr context, bool initialNotification, out IntPtr handle);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint NotifyRouteChange2(ushort family, RouteChangeCallback callback, IntPtr context, bool initialNotification, out IntPtr handle);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint CancelMibChangeNotify2(IntPtr handle);

    public NetworkChangeNotifier(Action onChanged)
    {
        _onChanged = onChanged;
        _interfaceCallback = (_, _, _) => Signal();
        _addressCallback = (_, _, _, _) => Signal();
        _routeCallback = (_, _, _) => Signal();
        _wlanCallback = (_, _) => Signal();
        _self = GCHandle.Alloc(this);
        Register();
    }

    private void Signal()
    {
        try { _onChanged(); } catch { /* hints must never fault into native code */ }
    }

    private void Register()
    {
        var context = GCHandle.ToIntPtr(_self);
        const ushort afUnspec = 0;
        try
        {
            if (NotifyIpInterfaceChange(afUnspec, _interfaceCallback, context, false, out var h1) == 0) _ipHandles.Add(h1);
            if (NotifyUnicastIpAddressChange(afUnspec, _addressCallback, context, false, out var h2) == 0) _ipHandles.Add(h2);
            if (NotifyRouteChange2(afUnspec, _routeCallback, context, false, out var h3) == 0) _ipHandles.Add(h3);
        }
        catch { /* optional notifications; reconciliation polling remains */ }

        try
        {
            if (NativeWlan.WlanOpenHandle(2, IntPtr.Zero, out _, out _wlanHandle) == 0 && _wlanHandle != IntPtr.Zero)
            {
                var result = NativeWlan.WlanRegisterNotification(_wlanHandle, NativeWlan.WlanNotificationSourceAll, true, _wlanCallback, IntPtr.Zero, IntPtr.Zero, out _);
                if (result != 0)
                {
                    NativeWlan.WlanCloseHandle(_wlanHandle, IntPtr.Zero);
                    _wlanHandle = IntPtr.Zero;
                }
            }
        }
        catch
        {
            _wlanHandle = IntPtr.Zero;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var handle in _ipHandles)
        {
            try { CancelMibChangeNotify2(handle); } catch { }
        }
        _ipHandles.Clear();
        if (_wlanHandle != IntPtr.Zero)
        {
            try
            {
                NativeWlan.WlanRegisterNotification(_wlanHandle, 0, true, _wlanCallback, IntPtr.Zero, IntPtr.Zero, out _);
                NativeWlan.WlanCloseHandle(_wlanHandle, IntPtr.Zero);
            }
            catch { }
            _wlanHandle = IntPtr.Zero;
        }
        if (_self.IsAllocated) _self.Free();
    }
}
