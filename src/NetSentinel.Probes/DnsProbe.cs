using System.Diagnostics;
using System.Runtime.InteropServices;
using NetSentinel.Core;

namespace NetSentinel.Probes;

public sealed record DnsResolverResult(Outcome Outcome, double? RttMs, string? ErrorCode, int BytesEstimate);

/// <summary>Abstraction over DnsQueryEx so DNS classification can be tested deterministically.</summary>
public interface IDnsResolver
{
    Task<DnsResolverResult> QueryAsync(string host, IpFamily family, CancellationToken ct);
}

/// <summary>
/// Controlled A/AAAA queries using DnsQueryEx (Z0) with normal system resolution and DNS_QUERY_STANDARD
/// options only. No alternate servers, raw DNS bypass or custom resolver is used. Only elapsed
/// time, RCODE class and whether an answer record was present are retained.
/// </summary>
public sealed class WindowsDnsResolver : IDnsResolver
{
    private const int DnsQueryRequestVersion1 = 1;
    private const int DnsRequestPending = 9506;
    private const int DnsFreeRecordList = 1;
    private const ushort DnsTypeA = 1;
    private const ushort DnsTypeAaaa = 28;
    private const uint DnsQueryStandard = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct DnsQueryRequest
    {
        public uint Version;
        public IntPtr QueryName;
        public ushort QueryType;
        public ulong QueryOptions;
        public IntPtr DnsServerList;
        public uint InterfaceIndex;
        public IntPtr QueryCompletionCallback;
        public IntPtr QueryContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DnsQueryResultNative
    {
        public uint Version;
        public int QueryStatus;
        public ulong QueryOptions;
        public IntPtr QueryRecords;
        public IntPtr Reserved;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void DnsQueryCompletionRoutine(IntPtr queryContext, IntPtr queryResult);

    private sealed class QueryState
    {
        private int _released;
        public TaskCompletionSource<(int Status, bool HasRecords)> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public GCHandle Handle;
        public IntPtr QueryNamePtr;
        public IntPtr ResultPtr;
        public DnsQueryCompletionRoutine? Callback;

        public void Release()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0) return;
            if (Handle.IsAllocated) Handle.Free();
            if (QueryNamePtr != IntPtr.Zero) Marshal.FreeHGlobal(QueryNamePtr);
            if (ResultPtr != IntPtr.Zero) Marshal.FreeHGlobal(ResultPtr);
        }
    }

    [DllImport("dnsapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DnsQueryEx(ref DnsQueryRequest request, IntPtr queryResults, IntPtr cancelHandle);

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    private static extern void DnsRecordListFree(IntPtr recordList, int freeType);

    public async Task<DnsResolverResult> QueryAsync(string host, IpFamily family, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        var queryType = family == IpFamily.V6 ? DnsTypeAaaa : DnsTypeA;
        var state = new QueryState();
        var callbackOwnsState = false;
        try
        {
            state.QueryNamePtr = Marshal.StringToHGlobalUni(host);
            state.ResultPtr = Marshal.AllocHGlobal(Marshal.SizeOf<DnsQueryResultNative>());
            Marshal.StructureToPtr(new DnsQueryResultNative { Version = DnsQueryRequestVersion1 }, state.ResultPtr, false);
            state.Callback = OnCompletion;
            state.Handle = GCHandle.Alloc(state);

            var request = new DnsQueryRequest
            {
                Version = DnsQueryRequestVersion1,
                QueryName = state.QueryNamePtr,
                QueryType = queryType,
                QueryOptions = DnsQueryStandard,
                DnsServerList = IntPtr.Zero,
                InterfaceIndex = 0,
                QueryCompletionCallback = Marshal.GetFunctionPointerForDelegate(state.Callback),
                QueryContext = GCHandle.ToIntPtr(state.Handle),
            };

            int status;
            try
            {
                status = DnsQueryEx(ref request, state.ResultPtr, IntPtr.Zero);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                return new DnsResolverResult(Outcome.Unsupported, null, "DnsQueryExUnavailable", 0);
            }

            if (status != DnsRequestPending)
            {
                // Synchronous completion never calls the callback; inspect and free its records here.
                var native = Marshal.PtrToStructure<DnsQueryResultNative>(state.ResultPtr);
                var hasRecords = native.QueryRecords != IntPtr.Zero;
                if (hasRecords) DnsRecordListFree(native.QueryRecords, DnsFreeRecordList);
                return MapStatus(status, Stopwatch.GetElapsedTime(started).TotalMilliseconds, hasRecords);
            }

            // Windows keeps the result buffer until the callback, including after managed cancellation.
            callbackOwnsState = true;
            var (queryStatus, pendingHasRecords) = await state.Completion.Task.WaitAsync(ct).ConfigureAwait(false);
            return MapStatus(queryStatus, Stopwatch.GetElapsedTime(started).TotalMilliseconds, pendingHasRecords);
        }
        finally
        {
            if (!callbackOwnsState) state.Release();
        }
    }

    private static void OnCompletion(IntPtr queryContext, IntPtr queryResult)
    {
        QueryState? state = null;
        try
        {
            if (queryContext != IntPtr.Zero)
            {
                var handle = GCHandle.FromIntPtr(queryContext);
                state = handle.Target as QueryState;
                if (state is null) return;
                var native = Marshal.PtrToStructure<DnsQueryResultNative>(queryResult);
                var hasRecords = native.QueryRecords != IntPtr.Zero;
                if (hasRecords) DnsRecordListFree(native.QueryRecords, DnsFreeRecordList);
                state.Completion.TrySetResult((native.QueryStatus, hasRecords));
            }
        }
        catch
        {
            state?.Completion.TrySetResult((1460, false));
        }
        finally
        {
            state?.Release();
        }
    }

    internal static DnsResolverResult MapStatus(int status, double elapsedMs, bool hasRecords = true)
    {
        const int DnsInfoNoRecords = 9501;
        const int DnsErrorRcodeNameError = 9003;
        const int DnsErrorRcodeServerFailure = 9002;
        const int DnsErrorRcodeFormatError = 9001;
        const int DnsErrorRcodeNotImplemented = 9004;
        const int DnsErrorRcodeRefused = 9005;
        const int ErrorTimeout = 1460;

        return status switch
        {
            0 when hasRecords => new DnsResolverResult(Outcome.Success, elapsedMs, null, 512),
            0 => new DnsResolverResult(Outcome.DnsNegativeAnswer, elapsedMs, "NoData", 512),
            DnsErrorRcodeNameError or DnsInfoNoRecords => new DnsResolverResult(Outcome.DnsNegativeAnswer, elapsedMs, "NameErrorOrNoData", 512),
            ErrorTimeout => new DnsResolverResult(Outcome.DnsTimeout, null, "Timeout", 512),
            DnsErrorRcodeServerFailure or DnsErrorRcodeFormatError or DnsErrorRcodeNotImplemented or DnsErrorRcodeRefused =>
                new DnsResolverResult(Outcome.DnsServerFailure, elapsedMs, $"RcodeStatus{status}", 512),
            _ => new DnsResolverResult(Outcome.DnsUnexpectedAnswer, elapsedMs, $"DnsStatus{status}", 512),
        };
    }
}

/// <summary>Controlled DNS probe: classification and policy checks around the resolver.</summary>
public sealed class DnsProbe
{
    private readonly IDnsResolver _resolver;

    public DnsProbe(IDnsResolver? resolver = null)
    {
        _resolver = resolver ?? new WindowsDnsResolver();
    }

    public async Task<ProbeOutcome> ProbeAsync(ApprovedTarget target, IpFamily family, CancellationToken ct)
    {
        if (target.Role != TargetRole.DnsControlled || !TargetValidator.IsPublicHostname(target.Host))
            return new ProbeOutcome { Outcome = Outcome.BlockedByPolicy, Sent = 0, BytesEstimate = 0, ErrorCode = "InvalidDnsTarget" };
        if (family is not (IpFamily.V4 or IpFamily.V6))
            return new ProbeOutcome { Outcome = Outcome.BlockedByPolicy, Sent = 0, BytesEstimate = 0, ErrorCode = "FamilyRequired" };

        try
        {
            var result = await _resolver.QueryAsync(target.Host!, family, ct).ConfigureAwait(false);
            return new ProbeOutcome
            {
                Outcome = result.Outcome,
                RttMs = result.RttMs,
                Sent = 1,
                Received = result.Outcome == Outcome.Success ? 1 : 0,
                BytesEstimate = result.BytesEstimate,
                ErrorCode = result.ErrorCode,
                UsedFreshConnection = true,
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return new ProbeOutcome { Outcome = Outcome.DnsUnexpectedAnswer, Sent = 0, BytesEstimate = 0, ErrorCode = "ResolverFault" };
        }
    }
}
