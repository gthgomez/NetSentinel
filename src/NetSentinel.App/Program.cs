using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using NetSentinel.Core;

namespace NetSentinel.App;

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        // Optional switches are used for local verification and isolated profiles:
        //   --data-dir <path>       keep journal/settings in an explicit directory
        //   --smoke-seconds <n>     passive smoke run without onboarding interaction; exits after n seconds
        string? dataDir = null;
        int? smokeSeconds = null;
        var args = Environment.GetCommandLineArgs();
        for (var i = 1; i < args.Length; i++)
        {
            if (args[i] == "--data-dir" && i + 1 < args.Length) dataDir = args[++i];
            else if (args[i] == "--smoke-seconds" && i + 1 < args.Length && int.TryParse(args[++i], out var seconds)) smokeSeconds = Math.Clamp(seconds, 1, 600);
        }

        // One instance per interactive session; a second launch exits quietly.
        var mutexName = smokeSeconds is null ? @"Local\NetSentinel.Instance" : @"Local\NetSentinel.Instance.Smoke." + Environment.ProcessId;
        using var instanceMutex = new Mutex(initiallyOwned: true, name: mutexName, out var createdNew);
        if (!createdNew)
        {
            MessageBox.Show("NetSentinel is already running in the notification area.", "NetSentinel", MessageBoxButton.OK, MessageBoxImage.Information);
            return 0;
        }

        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        AppController? controller = null;
        void SmokeLog(string message)
        {
            if (smokeSeconds is null) return;
            try
            {
                var dir = dataDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetSentinel");
                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "smoke.log"), $"{DateTime.Now:HH:mm:ss.fff} {message}{Environment.NewLine}");
            }
            catch { }
        }
        app.DispatcherUnhandledException += (_, e) => { SmokeLog("DISPATCHER EXCEPTION: " + e.Exception); e.Handled = true; app.Shutdown(3); };
        AppDomain.CurrentDomain.UnhandledException += (_, e) => SmokeLog("UNHANDLED: " + e.ExceptionObject);
        try
        {
            controller = new AppController(dataDir);
            SmokeLog("controller created");
            var snap = controller.GetSnapshot();
            SmokeLog("snapshot read");
            if (!snap.OnboardingCompleted)
            {
                if (smokeSeconds is not null)
                {
                    // Smoke verification runs purely passive: no probe consent, no WLAN consent.
                    controller.CompleteOnboarding(false, false, SentinelMode.Observe);
                    SmokeLog("onboarding completed");
                }
                else
                {
                    var onboarding = new OnboardingWindow();
                    if (onboarding.ShowDialog() == true)
                        controller.CompleteOnboarding(onboarding.ProbeConsent, onboarding.WlanConsent, onboarding.SelectedMode);
                    else
                        controller.CompleteOnboarding(false, false, SentinelMode.Observe);
                }
            }

            SmokeLog("creating main window");
            var window = new MainWindow(controller);
            SmokeLog("main window created");
            var tray = window.Tray;
            controller.Notification += info => window.Dispatcher.BeginInvoke(new Action(() =>
            {
                try { tray.ShowNotification(info); } catch { /* notifications best effort */ }
                window.OnNotification(info);
            }));
            if (smokeSeconds is { } smoke)
            {
                // Exercise every dashboard section's Update path during the passive smoke run.
                var section = 0;
                var cycleTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(900) };
                SmokeLog("smoke start");
                cycleTimer.Tick += (_, _) =>
                {
                    section++;
                    SmokeLog($"select section {section % Math.Max(1, window.SectionCount)}");
                    window.SelectSection(section % Math.Max(1, window.SectionCount));
                };
                cycleTimer.Start();
                var smokeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(smoke) };
                smokeTimer.Tick += (_, _) =>
                {
                    SmokeLog("smoke timer exit");
                    cycleTimer.Stop();
                    smokeTimer.Stop();
                    window.ExitApplication();
                    SmokeLog("after ExitApplication");
                };
                smokeTimer.Start();
            }
            controller.Start();
            SmokeLog("controller started; running app");
            app.Run(window);
            SmokeLog("app.Run returned");
            tray.Dispose();
            controller.Dispose();
            return 0;
        }
        catch (Exception ex)
        {
            try { controller?.Dispose(); } catch { }
            try
            {
                var logDir = dataDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetSentinel");
                Directory.CreateDirectory(logDir);
                File.WriteAllText(Path.Combine(logDir, "startup-error.log"), ex.ToString());
            }
            catch { /* diagnostics best effort */ }
            if (smokeSeconds is null)
                MessageBox.Show("NetSentinel could not start: " + ex.Message, "NetSentinel", MessageBoxButton.OK, MessageBoxImage.Error);
            else
                Console.Error.WriteLine(ex.ToString());
            return 1;
        }
    }
}
