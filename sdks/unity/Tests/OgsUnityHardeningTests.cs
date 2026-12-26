using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

#if OGS_STANDALONE_CSHARP_TESTS
namespace UnityEngine
{
    public enum RuntimeInitializeLoadType
    {
        AfterSceneLoad = 0,
        BeforeSceneLoad = 1
    }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class RuntimeInitializeOnLoadMethodAttribute : Attribute
    {
        public RuntimeInitializeLoadType LoadType { get; }
        public RuntimeInitializeOnLoadMethodAttribute(RuntimeInitializeLoadType loadType = RuntimeInitializeLoadType.AfterSceneLoad)
        {
            LoadType = loadType;
        }
    }

    public static class PlayerPrefs
    {
        private static readonly Dictionary<string, string> Store = new Dictionary<string, string>(StringComparer.Ordinal);
        public static int MainThreadId { get; set; } = Thread.CurrentThread.ManagedThreadId;
        public static bool EnforceMainThread { get; set; } = true;

        private static void AssertMainThread(string op)
        {
            if (EnforceMainThread && Thread.CurrentThread.ManagedThreadId != MainThreadId)
            {
                throw new InvalidOperationException(
                    $"PlayerPrefs.{op} called from off-main thread {Thread.CurrentThread.ManagedThreadId} (expected main thread {MainThreadId}).");
            }
        }

        public static void DeleteAll()
        {
            AssertMainThread("DeleteAll");
            Store.Clear();
        }

        public static bool HasKey(string key)
        {
            AssertMainThread("HasKey");
            return Store.ContainsKey(key);
        }

        public static string GetString(string key, string defaultValue = "")
        {
            AssertMainThread("GetString");
            return Store.TryGetValue(key, out string v) ? v : defaultValue;
        }

        public static void SetString(string key, string value)
        {
            AssertMainThread("SetString");
            Store[key] = value ?? "";
        }

        public static void DeleteKey(string key)
        {
            AssertMainThread("DeleteKey");
            Store.Remove(key);
        }

        public static void Save()
        {
            AssertMainThread("Save");
        }
    }

    public static class AndroidJNI
    {
        private static int _attachCount;
        private static int _detachCount;
        public static int AttachCount => Volatile.Read(ref _attachCount);
        public static int DetachCount => Volatile.Read(ref _detachCount);

        public static void ResetCounts()
        {
            Interlocked.Exchange(ref _attachCount, 0);
            Interlocked.Exchange(ref _detachCount, 0);
        }

        public static int AttachCurrentThread()
        {
            Interlocked.Increment(ref _attachCount);
            return 0;
        }

        public static int DetachCurrentThread()
        {
            Interlocked.Increment(ref _detachCount);
            return 0;
        }
    }

    public class AndroidJavaObject : IDisposable
    {
        public string ClassName { get; }
        public AndroidJavaObject(string className = "") { ClassName = className; }
        public T GetStatic<T>(string fieldName) => default;
        public T Call<T>(string methodName, params object[] args) => default;
        public void CallStatic(string methodName, params object[] args) { }
        public T CallStatic<T>(string methodName, params object[] args) => default;
        public void Dispose() { }
    }

    public sealed class AndroidJavaClass : AndroidJavaObject
    {
        public AndroidJavaClass(string className) : base(className) { }
    }

    public static class Debug
    {
        public static readonly List<string> LoggedErrors = new List<string>();
        public static void LogError(object message) => LoggedErrors.Add(message?.ToString() ?? "");
    }

    public class Object
    {
        public static void DontDestroyOnLoad(Object target) { }
    }

    public class Component : Object
    {
        public GameObject gameObject { get; internal set; }
    }

    public class Behaviour : Component { }
    public class MonoBehaviour : Behaviour { }

    public class GameObject : Object
    {
        public string name { get; set; }
        public GameObject(string name) { this.name = name; }
        public T AddComponent<T>() where T : Component, new() => new T { gameObject = this };
    }
}
#endif

namespace OgsStudio.Sdk.Tests
{
    /// <summary>
    /// Deterministic single-threaded SynchronizationContext simulating Unity's main thread / WebGL event loop.
    /// Every posted continuation executes exclusively on the owner thread when pumped.
    /// </summary>
    internal sealed class SingleThreadSyncContext : SynchronizationContext
    {
        private readonly BlockingCollection<(SendOrPostCallback Callback, object State)> _queue =
            new BlockingCollection<(SendOrPostCallback, object)>();

        public int MainThreadId { get; } = Thread.CurrentThread.ManagedThreadId;
        public int PostCount => Volatile.Read(ref _postCount);
        private int _postCount;

        public override void Post(SendOrPostCallback d, object state)
        {
            Interlocked.Increment(ref _postCount);
            _queue.Add((d, state));
        }

        public override void Send(SendOrPostCallback d, object state)
        {
            if (Thread.CurrentThread.ManagedThreadId == MainThreadId)
            {
                d(state);
                return;
            }
            using var done = new ManualResetEventSlim(false);
            Exception captured = null;
            Post(_ =>
            {
                try { d(state); }
                catch (Exception ex) { captured = ex; }
                finally { done.Set(); }
            }, null);
            done.Wait();
            if (captured != null) throw captured;
        }

        public T RunOnMainThread<T>(Func<Task<T>> asyncFunc, Action<SingleThreadSyncContext> tickAction = null)
        {
            SynchronizationContext prev = SynchronizationContext.Current;
            SynchronizationContext.SetSynchronizationContext(this);
            try
            {
                Task<T> task = asyncFunc();
                DateTime deadline = DateTime.UtcNow.AddSeconds(5);
                while (!task.IsCompleted)
                {
                    tickAction?.Invoke(this);
                    if (_queue.TryTake(out var item, 10))
                    {
                        item.Callback(item.State);
                    }
                    else if (DateTime.UtcNow > deadline)
                    {
                        throw new TimeoutException("SingleThreadSyncContext timed out waiting for async task (possible ConfigureAwait(false) deadlock).");
                    }
                }
                while (_queue.TryTake(out var remaining, 0))
                {
                    remaining.Callback(remaining.State);
                }
                return task.GetAwaiter().GetResult();
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(prev);
            }
        }
    }

    internal sealed class MockNativeBridge : IOgsNativeBridge
    {
        public Func<string, string> OnOtaCheckForUpdate { get; set; }
        public Func<string, string> OnOtaApplyUpdate { get; set; }
        public Func<string, string> OnOtaMarkReady { get; set; }
        public Func<string, string> OnOtaReportTelemetry { get; set; }
        public Func<string, string> OnLoginGuest { get; set; }
        public int LoginGuestThreadId { get; private set; }
        public int CheckForUpdateThreadId { get; private set; }
        public int ApplyUpdateThreadId { get; private set; }

        public string InitializeJson(string requestJson) => "{\"ok\":true,\"data\":{\"initialized\":true,\"build_profile\":\"STORE_SAFE\"}}";
        public string LoginGuestJson(string requestJson)
        {
            LoginGuestThreadId = Thread.CurrentThread.ManagedThreadId;
            return OnLoginGuest != null
                ? OnLoginGuest(requestJson)
                : "{\"ok\":true,\"data\":{\"access_token\":\"jwt.1\",\"refresh_token\":\"refresh_1234567890\",\"token_type\":\"Bearer\",\"expires_in\":900,\"openid\":\"ogs_u_1\"}}";
        }
        public string LoginOidcJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string RefreshTokenJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string FetchManifestJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string FetchRuntimeConfigJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string UpsertRoleJson(string requestJson) => "{\"ok\":true,\"data\":{\"recorded\":true}}";
        public string GetCheckoutSheetJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string CreateOrderJson(string requestJson) => "{\"ok\":false,\"error\":{\"code\":\"OGS_PROFILE_POLICY_DENIED\",\"message\":\"forbidden\"}}";
        public string VerifyIapJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string CreateAdIntentJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string PasskeyRegisterBeginJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string PasskeyRegisterFinishJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string PasskeyLoginBeginJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string PasskeyLoginFinishJson(string requestJson) => "{\"ok\":true,\"data\":{}}";
        public string OtaCheckForUpdateJson(string requestJson)
        {
            CheckForUpdateThreadId = Thread.CurrentThread.ManagedThreadId;
            return OnOtaCheckForUpdate != null
                ? OnOtaCheckForUpdate(requestJson)
                : "{\"ok\":true,\"data\":{\"status\":\"UP_TO_DATE\"}}";
        }
        public string OtaDownloadUpdateJson(string requestJson) => "{\"ok\":true,\"data\":{\"release_id\":\"rel_1\",\"sha256\":\"" + new string('a', 64) + "\"}}";
        public string OtaApplyUpdateJson(string requestJson)
        {
            ApplyUpdateThreadId = Thread.CurrentThread.ManagedThreadId;
            return OnOtaApplyUpdate != null
                ? OnOtaApplyUpdate(requestJson)
                : "{\"ok\":true,\"data\":{\"status\":\"APPLIED\",\"version\":\"1.2.0\"}}";
        }
        public string OtaMarkReadyJson(string requestJson) => OnOtaMarkReady != null ? OnOtaMarkReady(requestJson) : "{\"ok\":true,\"data\":{\"confirmed\":true}}";
        public string OtaSetApplyBlockedJson(string requestJson) => "{\"ok\":true,\"data\":{\"blocked\":false}}";
        public string OtaReportTelemetryJson(string requestJson) => OnOtaReportTelemetry != null ? OnOtaReportTelemetry(requestJson) : "{\"ok\":true,\"data\":{\"accepted\":true}}";
        public string InvokeProfileMethodJson(string requestJson) => "{\"ok\":false,\"error\":{\"code\":\"OGS_PROFILE_POLICY_DENIED\",\"message\":\"forbidden\"}}";
    }

    /// <summary>
    /// Simulates Unity WebGL single-threaded Promise/SendMessage bridge:
    /// resolves TaskCompletionSource directly on the main SynchronizationContext with zero ThreadPool threads.
    /// </summary>
    internal sealed class MockWebGlAsyncBridge : IOgsNativeBridge, IOgsAsyncNativeBridge
    {
        private readonly Queue<(string RequestId, string ResponseJson)> _pendingResponses =
            new Queue<(string, string)>();

        public Func<string, string, string> Handler { get; set; }

        public string InitializeJson(string requestJson) => "{\"ok\":true,\"data\":{\"initialized\":true,\"build_profile\":\"STORE_SAFE\"}}";

        public Task<string> InvokeAsync(string methodName, string payloadJson)
        {
            string reqId = OgsWebGlCallbackDispatcher.Register(out Task<string> task);
            string response = Handler != null
                ? Handler(methodName, payloadJson)
                : "{\"ok\":true,\"data\":{\"status\":\"UP_TO_DATE\"}}";
            // Inject request_id into envelope just like OgsWebGLBridge.jslib SendMessage does.
            var dict = OgsMiniJson.DeserializeObject(response);
            dict["request_id"] = reqId;
            _pendingResponses.Enqueue((reqId, OgsMiniJson.Serialize(dict)));
            return task;
        }

        public void FlushPendingCallbacksOnMainThread()
        {
            while (_pendingResponses.Count > 0)
            {
                var item = _pendingResponses.Dequeue();
                OgsWebGlCallbackDispatcher.HandleCallbackJson(item.ResponseJson);
            }
        }

        private static string ThrowAsyncOnly(string m) =>
            throw new OgsSdkException("OGS_WEBGL_ASYNC_REQUIRED", $"WebGL method '{m}' requires async.");

        public string LoginGuestJson(string r) => ThrowAsyncOnly("loginGuest");
        public string LoginOidcJson(string r) => ThrowAsyncOnly("loginOidc");
        public string RefreshTokenJson(string r) => ThrowAsyncOnly("refreshToken");
        public string FetchManifestJson(string r) => ThrowAsyncOnly("fetchManifest");
        public string FetchRuntimeConfigJson(string r) => ThrowAsyncOnly("fetchRuntimeConfig");
        public string UpsertRoleJson(string r) => ThrowAsyncOnly("upsertRole");
        public string GetCheckoutSheetJson(string r) => ThrowAsyncOnly("getCheckoutSheet");
        public string CreateOrderJson(string r) => ThrowAsyncOnly("createOrder");
        public string VerifyIapJson(string r) => ThrowAsyncOnly("verifyIap");
        public string CreateAdIntentJson(string r) => ThrowAsyncOnly("createAdIntent");
        public string PasskeyRegisterBeginJson(string r) => ThrowAsyncOnly("passkeyRegisterBegin");
        public string PasskeyRegisterFinishJson(string r) => ThrowAsyncOnly("passkeyRegisterFinish");
        public string PasskeyLoginBeginJson(string r) => ThrowAsyncOnly("passkeyLoginBegin");
        public string PasskeyLoginFinishJson(string r) => ThrowAsyncOnly("passkeyLoginFinish");
        public string OtaCheckForUpdateJson(string r) => ThrowAsyncOnly("otaCheckForUpdate");
        public string OtaDownloadUpdateJson(string r) => ThrowAsyncOnly("otaDownloadUpdate");
        public string OtaApplyUpdateJson(string r) => ThrowAsyncOnly("otaApplyUpdate");
        public string OtaMarkReadyJson(string r) => "{\"ok\":true,\"data\":{\"confirmed\":true}}";
        public string OtaSetApplyBlockedJson(string r) => "{\"ok\":true,\"data\":{\"blocked\":false}}";
        public string OtaReportTelemetryJson(string r) => ThrowAsyncOnly("otaReportTelemetry");
        public string InvokeProfileMethodJson(string r) => ThrowAsyncOnly("invokeProfileMethod");
    }

    internal sealed class TestStoreSafeProfile : IOgsBillingProfile
    {
        public string BuildProfile => "STORE_SAFE";
        public string[] AllowedStoreProviders => new[] { "APPLE_IAP", "GOOGLE_IAP" };
    }

    internal sealed class ManualClock : IOtaWatchdogClock
    {
        public long NowMs { get; set; } = 1000;
        public long NowUtcMs() => NowMs;
    }

    internal sealed class ManualTimer : IOtaWatchdogTimer
    {
        public Action PendingCallback { get; private set; }
        public int ScheduleCount { get; private set; }

        public IDisposable Schedule(int delayMs, Action callback)
        {
            ScheduleCount++;
            PendingCallback = callback;
            return new Handle(() => PendingCallback = null);
        }

        public void Fire() => PendingCallback?.Invoke();

        private sealed class Handle : IDisposable
        {
            private readonly Action _cancel;
            public Handle(Action cancel) { _cancel = cancel; }
            public void Dispose() => _cancel();
        }
    }

    internal sealed class StubCatalogHook : IOgsRollbackableAddressablesCatalogHook
    {
        public bool Loaded { get; private set; }
        public string RolledBackTo { get; private set; }
        public bool AutoMarkReady { get; set; }

        public void LoadCatalogAndPreloadBundles(
            OgsOtaManifest manifest,
            OgsOtaDeltaFile[] deltaFiles,
            Action onReady,
            Action<string> onFailed)
        {
            Loaded = true;
            if (AutoMarkReady)
            {
                onReady?.Invoke();
            }
        }

        public void RollbackToVersion(string lastKnownGoodVersion, OgsOtaRollbackEvent rollbackEvent)
        {
            RolledBackTo = lastKnownGoodVersion;
        }
    }

    public static class OgsUnityHardeningTests
    {
        private static void AssertTrue(bool condition, string message)
        {
            if (!condition) throw new Exception("ASSERTION FAILED: " + message);
        }

        private static void AssertThrows<TException>(Action action, string message) where TException : Exception
        {
            try
            {
                action();
            }
            catch (TException)
            {
                return;
            }
            catch (Exception ex)
            {
                throw new Exception($"ASSERTION FAILED ({message}): expected {typeof(TException).Name}, got {ex.GetType().Name}: {ex.Message}");
            }
            throw new Exception($"ASSERTION FAILED ({message}): expected {typeof(TException).Name} to be thrown");
        }

        private static OgsInitOptions CreateOptions(string baseUrl = "https://api.ogs.example.com", bool allowLocalhost = false)
        {
            return new OgsInitOptions
            {
                BaseUrl = baseUrl,
                AppId = "sample-arcade",
                AppKey = "ogs_unity_key_01",
                TenantId = "tnt_arcade",
                Version = "1.0.0",
                OtaInitialBundleVersion = "1.0.0",
                OtaWatchdogTimeoutMs = 10000,
                AllowInsecureLocalhost = allowLocalhost
            };
        }

        public static void TestFinding1AutoBootCrashRecoveryAndMainThreadDispatch()
        {
            var store = new InMemoryOtaStateStore();
            var bridge = new MockNativeBridge();
            var profile = new TestStoreSafeProfile();
            var clock = new ManualClock { NowMs = 1000 };
            var timer0 = new ManualTimer();
            var dispatchedActions = new List<Action>();
            var observedErrors = new List<Exception>();

            var ota0 = new OgsOtaClient(
                CreateOptions(),
                profile,
                bridge,
                stateStore: store,
                clock: clock,
                timer: timer0,
                mainThreadDispatcher: a => dispatchedActions.Add(a),
                onRollbackError: ex => observedErrors.Add(ex));
            AssertTrue(ota0.Watchdog.MaxBootAttempts == 2, "Default MaxBootAttempts must be 2");

            ota0.Watchdog.Arm("2.0.0", _ => throw new InvalidOperationException("simulated rollback cb err"), "rel_200");
            AssertTrue(timer0.ScheduleCount == 1, "Arm must schedule timer");

            timer0.Fire();
            AssertTrue(dispatchedActions.Count == 1, "Timer firing must route through mainThreadDispatcher");
            AssertTrue(ota0.Watchdog.State == OgsOtaWatchdogState.AwaitingReady, "Watchdog must not mutate/callback before dispatcher runs");
            dispatchedActions[0]();
            AssertTrue(ota0.Watchdog.State == OgsOtaWatchdogState.RolledBack, "Watchdog must roll back when dispatcher executes");
            AssertTrue(observedErrors.Count == 1, "Rollback callback exception must be surfaced, not swallowed");

            var storeCrash = new InMemoryOtaStateStore();
            var wdPre = new OgsOtaWatchdog(timeoutMs: 10000, initialVersion: "1.0.0", stateStore: storeCrash, clock: clock, timer: new ManualTimer());
            wdPre.Arm("2.1.0", _ => { }, "rel_210");
            wdPre.Dispose();

            OgsOtaRollbackEvent boot1Evt = null;
            var opts1 = CreateOptions();
            opts1.OtaOnBootRollback = evt => boot1Evt = evt;
            var clientBoot1 = new OgsClient(opts1, profile, bridge, storeCrash);
            AssertTrue(boot1Evt == null, "Boot 1 healthy startup must NOT rollback immediately");
            AssertTrue(clientBoot1.Ota.LastBootRollbackEvent == null, "Boot 1 LastBootRollbackEvent must be null");
            AssertTrue(clientBoot1.Ota.Watchdog.State == OgsOtaWatchdogState.AwaitingReady, "Boot 1 must enter AwaitingReady");
            AssertTrue(clientBoot1.Ota.Watchdog.BootAttempts == 1, "Boot 1 must increment boot_attempts 0 -> 1");
            clientBoot1.Ota.Dispose();

            OgsOtaRollbackEvent boot2Evt = null;
            var opts2 = CreateOptions();
            opts2.OtaOnBootRollback = evt => boot2Evt = evt;
            var clientBoot2 = new OgsClient(opts2, profile, bridge, storeCrash);
            AssertTrue(boot2Evt != null, "Boot 2 MUST auto-rollback inside OgsClient constructor");
            AssertTrue(boot2Evt.FromVersion == "2.1.0" && boot2Evt.ToVersion == "1.0.0", "Boot 2 must revert 2.1.0 -> 1.0.0");
            AssertTrue(clientBoot2.Ota.Watchdog.State == OgsOtaWatchdogState.RolledBack, "Boot 2 state must be RolledBack");
            AssertTrue(clientBoot2.Ota.MarkReady() == false, "Late MarkReady after rollback must return false");

            var tickClock = new ManualClock { NowMs = 5000 };
            var tickWd = new OgsOtaWatchdog(timeoutMs: 10000, initialVersion: "1.0.0", stateStore: new InMemoryOtaStateStore(), clock: tickClock, timer: new ManualTimer());
            OgsOtaRollbackEvent tickEvt = null;
            tickWd.Arm("2.2.0", evt => tickEvt = evt, "rel_220");
            AssertTrue(tickWd.Tick(14999) == null, "Tick before timeout must not rollback");
            var fired = tickWd.Tick(15000);
            AssertTrue(fired != null && tickEvt != null && tickWd.State == OgsOtaWatchdogState.RolledBack, "Tick at timeout must trigger rollback on caller thread");
        }

        public static void TestRound3MainThreadPlayerPrefsAndAsyncContinuationAndRestartPointer()
        {
#if OGS_STANDALONE_CSHARP_TESTS
            UnityEngine.PlayerPrefs.MainThreadId = Thread.CurrentThread.ManagedThreadId;
            UnityEngine.PlayerPrefs.EnforceMainThread = true;
            UnityEngine.PlayerPrefs.DeleteAll();
            UnityEngine.AndroidJNI.ResetCounts();
#endif
            var mainCtx = new SingleThreadSyncContext();
            int mainThreadId = mainCtx.MainThreadId;
            string sha = new string('e', 64);

            var bridge = new MockNativeBridge
            {
                OnOtaCheckForUpdate = _ =>
                    "{\"ok\":true,\"data\":{\"status\":\"UPDATE_AVAILABLE\",\"signature_verified\":true,\"manifest\":{"
                    + "\"release_id\":\"rel_mt_42\",\"tenant_id\":\"tnt_arcade\",\"app_id\":\"sample-arcade\","
                    + "\"platform\":\"unity_android\",\"channel\":\"prod\",\"bundle_type\":\"UNITY_ADDRESSABLES\","
                    + "\"build_profile\":\"STORE_SAFE\",\"version\":\"4.2.0\",\"min_native_version\":\"1.0.0\","
                    + "\"url\":\"https://cdn.ogs.example.com/ota/addr-4.2.0.json\",\"sha256\":\"" + sha + "\","
                    + "\"size_bytes\":2048,\"signature_version\":2,\"pointer_version\":42,\"ed25519_sig_v2_b64\":\"c2lnNDI=\"}}}",
                OnOtaApplyUpdate = _ =>
                    "{\"ok\":false,\"error\":{\"code\":\"OTA_NATIVE_APPLY_ERR\",\"message\":\"disk full\"}}"
            };

            // Use real PlayerPrefsOtaStateStore (enforcing strict main-thread access!)
            var client = new OgsClient(CreateOptions(), new TestStoreSafeProfile(), bridge, new PlayerPrefsOtaStateStore());

            // 1. CheckForUpdateAsync: offloads ONLY blocking native bridge call, returns to main thread BEFORE writing PlayerPrefs!
            var checkRes = mainCtx.RunOnMainThread(() => client.Ota.CheckForUpdateAsync(new OgsOtaCheckRequest
            {
                platform = "unity_android",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.UnityAddressables,
                native_version = "1.0.0",
                bundle_version = "1.0.0"
            }));
            AssertTrue(checkRes.status == "UPDATE_AVAILABLE", "CheckForUpdateAsync must succeed");
#if !(UNITY_WEBGL && !UNITY_EDITOR)
            AssertTrue(bridge.CheckForUpdateThreadId != mainThreadId, "Blocking native CheckForUpdateJson must run off main thread on Android/iOS/Editor");
#endif
#if UNITY_ANDROID && !UNITY_EDITOR && OGS_STANDALONE_CSHARP_TESTS
            AssertTrue(UnityEngine.AndroidJNI.AttachCount >= 1 && UnityEngine.AndroidJNI.DetachCount == UnityEngine.AndroidJNI.AttachCount,
                $"Android off-thread JNI calls must pair AttachCurrentThread/DetachCurrentThread (attach={UnityEngine.AndroidJNI.AttachCount}, detach={UnityEngine.AndroidJNI.DetachCount})");
#endif
            AssertTrue(client.Ota.LastPointerVersion == 42, "LastPointerVersion must update to 42 on main thread");

            // 2. Round 3 Finding #11: Restarted OgsOtaClient reading same PlayerPrefs MUST restore LastPointerVersion == 42!
            var restartedClient = new OgsClient(CreateOptions(), new TestStoreSafeProfile(), bridge, new PlayerPrefsOtaStateStore());
            AssertTrue(restartedClient.Ota.LastPointerVersion == 42,
                $"LastPointerVersion must survive cold restart (expected 42, got {restartedClient.Ota.LastPointerVersion})");
            AssertTrue(restartedClient.Ota.GetLastPointerVersion("tnt_arcade", "sample-arcade", "prod", OgsOtaBundleTypes.UnityAddressables) == 42,
                "Scoped GetLastPointerVersion must survive cold restart");

            // 3. Round 3 Finding #4: ApplyUpdateAsync native failure must invoke onRollback on MAIN thread AND clear PlayerPrefs pending marker!
            int rollbackThreadId = -1;
            OgsOtaRollbackEvent capturedRollback = null;
            bool applyThrew = false;
            mainCtx.RunOnMainThread<bool>(async () =>
            {
                try
                {
                    await client.Ota.ApplyUpdateAsync(checkRes.manifest, evt =>
                    {
                        rollbackThreadId = Thread.CurrentThread.ManagedThreadId;
                        capturedRollback = evt;
                    });
                }
                catch (OgsSdkException)
                {
                    applyThrew = true;
                }
                return true;
            });
            AssertTrue(applyThrew, "ApplyUpdateAsync must propagate native error");
            AssertTrue(capturedRollback != null, "ApplyUpdateAsync failure must invoke rollback callback");
            AssertTrue(rollbackThreadId == mainThreadId,
                $"ApplyUpdateAsync rollback callback MUST execute on main thread {mainThreadId}, got {rollbackThreadId}");
#if OGS_STANDALONE_CSHARP_TESTS
            AssertTrue(!UnityEngine.PlayerPrefs.HasKey(OgsOtaWatchdog.DefaultStorageKey),
                "ApplyUpdateAsync failure must remove pending boot marker from PlayerPrefs cleanly");
#endif

            // Next boot after failed ApplyUpdateAsync must NOT see unapplied version 4.2.0!
            var nextBootClient = new OgsClient(CreateOptions(), new TestStoreSafeProfile(), bridge, new PlayerPrefsOtaStateStore());
            AssertTrue(nextBootClient.Ota.LastBootRollbackEvent == null, "Next boot after cleaned failed apply must have no ghost crash rollback");
            AssertTrue(nextBootClient.Ota.Watchdog.ActiveVersion == "1.0.0", "Next boot must remain on 1.0.0");
        }

        public static void TestRound3WebGlSingleThreadedSyncContextNoDeadlock()
        {
#if OGS_STANDALONE_CSHARP_TESTS
            UnityEngine.PlayerPrefs.MainThreadId = Thread.CurrentThread.ManagedThreadId;
            UnityEngine.PlayerPrefs.EnforceMainThread = true;
            UnityEngine.PlayerPrefs.DeleteAll();
#endif
            var mainCtx = new SingleThreadSyncContext();
            int mainThreadId = mainCtx.MainThreadId;
            string sha = new string('f', 64);

            var webGlBridge = new MockWebGlAsyncBridge
            {
                Handler = (method, _payload) =>
                {
                    AssertTrue(Thread.CurrentThread.ManagedThreadId == mainThreadId,
                        $"WebGL InvokeAsync('{method}') must run on main thread {mainThreadId}");
                    if (method == "otaCheckForUpdate")
                    {
                        return "{\"ok\":true,\"data\":{\"status\":\"UPDATE_AVAILABLE\",\"signature_verified\":true,\"manifest\":{"
                            + "\"release_id\":\"rel_wgl_7\",\"tenant_id\":\"tnt_arcade\",\"app_id\":\"sample-arcade\","
                            + "\"platform\":\"web\",\"channel\":\"prod\",\"bundle_type\":\"WEB_BUNDLE_ZIP\","
                            + "\"build_profile\":\"STORE_SAFE\",\"version\":\"1.7.0\",\"min_native_version\":\"1.0.0\","
                            + "\"url\":\"https://cdn.ogs.example.com/ota/wgl-1.7.0.zip\",\"sha256\":\"" + sha + "\","
                            + "\"size_bytes\":1024,\"signature_version\":2,\"pointer_version\":7,\"ed25519_sig_v2_b64\":\"c2lnNw==\"}}}";
                    }
                    if (method == "otaApplyUpdate")
                    {
                        return "{\"ok\":true,\"data\":{\"status\":\"APPLIED\",\"version\":\"1.7.0\"}}";
                    }
                    if (method == "otaMarkReady")
                    {
                        return "{\"ok\":true,\"data\":{\"confirmed\":true}}";
                    }
                    return "{\"ok\":true,\"data\":{}}";
                }
            };

            var client = new OgsClient(CreateOptions(), new TestStoreSafeProfile(), webGlBridge, new PlayerPrefsOtaStateStore());

            bool completedOnMainThread = mainCtx.RunOnMainThread(async () =>
            {
                var check = await client.Ota.CheckForUpdateAsync(new OgsOtaCheckRequest
                {
                    platform = "web",
                    channel = "prod",
                    bundle_type = OgsOtaBundleTypes.WebBundleZip,
                    native_version = "1.0.0",
                    bundle_version = "1.0.0"
                });
                AssertTrue(Thread.CurrentThread.ManagedThreadId == mainThreadId, "CheckForUpdateAsync continuation must stay on WebGL main thread");
                AssertTrue(check.status == "UPDATE_AVAILABLE", "WebGL CheckForUpdateAsync succeeded");

                var apply = await client.Ota.ApplyUpdateAsync(check.manifest);
                AssertTrue(Thread.CurrentThread.ManagedThreadId == mainThreadId, "ApplyUpdateAsync continuation must stay on WebGL main thread");
                AssertTrue(OgsJsonHelpers.GetString(apply, "status") == "APPLIED", "WebGL ApplyUpdateAsync succeeded");

                bool ready = await client.Ota.MarkReadyAsync();
                AssertTrue(Thread.CurrentThread.ManagedThreadId == mainThreadId, "MarkReadyAsync continuation must stay on WebGL main thread");
                AssertTrue(ready, "WebGL MarkReadyAsync confirmed");
                return true;
            }, tickAction: _ => webGlBridge.FlushPendingCallbacksOnMainThread());

            AssertTrue(completedOnMainThread, "WebGL single-threaded async OTA lifecycle completed without hanging");
            AssertTrue(client.Ota.LastPointerVersion == 7, "WebGL persisted verified v2 pointer_version=7 on main thread");
        }

        public static void TestFinding6ApplyAddressablesRejectsUnsignedOrUnverifiedProdManifest()
        {
            var bridge = new MockNativeBridge();
            var profile = new TestStoreSafeProfile();
            var store = new InMemoryOtaStateStore();
            var client = new OgsClient(CreateOptions(), profile, bridge, store);
            var hook = new StubCatalogHook { AutoMarkReady = true };

            var unsignedProd = new OgsOtaManifest
            {
                release_id = "rel_unsigned_prod",
                tenant_id = "tnt_arcade",
                app_id = "sample-arcade",
                platform = "unity_ios",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.UnityAddressables,
                build_profile = "STORE_SAFE",
                version = "2.0.0",
                min_native_version = "1.0.0",
                url = "https://cdn.ogs.example.com/ota/addr-2.0.0.json",
                sha256 = new string('a', 64),
                size_bytes = 1024,
                signature_version = 2,
                pointer_version = 1
            };
            AssertThrows<OgsOtaVerificationException>(
                () => client.Ota.ApplyAddressablesUpdate(unsignedProd, hook),
                "Unsigned prod manifest must be rejected by ApplyAddressablesUpdate");
            AssertTrue(!hook.Loaded, "Catalog hook must not execute for unsigned prod manifest");

            var forgedProd = new OgsOtaManifest
            {
                release_id = "rel_forged_prod",
                tenant_id = "tnt_arcade",
                app_id = "sample-arcade",
                platform = "unity_ios",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.UnityAddressables,
                build_profile = "STORE_SAFE",
                version = "2.0.1",
                min_native_version = "1.0.0",
                url = "https://cdn.ogs.example.com/ota/addr-2.0.1.json",
                sha256 = new string('b', 64),
                size_bytes = 2048,
                signature_version = 2,
                pointer_version = 2,
                ed25519_sig_v2_b64 = "ZmFrZV9zaWduYXR1cmU=",
                signature_verified = true
            };
            AssertThrows<OgsOtaVerificationException>(
                () => client.Ota.ApplyAddressablesUpdate(forgedProd, hook),
                "Bypassed prod manifest without CheckForUpdate provenance must be rejected");

            string shaOk = new string('c', 64);
            bridge.OnOtaCheckForUpdate = _ =>
                "{\"ok\":true,\"data\":{\"status\":\"UPDATE_AVAILABLE\",\"signature_verified\":true,\"manifest\":{"
                + "\"release_id\":\"rel_verified_prod\",\"tenant_id\":\"tnt_arcade\",\"app_id\":\"sample-arcade\","
                + "\"platform\":\"unity_ios\",\"channel\":\"prod\",\"bundle_type\":\"UNITY_ADDRESSABLES\","
                + "\"build_profile\":\"STORE_SAFE\",\"version\":\"2.0.2\",\"min_native_version\":\"1.0.0\","
                + "\"url\":\"https://cdn.ogs.example.com/ota/addr-2.0.2.json\",\"sha256\":\"" + shaOk + "\","
                + "\"size_bytes\":4096,\"signature_version\":2,\"pointer_version\":3,\"ed25519_sig_v2_b64\":\"dmFsaWRfc2ln\"}}}";

            var checkedRes = client.Ota.CheckForUpdate(new OgsOtaCheckRequest
            {
                platform = "unity_ios",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.UnityAddressables,
                native_version = "1.0.0",
                bundle_version = "1.0.0"
            });
            AssertTrue(checkedRes.status == "UPDATE_AVAILABLE" && checkedRes.signature_verified, "CheckForUpdate should verify prod manifest");
            bool applied = client.Ota.ApplyAddressablesUpdate(checkedRes.manifest, hook);
            AssertTrue(applied && hook.Loaded, "Verified prod manifest from CheckForUpdate must apply cleanly");
        }

        public static void TestFinding8ScopedPointerVersionsAcrossBundleTypes()
        {
            var bridge = new MockNativeBridge();
            var profile = new TestStoreSafeProfile();
            var store = new InMemoryOtaStateStore();
            var client = new OgsClient(CreateOptions(), profile, bridge, store);
            string sha = new string('d', 64);

            bridge.OnOtaCheckForUpdate = _ =>
                "{\"ok\":true,\"data\":{\"status\":\"UPDATE_AVAILABLE\",\"signature_verified\":true,\"manifest\":{"
                + "\"release_id\":\"rel_addr_50\",\"tenant_id\":\"tnt_arcade\",\"app_id\":\"sample-arcade\","
                + "\"platform\":\"unity_ios\",\"channel\":\"prod\",\"bundle_type\":\"UNITY_ADDRESSABLES\","
                + "\"build_profile\":\"STORE_SAFE\",\"version\":\"3.0.0\",\"min_native_version\":\"1.0.0\","
                + "\"url\":\"https://cdn.ogs.example.com/ota/addr-50.json\",\"sha256\":\"" + sha + "\","
                + "\"size_bytes\":2048,\"signature_version\":2,\"pointer_version\":50,\"ed25519_sig_v2_b64\":\"c2lnNTA=\"}}}";
            var addrRes = client.Ota.CheckForUpdate(new OgsOtaCheckRequest
            {
                platform = "unity_ios",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.UnityAddressables,
                native_version = "1.0.0",
                bundle_version = "1.0.0"
            });
            AssertTrue(addrRes.status == "UPDATE_AVAILABLE", "UNITY_ADDRESSABLES ptr=50 must succeed");

            bridge.OnOtaCheckForUpdate = _ =>
                "{\"ok\":true,\"data\":{\"status\":\"UPDATE_AVAILABLE\",\"signature_verified\":true,\"manifest\":{"
                + "\"release_id\":\"rel_pack_3\",\"tenant_id\":\"tnt_arcade\",\"app_id\":\"sample-arcade\","
                + "\"platform\":\"unity_ios\",\"channel\":\"prod\",\"bundle_type\":\"ASSET_PACK_ZIP\","
                + "\"build_profile\":\"STORE_SAFE\",\"version\":\"1.1.0\",\"min_native_version\":\"1.0.0\","
                + "\"url\":\"https://cdn.ogs.example.com/ota/pack-3.zip\",\"sha256\":\"" + sha + "\","
                + "\"size_bytes\":1024,\"signature_version\":2,\"pointer_version\":3,\"ed25519_sig_v2_b64\":\"c2lnMw==\"}}}";
            var packRes = client.Ota.CheckForUpdate(new OgsOtaCheckRequest
            {
                platform = "unity_ios",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.AssetPackZip,
                native_version = "1.0.0",
                bundle_version = "1.0.0"
            });
            AssertTrue(packRes.status == "UPDATE_AVAILABLE", "ASSET_PACK_ZIP ptr=3 must NOT be blocked by UNITY_ADDRESSABLES ptr=50");
            AssertTrue(client.Ota.GetLastPointerVersion("tnt_arcade", "sample-arcade", "prod", OgsOtaBundleTypes.UnityAddressables) == 50, "UNITY_ADDRESSABLES scope must keep ptr=50");
            AssertTrue(client.Ota.GetLastPointerVersion("tnt_arcade", "sample-arcade", "prod", OgsOtaBundleTypes.AssetPackZip) == 3, "ASSET_PACK_ZIP scope must keep ptr=3");

            bridge.OnOtaCheckForUpdate = _ =>
                "{\"ok\":true,\"data\":{\"status\":\"UPDATE_AVAILABLE\",\"signature_verified\":true,\"manifest\":{"
                + "\"release_id\":\"rel_pack_2\",\"tenant_id\":\"tnt_arcade\",\"app_id\":\"sample-arcade\","
                + "\"platform\":\"unity_ios\",\"channel\":\"prod\",\"bundle_type\":\"ASSET_PACK_ZIP\","
                + "\"build_profile\":\"STORE_SAFE\",\"version\":\"1.0.9\",\"min_native_version\":\"1.0.0\","
                + "\"url\":\"https://cdn.ogs.example.com/ota/pack-2.zip\",\"sha256\":\"" + sha + "\","
                + "\"size_bytes\":1024,\"signature_version\":2,\"pointer_version\":2,\"ed25519_sig_v2_b64\":\"c2lnMg==\"}}}";
            AssertThrows<OgsOtaVerificationException>(
                () => client.Ota.CheckForUpdate(new OgsOtaCheckRequest
                {
                    platform = "unity_ios",
                    channel = "prod",
                    bundle_type = OgsOtaBundleTypes.AssetPackZip,
                    native_version = "1.0.0",
                    bundle_version = "1.0.0"
                }),
                "Stale ASSET_PACK_ZIP ptr=2 must be blocked");
        }

        public static void TestFindings11_12_15_16AsyncMarkReadyLocalhostSemverAndItunes()
        {
            AssertThrows<OgsValidationException>(
                () => OgsContractValidator.ValidateBaseUrl("http://localhost:8080"),
                "http://localhost must fail when AllowInsecureLocalhost is false");
            AssertThrows<OgsValidationException>(
                () => OgsContractValidator.ValidateBaseUrl("http://localhost.evil.com:8080", allowInsecureLocalhost: true),
                "http://localhost.evil.com must always fail");
            OgsContractValidator.ValidateBaseUrl("http://localhost:8080", allowInsecureLocalhost: true);
            OgsContractValidator.ValidateBaseUrl("http://127.0.0.1:8080", allowInsecureLocalhost: true);

            AssertThrows<OgsValidationException>(
                () => OgsOtaCanonical.ParseSemver("1.2.3+build.42"),
                "SemVer +build must be rejected for cross-SDK parity");
            AssertTrue(OgsOtaCanonical.CompareSemver("1.2.3-alpha.1", "1.2.3") < 0, "SemVer prerelease compare");
            OgsOtaCanonical.ValidateStoreUrl("https://itunes.apple.com/app/id123456", "STORE_SAFE");
            OgsOtaCanonical.ValidateStoreUrl("https://apps.apple.com/app/id123456", "STORE_SAFE");
            OgsOtaCanonical.ValidateStoreUrl("https://play.google.com/store/apps/details?id=com.ogs.demo", "STORE_SAFE");

            var mainCtx = new SingleThreadSyncContext();
            int mainThreadId = mainCtx.MainThreadId;
            var bridge = new MockNativeBridge
            {
                OnOtaMarkReady = _ => "{\"ok\":true,\"data\":{\"confirmed\":false}}"
            };
            var client = new OgsClient(CreateOptions(), new TestStoreSafeProfile(), bridge, new InMemoryOtaStateStore());
            AssertTrue(client.Ota.MarkReady() == false, "MarkReady MUST return false when native bridge returns confirmed: false");

            bool markAsyncRes = mainCtx.RunOnMainThread(() => client.Ota.MarkReadyAsync());
            AssertTrue(markAsyncRes == false, "MarkReadyAsync MUST return false when native returns confirmed: false");

            var pair = mainCtx.RunOnMainThread(async () =>
            {
                var p = await client.LoginGuestAsync("0123456789abcdef0123456789abcdef");
                AssertTrue(Thread.CurrentThread.ManagedThreadId == mainThreadId,
                    "LoginGuestAsync continuation MUST return to main thread");
                return p;
            });
            AssertTrue(pair.openid == "ogs_u_1", "LoginGuestAsync returned valid openid");
#if !(UNITY_WEBGL && !UNITY_EDITOR)
            AssertTrue(bridge.LoginGuestThreadId != mainThreadId,
                $"LoginGuestJson blocking native bridge call MUST run off main thread {mainThreadId}, ran on {bridge.LoginGuestThreadId}");
#endif
        }

        public static void TestWave7BAll14NamespacesWithEditorMockBridge()
        {
            var opts = CreateOptions();
            opts.GameSlug = "demo-game";
            var client = new OgsClient(opts, new TestStoreSafeProfile(), new OgsEditorMockBridge(), new InMemoryOtaStateStore());

            var session = client.Auth.LoginGuestAsync("0123456789abcdef0123456789abcdef").GetAwaiter().GetResult();
            AssertTrue(session.openid == "ogs_editor_player_001", "Auth.LoginGuestAsync");

            var cfg = client.Config.FetchRuntimeConfigAsync().GetAwaiter().GetResult();
            AssertTrue(client.Config.GetFlagBool("editor_mock"), "Config.GetFlagBool");
            AssertTrue(client.Config.GetPublicFlags().ContainsKey("editor_mock"), "Config.GetPublicFlags");

            var prof = client.Players.GetProfileAsync().GetAwaiter().GetResult();
            AssertTrue(prof.balances.Length == 1 && prof.balances[0].balance_dec == "100.00", "Players.GetProfileAsync");
            var upd = client.Players.UpdateProfileAsync(new OgsUpdateProfileRequest { display_name = "Unity Ace" }).GetAwaiter().GetResult();
            AssertTrue(upd.display_name == "Unity Ace", "Players.UpdateProfileAsync");
            AssertTrue(client.Players.SyncRoleAsync(new OgsPlayerRoleReport { role_id = "r1", role_name = "Hero", role_level = 5 }).GetAwaiter().GetResult(), "Players.SyncRoleAsync");
            AssertTrue(client.Players.ListRolesAsync().GetAwaiter().GetResult() != null, "Players.ListRolesAsync");

            var s1 = client.Saves.PutAsync("main", new Dictionary<string, object> { ["level"] = 10 }).GetAwaiter().GetResult();
            AssertTrue(s1.revision == 1, "Saves.PutAsync rev 1");
            var s2 = client.Saves.PutAsync("main", new Dictionary<string, object> { ["level"] = 11 }, 1).GetAwaiter().GetResult();
            AssertTrue(s2.revision == 2, "Saves.PutAsync rev 2");
            AssertThrows<OgsSaveConflictException>(
                () => client.Saves.PutAsync("main", new Dictionary<string, object> { ["level"] = 99 }, 1).GetAwaiter().GetResult(),
                "Saves.PutAsync stale revision must throw OgsSaveConflictException");
            AssertTrue(client.Saves.ListAsync().GetAwaiter().GetResult().Length == 1, "Saves.ListAsync");
            client.Saves.DeleteAsync("main").GetAwaiter().GetResult();
            AssertTrue(client.Saves.ListAsync().GetAwaiter().GetResult().Length == 0, "Saves.DeleteAsync");

            var cat = client.Catalog.ListItemsAsync().GetAwaiter().GetResult();
            AssertTrue(cat.build_profile == "STORE_SAFE" && cat.items[0].price_dec == "0.99", "Catalog.ListItemsAsync");
            AssertThrows<OgsPolicyException>(
                () => client.Catalog.ListItemsAsync(buildProfile: "WEB_PORTAL_MINIAPP").GetAwaiter().GetResult(),
                "STORE_SAFE must reject non-STORE_SAFE catalog buildProfile");

            AssertTrue(client.Iap.GetCheckoutSheetAsync("gem_100", "US").GetAwaiter().GetResult().methods.Length == 1, "Iap.GetCheckoutSheetAsync");
            AssertTrue(!string.IsNullOrEmpty(client.Ads.CreateIntentAsync("rewarded_main").GetAwaiter().GetResult().intent_id), "Ads.CreateIntentAsync");

            AssertTrue(client.LiveOps.GetOffersAsync().GetAwaiter().GetResult().checkin.can_claim_today, "LiveOps.GetOffersAsync");
            AssertTrue(client.LiveOps.ClaimCheckinAsync(1).GetAwaiter().GetResult().rewards[0].amount_dec == "100", "LiveOps.ClaimCheckinAsync");
            AssertTrue(client.LiveOps.RedeemPromoAsync("WELCOME2026").GetAwaiter().GetResult().rewards[0].item_id == "badge_editor", "LiveOps.RedeemPromoAsync");

            AssertTrue(client.Mail.ListAsync().GetAwaiter().GetResult().Length == 1, "Mail.ListAsync");
            AssertTrue(!string.IsNullOrEmpty(client.Mail.MarkReadAsync("mail_editor_1").GetAwaiter().GetResult().read_at), "Mail.MarkReadAsync");
            AssertTrue(client.Mail.ClaimAsync("mail_editor_1").GetAwaiter().GetResult().rewards[0].amount_dec == "50", "Mail.ClaimAsync");

            AssertTrue(client.Leaderboards.SubmitAsync("weekly", 5000, 60).GetAwaiter().GetResult().best_score == 5000, "Leaderboards.SubmitAsync");
            AssertTrue(client.Leaderboards.GetAsync("weekly", aroundMe: true).GetAwaiter().GetResult().me.rank == 1, "Leaderboards.GetAsync");

            AssertTrue(client.Art.GetActiveManifestAsync().GetAwaiter().GetResult().art.ContainsKey("hero"), "Art.GetActiveManifestAsync");
            AssertTrue(client.Fonts.GetLocaleFontAsync("en").GetAwaiter().GetResult().fonts.Length == 1, "Fonts.GetLocaleFontAsync");
            AssertTrue(client.I18n.LoadBundleAsync("en").GetAwaiter().GetResult().i18n["play_now"] == "Play Now", "I18n.LoadBundleAsync");

            client.Analytics.Track("unity_test", new Dictionary<string, object> { ["access_token"] = "secret", ["lvl"] = 1 });
            AssertTrue(client.Analytics.FlushAsync().GetAwaiter().GetResult().accepted >= 1, "Analytics.FlushAsync");
        }

        public static void TestWave7BFixRound1TrackFlushOrderingEditorMockCasAndMailSettlementState()
        {
            var opts = CreateOptions();
            opts.AppId = "my_game";
            opts.GameSlug = "my-game";
            var mockBridge = new OgsEditorMockBridge();
            var client = new OgsClient(
                opts,
                new TestStoreSafeProfile(),
                mockBridge,
                new InMemoryOtaStateStore()
            );

            // Sev-2 #5: Track("e1") followed immediately by FlushAsync() deterministically includes "e1"
            AssertTrue(client.Analytics.Track("invalid event with spaces") == null, "Invalid event name must be dropped");
            var ev = client.Analytics.Track("e1", new Dictionary<string, object> { ["ip"] = "198.51.100.1", ["clientIp"] = "203.0.113.5", ["remoteIp"] = "192.0.2.9", ["vip_level"] = 2 });
            AssertTrue(ev != null && (string)ev.props["ip"] == "[REDACTED]" && (string)ev.props["clientIp"] == "[REDACTED]" && (string)ev.props["remoteIp"] == "[REDACTED]" && Convert.ToInt32(ev.props["vip_level"]) == 2, "ip/clientIp/remoteIp must be redacted while vip_level preserved");
            var flushRes = client.Analytics.FlushAsync().GetAwaiter().GetResult();
            AssertTrue(flushRes.accepted == 1, "FlushAsync must deterministically await pending Track() and include e1");

            // Sev-2 #4 + Sev-3: >2^53 save round-trip & CAS conflict when putting existing slot without expected_revision
            var s1 = client.Saves.PutRawAsync("big", "{\"big\":9007199254740993}").GetAwaiter().GetResult();
            AssertTrue(s1.revision == 1 && s1.payload_json.Contains("9007199254740993"), "PutRawAsync must preserve >2^53 int");
            AssertTrue(Convert.ToInt64(s1.payload["big"]) == 9007199254740993L, "OgsCloudSaveSlot payload must preserve Int64 >2^53");
            AssertThrows<OgsSaveConflictException>(
                () => client.Saves.PutRawAsync("big", "{\"big\":9007199254740994}").GetAwaiter().GetResult(),
                "EditorMockBridge must return 409 SAVE_REVISION_CONFLICT when updating existing slot without expected_revision");

            // Sev-3: OgsMailMessage settlement_state field
            var mail = OgsMailMessage.FromDictionary(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["mail_id"] = "m_r1",
                ["settlement_state"] = "SETTLED",
                ["created_at"] = "2026-12-25T10:00:00Z"
            });
            AssertTrue(mail.settlement_state == "SETTLED", "OgsMailMessage must parse settlement_state");
        }

        public static void TestWave8BAnalyticsNulGuardRejectsBeforeEnqueueing()
        {
            var opts = CreateOptions();
            opts.AppId = "my_game";
            opts.GameSlug = "my-game";
            var bridge = new OgsEditorMockBridge();
            var client = new OgsClient(
                opts,
                new TestStoreSafeProfile(),
                bridge,
                new InMemoryOtaStateStore());

            // S3-10: NUL bytes in event name, prop keys, or prop values MUST be rejected at Track() before enqueueing
            AssertTrue(client.Analytics.Track("bad\0name") == null, "NUL in event name must be rejected");
            AssertTrue(
                client.Analytics.Track("bad_val", new Dictionary<string, object> { ["msg"] = "hello\0world" }) == null,
                "NUL in prop value must be rejected");
            AssertTrue(
                client.Analytics.Track("bad_key", new Dictionary<string, object> { ["k\0ey"] = "ok" }) == null,
                "NUL in prop key must be rejected");
            AssertTrue(client.Telemetry.PendingCount == 0, "Rejected NUL events must never be enqueued");

            // Valid event still enqueues and flushes cleanly
            var okEv = client.Analytics.Track("valid_w8b", new Dictionary<string, object> { ["score"] = 42 });
            AssertTrue(okEv != null && client.Telemetry.PendingCount == 1, "Valid event must enqueue cleanly");
            var flushRes = client.Analytics.FlushAsync().GetAwaiter().GetResult();
            AssertTrue(flushRes.accepted == 1, "Valid event must flush cleanly after NUL rejections");
        }

        public static void TestWave9BLobbyNamespacePartnerSsoAndPerGameOtaCanonical()
        {
            // 1. Per-Game OTA Ed25519 v1g/v2g canonical parity against contracts/test-vectors/ota-ed25519-canonical.json
            var perGameManifest = new OgsOtaManifest
            {
                release_id = "rel_pg_1",
                tenant_id = "tnt_portal",
                app_id = "portal-global",
                game_slug = "card-demo",
                platform = "android",
                channel = "prod",
                bundle_type = OgsOtaBundleTypes.WebBundleZip,
                build_profile = "STORE_SAFE",
                version = "1.2.0",
                min_native_version = "1.0.0",
                url = "https://cdn.example.net/card-demo-1.2.0.zip",
                sha256 = "bb244e3c81a8f20f431131f71c6d6d5bfc25e825c2659fb42ec9325f6c8bb9fd",
                size_bytes = 4096000,
                pointer_version = 3,
                signature_version = 2,
                ed25519_sig_v2_b64 = "ONHxbXfORnFZGJix+PvSxwqB5o9TuYNMFXr16KDmhzndpIZ2IFVrDU5iRZ3YZPBPPczD5t1a3hL5DjqQ3YCZBA=="
            };
            AssertTrue(
                perGameManifest.BuildCanonicalString() ==
                "v1g|card-demo|tnt_portal|portal-global|android|prod|WEB_BUNDLE_ZIP|1.2.0|1.0.0|bb244e3c81a8f20f431131f71c6d6d5bfc25e825c2659fb42ec9325f6c8bb9fd|4096000",
                "Per-game v1g canonical string must match golden test vector");
            AssertTrue(
                perGameManifest.BuildCanonicalStringV2() ==
                "v2g|card-demo|tnt_portal|portal-global|android|prod|WEB_BUNDLE_ZIP|1.2.0|1.0.0|bb244e3c81a8f20f431131f71c6d6d5bfc25e825c2659fb42ec9325f6c8bb9fd|4096000|false||e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855|3",
                "Per-game v2g canonical string must match golden test vector");

            // Cross-game & app-level canonicals MUST differ from card-demo
            var otherGameManifest = OgsOtaManifest.FromDictionary(perGameManifest.ToDictionary());
            otherGameManifest.game_slug = "other-game";
            AssertTrue(
                otherGameManifest.BuildCanonicalStringV2() != perGameManifest.BuildCanonicalStringV2(),
                "Cross-game canonical v2g must not match card-demo");
            var appLevelManifest = OgsOtaManifest.FromDictionary(perGameManifest.ToDictionary());
            appLevelManifest.game_slug = "";
            AssertTrue(
                appLevelManifest.BuildCanonicalStringV2().StartsWith("v2|tnt_portal|", StringComparison.Ordinal),
                "App-level canonical v2 must remain byte-identical");

            // 2. Partner SSO (ogsdk.auth.LoginWithPartnerAsync) + Namespace #15 (ogsdk.lobby.*) via EditorMockBridge
            var opts = CreateOptions();
            opts.AppId = "portal-global";
            opts.GameSlug = "puzzle-quest";
            var bridge = new OgsEditorMockBridge();
            var client = new OgsClient(
                opts,
                new TestStoreSafeProfile(),
                bridge,
                new InMemoryOtaStateStore());

            var tokenPair = client.Auth.LoginWithPartnerAsync("acme-portal", new OgsPartnerLoginParams
            {
                token = "partner.jwt.token",
                display_name = "Portal Player"
            }).GetAwaiter().GetResult();
            AssertTrue(tokenPair.openid == "ogs_partner_acme-portal_001", "LoginWithPartnerAsync must return partner openid");
            AssertTrue(!string.IsNullOrEmpty(client.SecureStorage.GetSecret("ogs_access_token")), "LoginWithPartnerAsync must persist access token");

            var catalog = client.Lobby.GetCatalogAsync("WEB", "en").GetAwaiter().GetResult();
            AssertTrue(catalog.release_type == "MULTI_GAME_PORTAL" && catalog.games.Length == 1 && catalog.games[0].game_slug == "puzzle-quest",
                "Lobby.GetCatalogAsync must return localized catalog games");

            var spec = client.Lobby.GetLaunchSpecAsync("puzzle-quest", "WEB", "en").GetAwaiter().GetResult();
            AssertTrue(spec.game_slug == "puzzle-quest" && spec.endpoints.api_url == "https://game.example.net/api",
                "Lobby.GetLaunchSpecAsync must return endpoints and assets");

            var phases = new List<string>();
            var firstPrep = client.Lobby.PrepareGameAsync("puzzle-quest", onProgress: p => phases.Add(p.phase)).GetAwaiter().GetResult();
            AssertTrue(!firstPrep.from_cache && !firstPrep.maintenance && firstPrep.installed_version == "1.0.0",
                "First PrepareGameAsync must install game");
            AssertTrue(phases.Contains("manifest") && phases.Contains("ready"), "PrepareGameAsync must report progress phases");

            var installed = client.Lobby.GetInstalledGamesAsync().GetAwaiter().GetResult();
            AssertTrue(installed.Length == 1 && installed[0].game_slug == "puzzle-quest",
                "GetInstalledGamesAsync must list installed game");

            var cachedPrep = client.Lobby.PrepareGameAsync("puzzle-quest").GetAwaiter().GetResult();
            AssertTrue(cachedPrep.from_cache, "Second PrepareGameAsync must hit local cache");

            client.Lobby.ClearGameCacheAsync("puzzle-quest").GetAwaiter().GetResult();
            AssertTrue(client.Lobby.GetInstalledGamesAsync().GetAwaiter().GetResult().Length == 0,
                "ClearGameCacheAsync must evict cached game");

            // 3. STORE_SAFE policy enforcement on lobby bridge methods
            AssertTrue(OgsNativeBridgeSecurity.IsStoreSafeMethodAllowed("loginWithPartner"), "loginWithPartner must be STORE_SAFE allowed");
            AssertTrue(OgsNativeBridgeSecurity.IsStoreSafeMethodAllowed("lobbyGetCatalog"), "lobbyGetCatalog must be STORE_SAFE allowed");
            AssertTrue(OgsNativeBridgeSecurity.IsStoreSafeMethodAllowed("lobbyPrepareGame"), "lobbyPrepareGame must be STORE_SAFE allowed");
        }

        private sealed class CapturingLobbyBridge : IOgsNativeBridge, IOgsLobbyNativeBridge
        {
            private readonly MockNativeBridge _inner = new MockNativeBridge();
            public string LastPartnerPayload = "";
            public string LastLaunchSpecPayload = "";
            public string LastPreparePayload = "";
            public string NextPrepareResponseJson = "";

            public string InitializeJson(string requestJson) => _inner.InitializeJson(requestJson);
            public string LoginGuestJson(string requestJson) => _inner.LoginGuestJson(requestJson);
            public string LoginOidcJson(string requestJson) => _inner.LoginOidcJson(requestJson);
            public string RefreshTokenJson(string requestJson) => _inner.RefreshTokenJson(requestJson);
            public string FetchRuntimeConfigJson(string requestJson) => _inner.FetchRuntimeConfigJson(requestJson);
            public string FetchManifestJson(string requestJson) => _inner.FetchManifestJson(requestJson);
            public string UpsertRoleJson(string requestJson) => _inner.UpsertRoleJson(requestJson);
            public string GetCheckoutSheetJson(string requestJson) => _inner.GetCheckoutSheetJson(requestJson);
            public string VerifyIapJson(string requestJson) => _inner.VerifyIapJson(requestJson);
            public string CreateAdIntentJson(string requestJson) => _inner.CreateAdIntentJson(requestJson);
            public string CreateOrderJson(string requestJson) => _inner.CreateOrderJson(requestJson);
            public string PasskeyRegisterBeginJson(string requestJson) => _inner.PasskeyRegisterBeginJson(requestJson);
            public string PasskeyRegisterFinishJson(string requestJson) => _inner.PasskeyRegisterFinishJson(requestJson);
            public string PasskeyLoginBeginJson(string requestJson) => _inner.PasskeyLoginBeginJson(requestJson);
            public string PasskeyLoginFinishJson(string requestJson) => _inner.PasskeyLoginFinishJson(requestJson);
            public string InvokeProfileMethodJson(string requestJson) => _inner.InvokeProfileMethodJson(requestJson);
            public string OtaCheckForUpdateJson(string requestJson) => _inner.OtaCheckForUpdateJson(requestJson);
            public string OtaDownloadUpdateJson(string requestJson) => _inner.OtaDownloadUpdateJson(requestJson);
            public string OtaApplyUpdateJson(string requestJson) => _inner.OtaApplyUpdateJson(requestJson);
            public string OtaMarkReadyJson(string requestJson) => _inner.OtaMarkReadyJson(requestJson);
            public string OtaSetApplyBlockedJson(string requestJson) => _inner.OtaSetApplyBlockedJson(requestJson);
            public string OtaReportTelemetryJson(string requestJson) => _inner.OtaReportTelemetryJson(requestJson);

            public string LoginWithPartnerJson(string requestJson)
            {
                LastPartnerPayload = requestJson;
                return "{\"ok\":true,\"data\":{\"access_token\":\"at_p1\",\"refresh_token\":\"rt_p1_1234567890123456\",\"token_type\":\"Bearer\",\"expires_in\":900,\"openid\":\"ogs_unity_rollout_openid\"}}";
            }

            public string LobbyGetCatalogJson(string requestJson) => "{\"ok\":true,\"data\":{\"games\":[]}}";

            public string LobbyGetLaunchSpecJson(string requestJson)
            {
                LastLaunchSpecPayload = requestJson;
                // Simulate WebGL camelCase wrapper containing nested snake_case `raw`!
                return "{\"ok\":true,\"data\":{\"gameSlug\":\"card-demo\",\"assets\":{\"cdnBaseUrl\":\"https://cdn.wgl.test\",\"raw\":{\"cdn_base_url\":\"https://cdn.wgl.test\",\"custom_asset\":\"snake_val\"}},\"endpoints\":{\"apiUrl\":\"https://api.wgl.test\",\"raw\":{\"api_url\":\"https://api.wgl.test\",\"custom_ep\":\"https://custom.wgl.test\"}}}}";
            }

            public string LobbyPrepareGameJson(string requestJson)
            {
                LastPreparePayload = requestJson;
                return string.IsNullOrEmpty(NextPrepareResponseJson)
                    ? "{\"ok\":true,\"data\":{\"gameSlug\":\"card-demo\",\"launchSpec\":{\"gameSlug\":\"card-demo\"},\"assets\":{\"cdnBaseUrl\":\"https://cdn.wgl.test\",\"raw\":{\"cdn_base_url\":\"https://cdn.wgl.test\",\"custom_asset\":\"snake_val\"}},\"endpoints\":{\"apiUrl\":\"https://api.wgl.test\",\"raw\":{\"api_url\":\"https://api.wgl.test\",\"custom_ep\":\"https://custom.wgl.test\"}},\"localBundlePath\":\"\",\"installed\":false,\"fromCache\":false,\"maintenance\":false,\"forceStoreUpdate\":true,\"storeUrl\":\"https://apps.apple.com/app/id777888999\"}}"
                    : NextPrepareResponseJson;
            }

            public string LobbyGetInstalledGamesJson(string requestJson) => "{\"ok\":true,\"data\":{\"games\":[]}}";
            public string LobbyClearGameCacheJson(string requestJson) => "{\"ok\":true,\"data\":{\"cleared\":true}}";
        }

        public static void TestWave9BV201ForceStoreUpdateRolloutQueryAndWebGlRawSnakeCaseParity()
        {
            var opts = CreateOptions();
            opts.AppId = "portal-global";
            opts.DeviceId = "dev_unity_d3";
            var cap = new CapturingLobbyBridge();
            var client = new OgsClient(opts, new TestStoreSafeProfile(), cap, new InMemoryOtaStateStore());

            // Login with partner so CurrentOpenId is populated for staged rollout queries
            var pair = client.Auth.LoginWithPartnerAsync("acme-portal", new OgsPartnerLoginParams
            {
                token = "tok_1",
                captcha_provider = "altcha",
                captcha_token = "cap_tok",
                device_proof = "proof_1"
            }).GetAwaiter().GetResult();
            AssertTrue(pair.openid == "ogs_unity_rollout_openid", "LoginWithPartnerAsync must set CurrentOpenId");
            AssertTrue(cap.LastPartnerPayload.Contains("\"captcha_token\":\"cap_tok\""), "Partner payload must include snake_case captcha_token");
            AssertTrue(cap.LastPartnerPayload.Contains("\"device_proof\":\"proof_1\""), "Partner payload must include snake_case device_proof");
            AssertTrue(cap.LastPartnerPayload.Contains("\"device_id\":\"dev_unity_d3\""), "Partner payload must include snake_case device_id");

            // Sev-2 #5 + Sev-3 #10: GetLaunchSpecAsync sends device_id & openid AND unwraps WebGL nested `raw` snake_case!
            var spec = client.Lobby.GetLaunchSpecAsync("card-demo").GetAwaiter().GetResult();
            AssertTrue(cap.LastLaunchSpecPayload.Contains("\"device_id\":\"dev_unity_d3\""), "GetLaunchSpecAsync must send device_id");
            AssertTrue(cap.LastLaunchSpecPayload.Contains("\"openid\":\"ogs_unity_rollout_openid\""), "GetLaunchSpecAsync must send openid");
            AssertTrue(spec.endpoints.api_url == "https://api.wgl.test", "Typed api_url must match");
            AssertTrue((string)spec.endpoints.raw["api_url"] == "https://api.wgl.test", "endpoints.raw must preserve snake_case api_url on WebGL");
            AssertTrue((string)spec.endpoints.raw["custom_ep"] == "https://custom.wgl.test", "endpoints.raw must preserve custom keys on WebGL");
            AssertTrue((string)spec.assets.raw["cdn_base_url"] == "https://cdn.wgl.test", "assets.raw must preserve snake_case cdn_base_url on WebGL");
            AssertTrue((string)spec.assets.raw["custom_asset"] == "snake_val", "assets.raw must preserve custom keys on WebGL");

            // Sev-2 #4 + #5: PrepareGameAsync sends device_id & openid AND parses forceStoreUpdate + storeUrl cleanly!
            var prep = client.Lobby.PrepareGameAsync("card-demo").GetAwaiter().GetResult();
            AssertTrue(cap.LastPreparePayload.Contains("\"device_id\":\"dev_unity_d3\""), "PrepareGameAsync must send device_id");
            AssertTrue(cap.LastPreparePayload.Contains("\"openid\":\"ogs_unity_rollout_openid\""), "PrepareGameAsync must send openid");
            AssertTrue(prep.force_store_update, "PrepareGameAsync must surface force_store_update=true");
            AssertTrue(prep.store_url == "https://apps.apple.com/app/id777888999", "PrepareGameAsync must surface verified store_url");
            AssertTrue(!prep.installed && !prep.from_cache && prep.local_bundle_path == "", "force_store_update must set installed=false, from_cache=false, local_bundle_path empty");
            AssertTrue((string)prep.endpoints.raw["api_url"] == "https://api.wgl.test", "PreparedGameContext endpoints.raw must unwrap snake_case");
        }

        private static void TestWave10B2V210AssetsNamespaceAndSha256Guard()
        {
            var bridge = new OgsEditorMockBridge();
            var opts = new OgsInitOptions
            {
                BaseUrl = "https://api.ogs.example.com",
                TenantId = "studio-a",
                AppId = "app-alpha",
                AppKey = "ogs_live_unity_store_safe_1234",
                Version = "2.1.0",
                Locale = "en"
            };
            var client = new OgsClient(opts, new TestStoreSafeProfile(), bridge);

            AssertTrue(OgsNativeBridgeSecurity.IsStoreSafeMethodAllowed("assetsList"), "assetsList must be STORE_SAFE allowed");
            AssertTrue(OgsNativeBridgeSecurity.IsStoreSafeMethodAllowed("assetsResolve"), "assetsResolve must be STORE_SAFE allowed");
            AssertTrue(OgsNativeBridgeSecurity.IsStoreSafeMethodAllowed("assetsDownload"), "assetsDownload must be STORE_SAFE allowed");

            var list = client.Assets.ListAssetsAsync(kind: "ART", limit: 10).GetAwaiter().GetResult();
            AssertTrue(list.items.Count == 1, "ListAssetsAsync must return demo asset");
            AssertTrue(list.items[0].assetId == "ast_editor_demo", "Expected ast_editor_demo");
            AssertTrue(list.items[0].metadata.ContainsKey("locale") && (string)list.items[0].metadata["locale"] == "en", "ListAssetsAsync must preserve metadata");

            var access = client.Assets.ResolveAssetAsync("ast_editor_demo").GetAwaiter().GetResult();
            AssertTrue(access.fallbackCdnUrls.Count == 1, "ResolveAssetAsync must include fallback CDN URLs");
            AssertTrue(access.metadata.ContainsKey("width") && Convert.ToInt64(access.metadata["width"]) == 1024L, "ResolveAssetAsync must preserve metadata");

            // Sev-3 #13: onProgress callback invoked on verified DownloadAssetAsync
            OgsCdnAssetDownloadProgress capturedProg = null;
            var dl = client.Assets.DownloadAssetAsync("ast_editor_demo", onProgress: p => capturedProg = p).GetAwaiter().GetResult();
            AssertTrue(dl.bytes.Length > 0, "DownloadAssetAsync must return verified bytes");
            AssertTrue(dl.sha256 == OgsAssetsNamespace.ComputeSha256Hex(dl.bytes), "SHA-256 digest must match downloaded bytes");
            AssertTrue(capturedProg != null && capturedProg.percent == 100 && capturedProg.loadedBytes == dl.bytes.Length, "DownloadAssetAsync must invoke onProgress callback");

            // Sev-2 #6: Golden vector JSON round-trip with metadata (matching contracts/test-vectors/cdn-asset-access.json)
            const string goldenJson = "{\"asset_id\":\"ast_golden_cover_01\",\"asset_kind\":\"COVER\",\"visibility\":\"PUBLIC_CACHEABLE\",\"sha256\":\"e03f38e82737842c95a2b10c184c729413577eb826891efebb39a97148d1c909\",\"size_bytes\":27,\"mime_type\":\"image/webp\",\"original_filename\":\"hero-cover.webp\",\"metadata\":{\"animated\":true,\"height\":512,\"locale\":\"en\",\"tag\":\"season-1\",\"width\":1024},\"cdn_url\":\"https://cdn.your-domain.com/public/a/studio-demo/app-demo/cover/e0/e03f38e82737842c95a2b10c184c729413577eb826891efebb39a97148d1c909-hero-cover.webp\",\"fallback_cdn_urls\":[\"https://cdn-fb.your-domain.com/public/a/studio-demo/app-demo/cover/e0/e03f38e82737842c95a2b10c184c729413577eb826891efebb39a97148d1c909-hero-cover.webp\"],\"cache_control\":\"public, max-age=31536000, immutable\",\"created_at\":\"2026-12-26T12:00:00Z\"}";
            var goldenDict = OgsMiniJson.DeserializeObject(goldenJson);
            var goldenAccess = OgsCdnAssetAccess.FromDictionary(goldenDict);
            AssertTrue((string)goldenAccess.metadata["locale"] == "en" && Convert.ToInt64(goldenAccess.metadata["width"]) == 1024L && (bool)goldenAccess.metadata["animated"], "Golden OgsCdnAssetAccess metadata must survive");
            var goldenSummary = OgsCdnAssetSummary.FromDictionary(goldenDict);
            AssertTrue((string)goldenSummary.metadata["tag"] == "season-1" && Convert.ToInt64(goldenSummary.metadata["height"]) == 512L, "Golden OgsCdnAssetSummary metadata must survive");

            // Sev-3 #14: Fail closed when expected SHA-256 is empty!
            var emptyShaBridge = new EmptyShaAssetsBridge();
            var emptyShaClient = new OgsClient(opts, new TestStoreSafeProfile(), emptyShaBridge);
            bool threwEmptySha = false;
            try
            {
                emptyShaClient.Assets.DownloadAssetAsync("ast_empty_sha").GetAwaiter().GetResult();
            }
            catch (OgsException ex)
            {
                threwEmptySha = ex.Code == "CDN_INVALID_MANIFEST";
            }
            AssertTrue(threwEmptySha, "DownloadAssetAsync MUST fail closed with CDN_INVALID_MANIFEST when sha256 is empty");
        }

        private sealed class EmptyShaAssetsBridge : IOgsNativeBridge, IOgsAssetsNativeBridge
        {
            private readonly OgsEditorMockBridge _inner = new OgsEditorMockBridge();
            public string InitializeJson(string r) => _inner.InitializeJson(r);
            public string LoginGuestJson(string r) => _inner.LoginGuestJson(r);
            public string LoginOidcJson(string r) => _inner.LoginOidcJson(r);
            public string RefreshTokenJson(string r) => _inner.RefreshTokenJson(r);
            public string FetchRuntimeConfigJson(string r) => _inner.FetchRuntimeConfigJson(r);
            public string FetchManifestJson(string r) => _inner.FetchManifestJson(r);
            public string UpsertRoleJson(string r) => _inner.UpsertRoleJson(r);
            public string GetCheckoutSheetJson(string r) => _inner.GetCheckoutSheetJson(r);
            public string VerifyIapJson(string r) => _inner.VerifyIapJson(r);
            public string CreateAdIntentJson(string r) => _inner.CreateAdIntentJson(r);
            public string CreateOrderJson(string r) => _inner.CreateOrderJson(r);
            public string PasskeyRegisterBeginJson(string r) => _inner.PasskeyRegisterBeginJson(r);
            public string PasskeyRegisterFinishJson(string r) => _inner.PasskeyRegisterFinishJson(r);
            public string PasskeyLoginBeginJson(string r) => _inner.PasskeyLoginBeginJson(r);
            public string PasskeyLoginFinishJson(string r) => _inner.PasskeyLoginFinishJson(r);
            public string InvokeProfileMethodJson(string r) => _inner.InvokeProfileMethodJson(r);
            public string OtaCheckForUpdateJson(string r) => _inner.OtaCheckForUpdateJson(r);
            public string OtaDownloadUpdateJson(string r) => _inner.OtaDownloadUpdateJson(r);
            public string OtaApplyUpdateJson(string r) => _inner.OtaApplyUpdateJson(r);
            public string OtaMarkReadyJson(string r) => _inner.OtaMarkReadyJson(r);
            public string OtaSetApplyBlockedJson(string r) => _inner.OtaSetApplyBlockedJson(r);
            public string OtaReportTelemetryJson(string r) => _inner.OtaReportTelemetryJson(r);
            public string AssetsListJson(string r) => _inner.AssetsListJson(r);
            public string AssetsResolveJson(string r) => _inner.AssetsResolveJson(r);
            public string AssetsDownloadJson(string r) => "{\"ok\":true,\"data\":{\"asset_id\":\"ast_empty_sha\",\"sha256\":\"\",\"size_bytes\":4,\"mime_type\":\"application/octet-stream\",\"bytes_b64\":\"dGVzdA==\",\"resolved_url\":\"https://cdn.example.com/a\",\"attempts\":1}}";
        }

        public static int RunAll()
        {
            var suites = new (string Name, Action Fn)[]
            {
                ("Finding #1: Auto Crash-Surviving 2-Boot Watchdog, Main-Thread Dispatch & Tick", TestFinding1AutoBootCrashRecoveryAndMainThreadDispatch),
                ("Round 3 Findings #3/#4/#8/#11: Main-Thread PlayerPrefs Guard, Android JNI Attach/Detach, Rollback Cleanup & Restart LastPointerVersion", TestRound3MainThreadPlayerPrefsAndAsyncContinuationAndRestartPointer),
                ("Round 3 Findings #2/#8: WebGL Single-Threaded SyncContext Zero-Deadlock OTA Lifecycle", TestRound3WebGlSingleThreadedSyncContextNoDeadlock),
                ("Finding #6: ApplyAddressablesUpdate Rejects Unsigned/Unverified Prod Manifest", TestFinding6ApplyAddressablesRejectsUnsignedOrUnverifiedProdManifest),
                ("Finding #8: Scoped pointer_version Across Channel & Bundle Types", TestFinding8ScopedPointerVersionsAcrossBundleTypes),
                ("Findings #11/#12/#15/#16: Off-Thread Native Bridge + Main-Thread Continuation, MarkReady=false, AllowInsecureLocalhost, SemVer & itunes.apple.com", TestFindings11_12_15_16AsyncMarkReadyLocalhostSemverAndItunes),
                ("Wave 7B: All 14 Ergonomic Namespaces & 409 OgsSaveConflictException on EditorMockBridge", TestWave7BAll14NamespacesWithEditorMockBridge),
                ("Wave 7B Fix R1: Track/FlushAsync Ordering, >2^53 Saves, EditorMockBridge CAS & Mail settlement_state", TestWave7BFixRound1TrackFlushOrderingEditorMockCasAndMailSettlementState),
                ("Wave 8B: Analytics NUL Guard Rejects Before Enqueueing", TestWave8BAnalyticsNulGuardRejectsBeforeEnqueueing),
                ("Wave 9B: Namespace #15 Lobby, Partner SSO & Per-Game OTA v2g Canonical Parity", TestWave9BLobbyNamespacePartnerSsoAndPerGameOtaCanonical),
                ("Wave 9B v2.0.1: Force Store Update, Staged Rollout device_id/openid & WebGL raw Snake_Case Parity", TestWave9BV201ForceStoreUpdateRolloutQueryAndWebGlRawSnakeCaseParity),
                ("Wave 10B-2 v2.1.0: Namespace #16 Assets Multi-CDN, STORE_SAFE Bridge Allowlist & SHA-256 Guard", TestWave10B2V210AssetsNamespaceAndSha256Guard)
            };

            int passed = 0;
            foreach (var s in suites)
            {
                s.Fn();
                passed++;
                Console.WriteLine($"PASS [{passed}/{suites.Length}]: {s.Name}");
            }
            Console.WriteLine($"ALL {passed}/{suites.Length} OGSDK UNITY HARDENING TESTS PASSED.");
            return 0;
        }
    }
}

#if OGS_STANDALONE_CSHARP_TESTS
public static class OgsUnityHardeningTestEntrypoint
{
    public static int Main() => OgsStudio.Sdk.Tests.OgsUnityHardeningTests.RunAll();
}
#endif
