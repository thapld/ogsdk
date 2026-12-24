using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using UnityEngine;

namespace OgsStudio.Sdk
{
    public enum OgsOtaWatchdogState
    {
        Idle,
        AwaitingReady,
        Ready,
        RolledBack
    }

    public sealed class OgsOtaRollbackEvent
    {
        public string FromVersion { get; }
        public string ToVersion { get; }
        public string ReleaseId { get; }
        public string Reason { get; }
        public long ElapsedMs { get; }
        public int BootAttempts { get; }

        public OgsOtaRollbackEvent(
            string fromVersion,
            string toVersion,
            string releaseId,
            string reason,
            long elapsedMs,
            int bootAttempts)
        {
            FromVersion = fromVersion ?? "";
            ToVersion = toVersion ?? "";
            ReleaseId = releaseId ?? "";
            Reason = reason ?? "";
            ElapsedMs = elapsedMs < 0 ? 0 : elapsedMs;
            BootAttempts = bootAttempts < 0 ? 0 : bootAttempts;
        }
    }

    public sealed class OgsOtaReadyResult
    {
        public bool Confirmed { get; }
        public string ConfirmedVersion { get; }
        public long ElapsedMs { get; }

        public OgsOtaReadyResult(bool confirmed, string confirmedVersion, long elapsedMs)
        {
            Confirmed = confirmed;
            ConfirmedVersion = confirmedVersion ?? "";
            ElapsedMs = elapsedMs < 0 ? 0 : elapsedMs;
        }
    }

    /// <summary>
    /// Persistent key-value state store for OTA pending boot markers and pointer versions.
    /// Defaults to PlayerPrefsOtaStateStore in Unity runtime; injectable for deterministic unit tests.
    /// </summary>
    public interface IOtaStateStore
    {
        string Get(string key);
        void Set(string key, string value);
        void Remove(string key);
    }

    /// <summary>
    /// Default persistent Unity PlayerPrefs-backed OTA state store.
    /// </summary>
    public sealed class PlayerPrefsOtaStateStore : IOtaStateStore
    {
        public string Get(string key)
        {
            if (string.IsNullOrEmpty(key) || !PlayerPrefs.HasKey(key))
            {
                return null;
            }
            return PlayerPrefs.GetString(key, null);
        }

        public void Set(string key, string value)
        {
            if (string.IsNullOrEmpty(key)) return;
            PlayerPrefs.SetString(key, value ?? "");
            PlayerPrefs.Save();
        }

        public void Remove(string key)
        {
            if (string.IsNullOrEmpty(key)) return;
            PlayerPrefs.DeleteKey(key);
            PlayerPrefs.Save();
        }
    }

    /// <summary>
    /// Thread-safe in-memory OTA state store for deterministic tests and headless environments.
    /// </summary>
    public sealed class InMemoryOtaStateStore : IOtaStateStore
    {
        private readonly ConcurrentDictionary<string, string> _values =
            new ConcurrentDictionary<string, string>(StringComparer.Ordinal);

        public string Get(string key)
        {
            if (string.IsNullOrEmpty(key)) return null;
            return _values.TryGetValue(key, out string val) ? val : null;
        }

        public void Set(string key, string value)
        {
            if (string.IsNullOrEmpty(key)) return;
            _values[key] = value ?? "";
        }

        public void Remove(string key)
        {
            if (string.IsNullOrEmpty(key)) return;
            _values.TryRemove(key, out _);
        }
    }

    public interface IOtaWatchdogClock
    {
        long NowUtcMs();
    }

    public sealed class SystemOtaWatchdogClock : IOtaWatchdogClock
    {
        public long NowUtcMs() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    public interface IOtaWatchdogTimer
    {
        IDisposable Schedule(int delayMs, Action callback);
    }

    public sealed class ThreadPoolOtaWatchdogTimer : IOtaWatchdogTimer
    {
        public IDisposable Schedule(int delayMs, Action callback)
        {
#if UNITY_WEBGL && !UNITY_EDITOR
            // Single-threaded WebGL WASM does not support System.Threading.Timer threads;
            // callers drive expiration via OgsOtaWatchdog.Tick() from Unity Update/coroutine.
            return NoOpDisposable.Instance;
#else
            int safeDelay = delayMs < 1 ? 1 : delayMs;
            return new Timer(_ => callback(), null, safeDelay, Timeout.Infinite);
#endif
        }

        private sealed class NoOpDisposable : IDisposable
        {
            public static readonly NoOpDisposable Instance = new NoOpDisposable();
            public void Dispose() { }
        }
    }

    /// <summary>
    /// 10s Auto-Rollback Watchdog guarding newly applied OTA updates until MarkReady() succeeds.
    /// - Persists a pending boot marker BEFORE ApplyUpdate runs.
    /// - Recovers from cold-start crashes via CheckBootCrashRecovery() tracking bootAttempts
    ///   (default maxBootAttempts = 2: boot 1 increments 0 -> 1 and re-arms timer; boot 2 rolls back).
    /// - Dispatches rollback callbacks on the Unity main thread via SynchronizationContext or an explicit
    ///   mainThreadDispatcher (never invoking Unity PlayerPrefs/Addressables directly on a ThreadPool thread),
    ///   and supports Tick(nowMs) for WebGL / coroutine-driven updates.
    /// - Guarantees MarkReady() returns false after rollback has already triggered.
    /// </summary>
    public sealed class OgsOtaWatchdog : IDisposable
    {
        public const int DefaultTimeoutMs = 10000;
        public const int DefaultMaxBootAttempts = 2;
        public const string DefaultStorageKey = "ogs_ota_pending_boot_v1";

        private readonly object _lock = new object();
        private readonly IOtaStateStore _stateStore;
        private readonly string _storageKey;
        private readonly IOtaWatchdogClock _clock;
        private readonly IOtaWatchdogTimer _timer;
        private readonly int _maxBootAttempts;
        private readonly Action<Action> _mainThreadDispatcher;
        private readonly Action<Exception> _onRollbackError;

        private OgsOtaWatchdogState _state = OgsOtaWatchdogState.Idle;
        private string _lastKnownGoodVersion;
        private string _activeVersion;
        private string _pendingVersion;
        private string _pendingReleaseId;
        private long _armedAtMs;
        private int _bootAttempts;
        private IDisposable _timerHandle;
        private Action<OgsOtaRollbackEvent> _activeRollbackHandler;

        public int TimeoutMs { get; }
        public int MaxBootAttempts => _maxBootAttempts;

        public OgsOtaWatchdogState State
        {
            get { lock (_lock) return _state; }
        }

        public string LastKnownGoodVersion
        {
            get { lock (_lock) return _lastKnownGoodVersion; }
        }

        public string ActiveVersion
        {
            get { lock (_lock) return _activeVersion; }
        }

        public int BootAttempts
        {
            get { lock (_lock) return _bootAttempts; }
        }

        public OgsOtaWatchdog(
            int timeoutMs = DefaultTimeoutMs,
            string initialVersion = "0.0.0",
            IOtaStateStore stateStore = null,
            string storageKey = DefaultStorageKey,
            IOtaWatchdogClock clock = null,
            IOtaWatchdogTimer timer = null,
            int maxBootAttempts = DefaultMaxBootAttempts,
            Action<Action> mainThreadDispatcher = null,
            Action<Exception> onRollbackError = null)
        {
            TimeoutMs = timeoutMs > 0 ? timeoutMs : DefaultTimeoutMs;
            _lastKnownGoodVersion = string.IsNullOrEmpty(initialVersion) ? "0.0.0" : initialVersion;
            _activeVersion = _lastKnownGoodVersion;
            _stateStore = stateStore ?? new PlayerPrefsOtaStateStore();
            _storageKey = string.IsNullOrEmpty(storageKey) ? DefaultStorageKey : storageKey;
            _clock = clock ?? new SystemOtaWatchdogClock();
            _timer = timer ?? new ThreadPoolOtaWatchdogTimer();
            _maxBootAttempts = maxBootAttempts < 1 ? 1 : maxBootAttempts;
            _onRollbackError = onRollbackError;
            if (mainThreadDispatcher != null)
            {
                _mainThreadDispatcher = mainThreadDispatcher;
            }
            else
            {
                SynchronizationContext capturedCtx = SynchronizationContext.Current;
                if (capturedCtx != null)
                {
                    _mainThreadDispatcher = action => capturedCtx.Post(_ => action(), null);
                }
                else
                {
                    // Headless C# unit test fallback when no Unity SynchronizationContext is active.
                    _mainThreadDispatcher = action => action();
                }
            }
        }

        /// <summary>
        /// Inspects persisted pending boot marker on SDK initialization.
        /// Default maxBootAttempts = 2:
        /// - Boot 1 (0 -> 1): persists boot_attempts=1, enters AwaitingReady, and re-arms the 10s timer.
        /// - Boot 2 (1 -> 2 >= maxBootAttempts): rolls back immediately to last_known_good_version.
        /// </summary>
        public OgsOtaRollbackEvent CheckBootCrashRecovery(Action<OgsOtaRollbackEvent> onRollback)
        {
            string raw;
            try
            {
                raw = _stateStore.Get(_storageKey);
            }
            catch (Exception ex)
            {
                ReportRollbackError(ex);
                return null;
            }
            if (string.IsNullOrWhiteSpace(raw))
            {
                return null;
            }

            OgsOtaRollbackEvent rollbackEvent = null;
            lock (_lock)
            {
                Dictionary<string, object> marker;
                try
                {
                    marker = OgsMiniJson.DeserializeObject(raw);
                }
                catch
                {
                    SafeRemoveMarker();
                    return null;
                }

                string pendingVer = OgsJsonHelpers.GetString(marker, "pending_version", "");
                string stableVer = OgsJsonHelpers.GetString(marker, "last_known_good_version", _lastKnownGoodVersion);
                string releaseId = OgsJsonHelpers.GetString(marker, "release_id", "");
                long nowMs = _clock.NowUtcMs();
                long startedAt = OgsJsonHelpers.GetLong(marker, "started_at_ms", nowMs);
                int attempts = OgsJsonHelpers.GetInt(marker, "boot_attempts", 0) + 1;
                _bootAttempts = attempts;

                if (string.IsNullOrEmpty(pendingVer))
                {
                    SafeRemoveMarker();
                    return null;
                }

                if (attempts < _maxBootAttempts)
                {
                    // Boot 1 of newly applied bundle: persist incremented attempt count and re-arm 10s timer.
                    CancelTimerLocked();
                    _lastKnownGoodVersion = stableVer;
                    _activeVersion = pendingVer;
                    _pendingVersion = pendingVer;
                    _pendingReleaseId = releaseId;
                    _armedAtMs = nowMs;
                    _state = OgsOtaWatchdogState.AwaitingReady;
                    _activeRollbackHandler = onRollback;
                    PersistMarkerLocked(pendingVer, stableVer, releaseId, startedAt, attempts);
                    _timerHandle = _timer.Schedule(TimeoutMs, () =>
                    {
                        DispatchToMainThread(() => TriggerRollback("watchdog_timeout_mark_ready_missing"));
                    });
                    return null;
                }

                long elapsed = Math.Max(0L, nowMs - startedAt);
                _lastKnownGoodVersion = stableVer;
                _activeVersion = stableVer;
                _pendingVersion = null;
                _pendingReleaseId = null;
                _activeRollbackHandler = null;
                _state = OgsOtaWatchdogState.RolledBack;
                CancelTimerLocked();
                SafeRemoveMarker();

                rollbackEvent = new OgsOtaRollbackEvent(
                    fromVersion: pendingVer,
                    toVersion: stableVer,
                    releaseId: releaseId,
                    reason: "boot_crash_unconfirmed",
                    elapsedMs: elapsed,
                    bootAttempts: attempts);
            }

            InvokeRollbackSafely(onRollback, rollbackEvent);
            return rollbackEvent;
        }

        /// <summary>
        /// Coroutine / Update-loop friendly watchdog check (essential on WebGL where background timers do not run).
        /// Triggers rollback on the caller's (main) thread once (nowMs - armedAtMs) >= TimeoutMs.
        /// </summary>
        public OgsOtaRollbackEvent Tick() => Tick(_clock.NowUtcMs());

        public OgsOtaRollbackEvent Tick(long nowMs)
        {
            bool expired;
            lock (_lock)
            {
                expired = _state == OgsOtaWatchdogState.AwaitingReady
                    && _armedAtMs > 0
                    && (nowMs - _armedAtMs) >= TimeoutMs;
            }
            if (!expired)
            {
                return null;
            }
            return TriggerRollback("watchdog_timeout_mark_ready_missing");
        }

        /// <summary>
        /// Persists the pending boot marker BEFORE ApplyUpdate starts and arms the 10s rollback timer.
        /// </summary>
        public void Arm(
            string newPendingVersion,
            Action<OgsOtaRollbackEvent> onRollback,
            string releaseId = "")
        {
            if (string.IsNullOrEmpty(newPendingVersion))
            {
                throw new OgsValidationException("Pending OTA version is required to arm watchdog.");
            }

            lock (_lock)
            {
                CancelTimerLocked();
                long nowMs = _clock.NowUtcMs();
                _pendingVersion = newPendingVersion;
                _pendingReleaseId = releaseId ?? "";
                _activeVersion = newPendingVersion;
                _armedAtMs = nowMs;
                _bootAttempts = 0;
                _state = OgsOtaWatchdogState.AwaitingReady;
                _activeRollbackHandler = onRollback;

                // Persist marker BEFORE apply executes so an immediate crash rolls back on next init.
                PersistMarkerLocked(newPendingVersion, _lastKnownGoodVersion, _pendingReleaseId, nowMs, 0);

                _timerHandle = _timer.Schedule(TimeoutMs, () =>
                {
                    DispatchToMainThread(() => TriggerRollback("watchdog_timeout_mark_ready_missing"));
                });
            }
        }

        /// <summary>
        /// Immediately performs a real rollback to lastKnownGoodVersion when apply fails or watchdog times out.
        /// Returns the rollback event if a transition from AwaitingReady occurred, otherwise null.
        /// </summary>
        public OgsOtaRollbackEvent TriggerRollback(string reason)
        {
            OgsOtaRollbackEvent rollbackEvent = null;
            Action<OgsOtaRollbackEvent> handler = null;

            lock (_lock)
            {
                if (_state != OgsOtaWatchdogState.AwaitingReady)
                {
                    return null;
                }

                long elapsed = _armedAtMs > 0 ? Math.Max(0L, _clock.NowUtcMs() - _armedAtMs) : 0L;
                string failedVersion = _pendingVersion ?? _activeVersion;
                string failedReleaseId = _pendingReleaseId ?? "";

                _activeVersion = _lastKnownGoodVersion;
                _pendingVersion = null;
                _pendingReleaseId = null;
                _state = OgsOtaWatchdogState.RolledBack;
                handler = _activeRollbackHandler;
                _activeRollbackHandler = null;
                CancelTimerLocked();
                SafeRemoveMarker();

                rollbackEvent = new OgsOtaRollbackEvent(
                    fromVersion: failedVersion,
                    toVersion: _lastKnownGoodVersion,
                    releaseId: failedReleaseId,
                    reason: string.IsNullOrEmpty(reason) ? "rollback_triggered" : reason,
                    elapsedMs: elapsed,
                    bootAttempts: _bootAttempts);
            }

            InvokeRollbackSafely(handler, rollbackEvent);
            return rollbackEvent;
        }

        /// <summary>
        /// Confirms the newly activated OTA version. Returns false if the watchdog has ALREADY rolled back.
        /// </summary>
        public bool MarkReady()
        {
            return TryMarkReady(out _);
        }

        public bool TryMarkReady(out OgsOtaReadyResult result)
        {
            lock (_lock)
            {
                long elapsed = _armedAtMs > 0 ? Math.Max(0L, _clock.NowUtcMs() - _armedAtMs) : 0L;
                if (_state == OgsOtaWatchdogState.RolledBack)
                {
                    // Once rolled back, late MarkReady() MUST fail closed and never promote failed version.
                    result = new OgsOtaReadyResult(false, _activeVersion, elapsed);
                    return false;
                }

                CancelTimerLocked();
                _activeRollbackHandler = null;
                if (!string.IsNullOrEmpty(_pendingVersion))
                {
                    _lastKnownGoodVersion = _pendingVersion;
                    _activeVersion = _pendingVersion;
                    _pendingVersion = null;
                    _pendingReleaseId = null;
                }
                _bootAttempts = 0;
                _state = OgsOtaWatchdogState.Ready;
                SafeRemoveMarker();

                result = new OgsOtaReadyResult(true, _activeVersion, elapsed);
                return true;
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                CancelTimerLocked();
                _activeRollbackHandler = null;
            }
        }

        private void PersistMarkerLocked(
            string pendingVersion,
            string lastKnownGoodVersion,
            string releaseId,
            long startedAtMs,
            int bootAttempts)
        {
            var marker = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["pending_version"] = pendingVersion,
                ["last_known_good_version"] = lastKnownGoodVersion,
                ["release_id"] = releaseId ?? "",
                ["started_at_ms"] = startedAtMs,
                ["boot_attempts"] = bootAttempts
            };
            _stateStore.Set(_storageKey, OgsMiniJson.Serialize(marker));
        }

        private void SafeRemoveMarker()
        {
            try
            {
                _stateStore.Remove(_storageKey);
            }
            catch
            {
                // Best-effort cleanup of persistent marker.
            }
        }

        private void CancelTimerLocked()
        {
            if (_timerHandle != null)
            {
                try
                {
                    _timerHandle.Dispose();
                }
                catch
                {
                    // Ignore timer disposal race.
                }
                _timerHandle = null;
            }
        }

        private void DispatchToMainThread(Action action)
        {
            if (action == null) return;
            try
            {
                _mainThreadDispatcher(action);
            }
            catch (Exception ex)
            {
                ReportRollbackError(ex);
            }
        }

        private void InvokeRollbackSafely(Action<OgsOtaRollbackEvent> handler, OgsOtaRollbackEvent evt)
        {
            if (handler == null || evt == null) return;
            try
            {
                handler(evt);
            }
            catch (Exception ex)
            {
                ReportRollbackError(ex);
            }
        }

        private void ReportRollbackError(Exception ex)
        {
            if (ex == null) return;
            try
            {
                Debug.LogError($"[OGSDK] OTA watchdog rollback error: {ex}");
            }
            catch
            {
                // Ignore if UnityEngine.Debug is unavailable in stripped headless runtime.
            }
            try
            {
                _onRollbackError?.Invoke(ex);
            }
            catch
            {
                // Never crash caller on error observer failure.
            }
        }
    }
}
