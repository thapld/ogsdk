using System;
using System.Collections.Generic;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Host-injected third-party rewarded-ads mediation adapter interface (AdMob, AppLovin MAX,
    /// ironSource, Unity Ads). OGSDK bundles zero third-party ad network binaries.
    /// </summary>
    public interface IOgsRewardedAdAdapter
    {
        /// <summary>Canonical network identifier: ADMOB, APPLOVIN_MAX, IRONSOURCE, or UNITY_ADS.</summary>
        string NetworkName { get; }

        /// <summary>Returns true when an ad unit is preloaded and ready to present.</summary>
        bool IsReady(string placementId);

        /// <summary>
        /// Presents a rewarded ad with OGS anti-fraud SSV customData (carrying intent_id / scope).
        /// </summary>
        void ShowRewardedAd(
            string placementId,
            string ssvCustomData,
            Action<OgsRewardedAdOutcome> onCompleted,
            Action<string> onFailed);
    }

    public sealed class OgsRewardedAdOutcome
    {
        public string Network { get; }
        public string PlacementId { get; }
        public string IntentId { get; }
        public bool RewardEarned { get; }

        public OgsRewardedAdOutcome(string network, string placementId, string intentId, bool rewardEarned)
        {
            Network = network ?? "";
            PlacementId = placementId ?? "";
            IntentId = intentId ?? "";
            RewardEarned = rewardEarned;
        }
    }

    /// <summary>
    /// Registry allowing host Unity games to register mediation adapters (ADMOB priority #1,
    /// APPLOVIN_MAX, IRONSOURCE, UNITY_ADS) without linking ad-network SDKs into OGSDK.
    /// </summary>
    public sealed class OgsRewardedAdMediationRegistry
    {
        public const string NetworkAdMob = "ADMOB";
        public const string NetworkAppLovinMax = "APPLOVIN_MAX";
        public const string NetworkIronSource = "IRONSOURCE";
        public const string NetworkUnityAds = "UNITY_ADS";

        private static readonly HashSet<string> SupportedNetworks = new HashSet<string>(StringComparer.Ordinal)
        {
            NetworkAdMob,
            NetworkAppLovinMax,
            NetworkIronSource,
            NetworkUnityAds
        };

        private readonly Dictionary<string, IOgsRewardedAdAdapter> _adapters =
            new Dictionary<string, IOgsRewardedAdAdapter>(StringComparer.Ordinal);

        public void Register(IOgsRewardedAdAdapter adapter)
        {
            if (adapter == null)
            {
                throw new OgsValidationException("IOgsRewardedAdAdapter cannot be null.");
            }
            string network = (adapter.NetworkName ?? "").Trim().ToUpperInvariant();
            if (!SupportedNetworks.Contains(network))
            {
                throw new OgsValidationException(
                    $"Unsupported rewarded ad network '{adapter.NetworkName}'. Expected ADMOB, APPLOVIN_MAX, IRONSOURCE, or UNITY_ADS.");
            }
            _adapters[network] = adapter;
        }

        public bool Unregister(string networkName)
        {
            if (string.IsNullOrEmpty(networkName)) return false;
            return _adapters.Remove(networkName.Trim().ToUpperInvariant());
        }

        public bool TryGetAdapter(string networkName, out IOgsRewardedAdAdapter adapter)
        {
            adapter = null;
            if (string.IsNullOrEmpty(networkName)) return false;
            return _adapters.TryGetValue(networkName.Trim().ToUpperInvariant(), out adapter);
        }

        public void PresentWithIntent(
            string networkName,
            OgsAdIntentResponse intent,
            Action<OgsRewardedAdOutcome> onCompleted,
            Action<string> onFailed)
        {
            if (intent == null || string.IsNullOrEmpty(intent.intent_id) || string.IsNullOrEmpty(intent.placement_id))
            {
                throw new OgsValidationException("A valid OgsAdIntentResponse is required before presenting a rewarded ad.");
            }
            if (!TryGetAdapter(networkName, out var adapter))
            {
                onFailed?.Invoke($"No rewarded ad mediation adapter registered for network '{networkName}'.");
                return;
            }
            string ssvCustomData = OgsMiniJson.Serialize(new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["intent_id"] = intent.intent_id,
                ["placement_id"] = intent.placement_id
            });
            adapter.ShowRewardedAd(intent.placement_id, ssvCustomData, onCompleted, onFailed);
        }
    }
}
