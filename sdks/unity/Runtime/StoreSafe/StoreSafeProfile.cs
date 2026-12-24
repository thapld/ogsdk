#if OGS_PROFILE_STORE_SAFE
namespace OgsStudio.Sdk.StoreSafe
{
    public sealed class StoreSafeProfile : IOgsBillingProfile, IOgsOtaProfile
    {
        public string BuildProfile => "STORE_SAFE";
        public string[] AllowedStoreProviders => new[] { "APPLE_IAP", "GOOGLE_IAP" };
        public string[] AllowedOtaBundleTypes => OgsOtaBundleTypes.StoreSafeBundleTypes;
    }

    public sealed class StoreSafeClient : OgsClient
    {
        public StoreSafeClient(
            OgsInitOptions options,
            IOgsNativeBridge bridge = null,
            IOtaStateStore otaStateStore = null)
            : base(options, new StoreSafeProfile(), bridge, otaStateStore)
        {
        }
    }
}
#endif
