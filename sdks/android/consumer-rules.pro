# Narrow OGSDK consumer ProGuard / R8 keep rules.
# Keeps ONLY public SDK entrypoints, Unity JNI bridge, and contract/model types
# instead of broad com.ogsstudio.sdk.** wildcards.

-keep class com.ogsstudio.sdk.OgsUnityBridge {
    public static <methods>;
}

-keep class com.ogsstudio.sdk.OgsSdk {
    public <init>(...);
    public <methods>;
    public static <methods>;
}

-keep class com.ogsstudio.sdk.OgsInitConfig {
    public <init>(...);
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsBillingBridge {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsAuthClient {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsBillingClient {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsManifestClient {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsAdsClient {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsOtaClient {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsTelemetryClient {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsSessionStore {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsKeystoreSessionStore {
    public <init>(...);
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsPasskeyProvider {
    public <methods>;
}

-keep class com.ogsstudio.sdk.OgsAltchaSolver {
    public static <methods>;
}

-keep class com.ogsstudio.sdk.OgsTrustedDeviceCrypto {
    public <init>(...);
    public <methods>;
}

-keep class com.ogsstudio.sdk.profile.OgsFlavorProfileFactory {
    public static <methods>;
}

-keep class com.ogsstudio.sdk.OgsSession { *; }
-keep class com.ogsstudio.sdk.OgsTargetScope { *; }
-keep class com.ogsstudio.sdk.OgsPlayerRole { *; }
-keep class com.ogsstudio.sdk.OgsPurchaseRequest { *; }
-keep class com.ogsstudio.sdk.OgsIapVerifyRequest { *; }
-keep class com.ogsstudio.sdk.OgsPasskeyFinishRequest { *; }
-keep class com.ogsstudio.sdk.OgsStepUpVerifyRequest { *; }

-dontwarn org.json.**
