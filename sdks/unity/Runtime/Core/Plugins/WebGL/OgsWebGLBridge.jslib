mergeInto(LibraryManager.library, {
  $OgsWebGL_State: {
    buildProfile: "STORE_SAFE",
    initialized: false,
    downloadSeq: 0,
    downloadedBundles: {},
    releaseToDownloadId: {},
    appliedBundles: {}
  },

  $OgsWebGL_StoreSafeMethods: {
    initialize: true,
    fetchRuntimeConfig: true,
    fetchManifest: true,
    loginGuest: true,
    loginOidc: true,
    refreshToken: true,
    upsertRole: true,
    getCheckoutSheet: true,
    verifyIap: true,
    createAdIntent: true,
    passkeyRegisterBegin: true,
    passkeyRegisterFinish: true,
    passkeyLoginBegin: true,
    passkeyLoginFinish: true,
    otaCheckForUpdate: true,
    otaDownloadUpdate: true,
    otaApplyUpdate: true,
    otaMarkReady: true,
    otaSetApplyBlocked: true,
    otaReportTelemetry: true,
    logout: true,
    logoutAll: true,
    deleteAccount: true,
    listSessions: true,
    enrollTotp: true,
    activateTotp: true,
    disableTotp: true,
    regenerateRecoveryCodes: true,
    verifyStepUp: true,
    trustDevice: true,
    listDevices: true,
    revokeDevice: true,
    signDeviceProof: true,
    fetchCaptchaChallenge: true,
    trackEvent: true
  },

  $OgsWebGL_ReservedNames: {
    __proto__: true,
    constructor: true,
    prototype: true,
    toString: true,
    valueOf: true,
    hasOwnProperty: true,
    eval: true,
    Function: true
  },

  $OgsWebGL_AllocString: function (str) {
    var text = typeof str === "string" ? str : JSON.stringify(str || {});
    var lengthBytes = lengthBytesUTF8(text) + 1;
    var buffer = _malloc(lengthBytes);
    stringToUTF8(text, buffer, lengthBytes);
    return buffer;
  },

  $OgsWebGL_ToCamelOtaRequest: function (req) {
    var src = req || {};
    var out = {};
    if (src.tenant_id !== undefined || src.tenantId !== undefined) {
      out.tenantId = src.tenantId !== undefined ? src.tenantId : src.tenant_id;
    }
    if (src.app_id !== undefined || src.appId !== undefined) {
      out.appId = src.appId !== undefined ? src.appId : src.app_id;
    }
    if (src.platform !== undefined) {
      out.platform = src.platform;
    }
    if (src.channel !== undefined) {
      out.channel = src.channel;
    }
    if (src.bundle_type !== undefined || src.bundleType !== undefined) {
      out.bundleType = src.bundleType !== undefined ? src.bundleType : src.bundle_type;
    }
    if (src.build_profile !== undefined || src.buildProfile !== undefined) {
      out.buildProfile = src.buildProfile !== undefined ? src.buildProfile : src.build_profile;
    }
    if (src.native_version !== undefined || src.nativeVersion !== undefined) {
      out.nativeVersion = src.nativeVersion !== undefined ? src.nativeVersion : src.native_version;
    }
    if (src.bundle_version !== undefined || src.bundleVersion !== undefined) {
      out.bundleVersion = src.bundleVersion !== undefined ? src.bundleVersion : src.bundle_version;
    }
    if (src.current_version !== undefined || src.currentVersion !== undefined) {
      out.currentVersion = src.currentVersion !== undefined ? src.currentVersion : src.current_version;
      if (out.bundleVersion === undefined) {
        out.bundleVersion = out.currentVersion;
      }
    }
    if (src.device_id !== undefined || src.deviceId !== undefined) {
      out.deviceId = src.deviceId !== undefined ? src.deviceId : src.device_id;
    }
    if (src.openid !== undefined) {
      out.openid = src.openid;
    }
    if (src.device_id_hash !== undefined || src.deviceIdHash !== undefined) {
      out.deviceIdHash = src.deviceIdHash !== undefined ? src.deviceIdHash : src.device_id_hash;
    }
    if (src.compat_mode !== undefined || src.compatMode !== undefined) {
      out.compatMode = src.compatMode !== undefined ? src.compatMode : src.compat_mode;
    }
    if (src.require_signature !== undefined || src.requireSignature !== undefined) {
      out.requireSignature = src.requireSignature !== undefined ? src.requireSignature : src.require_signature;
    }
    if (src.key_id_fallback !== undefined || src.keyIdFallback !== undefined) {
      out.keyIdFallback = src.keyIdFallback !== undefined ? src.keyIdFallback : src.key_id_fallback;
    }
    if (src.max_retries !== undefined || src.maxRetries !== undefined) {
      out.maxRetries = src.maxRetries !== undefined ? src.maxRetries : src.max_retries;
    }
    return out;
  },

  $OgsWebGL_ToSnakeOtaResult: function (res) {
    if (!res || typeof res !== "object") {
      return res;
    }
    var out = {};
    for (var k in res) {
      if (Object.prototype.hasOwnProperty.call(res, k)) {
        out[k] = res[k];
      }
    }
    if (res.storeUrl !== undefined && out.store_url === undefined) {
      out.store_url = res.storeUrl;
    }
    if (res.signatureVerified !== undefined && out.signature_verified === undefined) {
      out.signature_verified = res.signatureVerified;
    }
    if (res.confirmedVersion !== undefined && out.confirmed_version === undefined) {
      out.confirmed_version = res.confirmedVersion;
    }
    if (res.elapsedMs !== undefined && out.elapsed_ms === undefined) {
      out.elapsed_ms = res.elapsedMs;
    }
    if (res.resumedFromBytes !== undefined && out.resumed_from_bytes === undefined) {
      out.resumed_from_bytes = res.resumedFromBytes;
    }
    return out;
  },

  $OgsWebGL_NormalizeError: function (err) {
    if (!err) {
      return { code: "OGS_WEBGL_ERROR", message: "Unknown WebGL bridge error." };
    }
    if (typeof err === "string") {
      return { code: "OGS_WEBGL_ERROR", message: err };
    }
    var out = {
      code: typeof err.code === "string" && err.code ? err.code : "OGS_WEBGL_ERROR",
      message: typeof err.message === "string" && err.message ? err.message : String(err)
    };
    if (typeof err.httpStatus === "number") {
      out.status = err.httpStatus;
    } else if (typeof err.status === "number") {
      out.status = err.status;
    }
    if (typeof err.requestId === "string" && err.requestId) {
      out.request_id = err.requestId;
    } else if (typeof err.request_id === "string" && err.request_id) {
      out.request_id = err.request_id;
    }
    if (typeof err.type === "string" && err.type) {
      out.type = err.type;
    }
    if (typeof err.title === "string" && err.title) {
      out.title = err.title;
    }
    if (typeof err.detail === "string" && err.detail) {
      out.detail = err.detail;
    }
    if (typeof err.challengeId === "string" && err.challengeId) {
      out.challenge_id = err.challengeId;
    } else if (typeof err.challenge_id === "string" && err.challenge_id) {
      out.challenge_id = err.challenge_id;
    }
    if (typeof err.scope === "string" && err.scope) {
      out.scope = err.scope;
    }
    if (Array.isArray(err.allowedMethods)) {
      out.allowed_methods = err.allowedMethods;
    } else if (Array.isArray(err.allowed_methods)) {
      out.allowed_methods = err.allowed_methods;
    }
    if (typeof err.expiresIn === "number") {
      out.expires_in = err.expiresIn;
    } else if (typeof err.expires_in === "number") {
      out.expires_in = err.expires_in;
    }
    if (typeof err.provider === "string" && err.provider) {
      out.provider = err.provider;
      out.captcha_provider = err.provider;
    } else if (typeof err.captcha_provider === "string" && err.captcha_provider) {
      out.provider = err.captcha_provider;
      out.captcha_provider = err.captcha_provider;
    }
    if (typeof err.riskTier === "string" && err.riskTier) {
      out.risk_tier = err.riskTier;
    } else if (typeof err.risk_tier === "string" && err.risk_tier) {
      out.risk_tier = err.risk_tier;
    }
    if (err.challenge && typeof err.challenge === "object") {
      out.challenge = err.challenge;
    }
    return out;
  },

  $OgsWebGL_SendCallback__deps: ["$OgsWebGL_NormalizeError"],
  $OgsWebGL_SendCallback: function (gameObjectName, callbackMethod, requestId, ok, data, err) {
    var envelope = {
      request_id: requestId,
      ok: Boolean(ok)
    };
    if (ok) {
      envelope.data = data === undefined ? null : data;
    } else {
      envelope.error = OgsWebGL_NormalizeError(err);
    }
    SendMessage(gameObjectName, callbackMethod, JSON.stringify(envelope));
  },

  $OgsWebGL_BuildInitConfig: function (src, fallbackProfile) {
    var p = src || {};
    var profile = p.buildProfile || p.build_profile || fallbackProfile || "STORE_SAFE";
    var cfg = {
      baseUrl: p.baseUrl || p.base_url || p.BaseUrl || "",
      appId: p.appId || p.app_id || p.AppId || "",
      appKey: p.appKey || p.app_key || p.AppKey || "",
      tenantId: p.tenantId || p.tenant_id || p.TenantId || "",
      tenantHint: p.tenantHint || p.tenant_hint || p.TenantHint || "",
      locale: p.locale || p.Locale || "en",
      version: p.version || p.Version || "1.0.0",
      timeoutMs: p.timeoutMs || p.timeout_ms || p.TimeoutMs || 10000,
      buildProfile: profile
    };
    if (p.allowInsecureLocalhost !== undefined || p.allow_insecure_localhost !== undefined || p.AllowInsecureLocalhost !== undefined) {
      cfg.allowInsecureLocalhost = Boolean(
        p.allowInsecureLocalhost !== undefined
          ? p.allowInsecureLocalhost
          : p.allow_insecure_localhost !== undefined
            ? p.allow_insecure_localhost
            : p.AllowInsecureLocalhost
      );
    }
    var pubKeys = p.otaPublicKeys || p.ota_public_keys || p.OtaPublicKeys;
    if (pubKeys && typeof pubKeys === "object") {
      cfg.otaPublicKeys = pubKeys;
    }
    var defKey = p.otaDefaultPublicKeyB64 || p.ota_default_public_key_b64 || p.OtaDefaultPublicKeyB64;
    if (typeof defKey === "string" && defKey.length > 0) {
      cfg.otaDefaultPublicKeyB64 = defKey;
    }
    var wdTimeout = p.otaWatchdogTimeoutMs || p.ota_watchdog_timeout_ms || p.OtaWatchdogTimeoutMs;
    if (typeof wdTimeout === "number" && wdTimeout > 0) {
      cfg.otaWatchdogTimeoutMs = wdTimeout;
    }
    var initBundleVer = p.otaInitialBundleVersion || p.ota_initial_bundle_version || p.OtaInitialBundleVersion || p.initial_bundle_version || p.initialBundleVersion;
    if (typeof initBundleVer === "string" && initBundleVer.length > 0) {
      cfg.otaInitialBundleVersion = initBundleVer;
    }
    var deviceId = p.deviceId || p.device_id || p.DeviceId;
    if (typeof deviceId === "string" && deviceId.length > 0) {
      cfg.deviceId = deviceId;
    }
    return cfg;
  },

  $OgsWebGL_DispatchMethod__deps: [
    "$OgsWebGL_State",
    "$OgsWebGL_StoreSafeMethods",
    "$OgsWebGL_ReservedNames",
    "$OgsWebGL_ToCamelOtaRequest",
    "$OgsWebGL_ToSnakeOtaResult",
    "$OgsWebGL_BuildInitConfig"
  ],
  $OgsWebGL_DispatchMethod: function (method, payload) {
    if (typeof window === "undefined" || !window.OGSDK) {
      var missingErr = new Error("window.OGSDK is not attached on the host page.");
      missingErr.code = "OGS_WEBGL_NOT_LOADED";
      return Promise.reject(missingErr);
    }
    var sdk = window.OGSDK;
    var p = payload || {};
    var activeProfile = OgsWebGL_State.buildProfile || "STORE_SAFE";
    var isStoreSafe = activeProfile === "STORE_SAFE";

    if (OgsWebGL_ReservedNames[method]) {
      var reservedErr = new Error("Bridge method '" + method + "' is forbidden.");
      reservedErr.code = "OGS_PROFILE_POLICY_DENIED";
      return Promise.reject(reservedErr);
    }

    if (method === "invokeProfileMethod") {
      var targetMethod = typeof p.method_name === "string" ? p.method_name : "";
      if (!targetMethod || OgsWebGL_ReservedNames[targetMethod]) {
        var badMethodErr = new Error("Profile method '" + targetMethod + "' is forbidden.");
        badMethodErr.code = "OGS_PROFILE_POLICY_DENIED";
        return Promise.reject(badMethodErr);
      }
      if (isStoreSafe && !OgsWebGL_StoreSafeMethods[targetMethod]) {
        var denyErr = new Error(
          "Profile method '" + targetMethod + "' is forbidden under build profile 'STORE_SAFE'."
        );
        denyErr.code = "OGS_PROFILE_POLICY_DENIED";
        denyErr.status = 403;
        return Promise.reject(denyErr);
      }
      if (isStoreSafe) {
        return OgsWebGL_DispatchMethod(targetMethod, p.payload || {});
      }
      if (typeof sdk[targetMethod] !== "function") {
        var noFnErr = new Error("OGSDK method not available in active build profile: " + targetMethod);
        noFnErr.code = "OGS_METHOD_NOT_AVAILABLE";
        return Promise.reject(noFnErr);
      }
      var invokePayload = p.payload !== undefined ? p.payload : {};
      var invokeKey = typeof p.idempotency_key === "string" ? p.idempotency_key : "";
      return Promise.resolve(
        invokeKey ? sdk[targetMethod](invokePayload, invokeKey) : sdk[targetMethod](invokePayload)
      );
    }

    if (isStoreSafe && !OgsWebGL_StoreSafeMethods[method]) {
      var policyErr = new Error(
        "Method '" + method + "' is forbidden under build profile 'STORE_SAFE'."
      );
      policyErr.code = "OGS_PROFILE_POLICY_DENIED";
      policyErr.status = 403;
      return Promise.reject(policyErr);
    }

    switch (method) {
      case "initialize":
        var initCfg = OgsWebGL_BuildInitConfig(p, activeProfile);
        OgsWebGL_State.buildProfile = initCfg.buildProfile;
        OgsWebGL_State.downloadedBundles = {};
        OgsWebGL_State.releaseToDownloadId = {};
        OgsWebGL_State.appliedBundles = {};
        if (typeof sdk.init === "function") {
          sdk.init(initCfg);
        }
        OgsWebGL_State.initialized = true;
        return Promise.resolve({ initialized: true, build_profile: initCfg.buildProfile });

      case "fetchRuntimeConfig":
        return Promise.resolve(
          sdk.fetchRuntimeConfig({
            locale: p.locale,
            platform: p.platform || "WEB",
            tenantHint: p.tenant_hint || undefined
          })
        ).then(function (res) {
          return res && res.data !== undefined ? res.data : res;
        });

      case "fetchManifest":
        return Promise.resolve(
          sdk.fetchManifest(p.game_slug, {
            locale: p.locale,
            tenant: p.tenant || undefined,
            platform: p.platform || "WEB",
            cachedETag: p.cached_etag || p.cachedETag || undefined
          })
        ).then(function (res) {
          return res && res.data !== undefined ? res.data : res;
        });

      case "loginGuest":
        return Promise.resolve(
          sdk.loginGuest({
            tenant_id: p.tenant_id || undefined,
            app_id: p.app_id || undefined,
            device_id_hash: p.device_id_hash,
            device_id: p.device_id || p.deviceId || undefined,
            locale: p.locale,
            captcha_provider: p.captcha_provider || p.captchaProvider || undefined,
            captcha_token: p.captcha_token || p.captchaToken || undefined,
            device_proof: p.device_proof || p.deviceProof || undefined
          })
        );

      case "loginOidc":
        return Promise.resolve(
          sdk.loginOidc(p.provider, {
            tenant_id: p.tenant_id || undefined,
            app_id: p.app_id || undefined,
            id_token: p.id_token,
            nonce: p.nonce || undefined,
            display_name: p.display_name || undefined,
            device_id: p.device_id || p.deviceId || undefined,
            device_proof: p.device_proof || p.deviceProof || undefined
          })
        );

      case "refreshToken":
        return Promise.resolve(sdk.refreshToken(p.refresh_token || undefined, p.device_id || p.deviceId || undefined));

      case "logout":
        return Promise.resolve(sdk.logout(p.refresh_token || undefined));

      case "logoutAll":
        return Promise.resolve(sdk.logoutAll(p.step_up_token || undefined));

      case "deleteAccount":
        return Promise.resolve(sdk.deleteAccount({ reason: p.reason || undefined, stepUpToken: p.step_up_token || undefined }));

      case "listSessions":
        return Promise.resolve(sdk.listSessions());

      case "enrollTotp":
        return Promise.resolve(sdk.enrollTotp(p.issuer || undefined, p.step_up_token || undefined));

      case "activateTotp":
        return Promise.resolve(sdk.activateTotp(p.code || ""));

      case "disableTotp":
        return Promise.resolve(sdk.disableTotp(p.step_up_token || ""));

      case "regenerateRecoveryCodes":
        return Promise.resolve(sdk.regenerateRecoveryCodes(p.step_up_token || ""));

      case "verifyStepUp":
        return Promise.resolve(sdk.verifyStepUp(p));

      case "trustDevice":
        return Promise.resolve(sdk.trustDevice(p, p.step_up_token || undefined));

      case "listDevices":
        return Promise.resolve(sdk.listDevices());

      case "revokeDevice":
        return Promise.resolve(sdk.revokeDevice(p.device_id || "", p.step_up_token || undefined));

      case "signDeviceProof":
        return Promise.resolve(sdk.signDeviceProof(p.nonce || "", p.tenant_id || undefined, p.device_id || undefined)).then(function (proof) {
          return { device_proof: proof };
        });

      case "fetchCaptchaChallenge":
        return Promise.resolve(sdk.fetchCaptchaChallenge(p.action || "login", p.tenant_id || undefined));

      case "trackEvent":
        return Promise.resolve({ tracked: sdk.track(p.event || "", p.props || {}) !== null });

      case "upsertRole":
        return Promise.resolve(sdk.upsertPlayerRole(p));

      case "getCheckoutSheet":
        return Promise.resolve(sdk.getCheckoutSheet(p));

      case "createOrder":
        if (typeof sdk.createCheckoutOrder !== "function") {
          var orderErr = new Error("createCheckoutOrder is not available in active build profile.");
          orderErr.code = "OGS_PROFILE_POLICY_DENIED";
          orderErr.status = 403;
          return Promise.reject(orderErr);
        }
        return Promise.resolve(sdk.createCheckoutOrder(p, p.idempotency_key || ""));

      case "verifyIap":
        return Promise.resolve(sdk.verifyIap(p, p.idempotency_key || ""));

      case "createAdIntent":
        return Promise.resolve(sdk.createAdIntent(p));

      case "passkeyRegisterBegin":
        return Promise.resolve(sdk.passkeyRegisterBegin(p.label || undefined));

      case "passkeyRegisterFinish":
        return Promise.resolve(sdk.passkeyRegisterFinish(p));

      case "passkeyLoginBegin":
        return Promise.resolve(sdk.passkeyLoginBegin(p.username || undefined));

      case "passkeyLoginFinish":
        return Promise.resolve(sdk.passkeyLoginFinish(p));

      case "otaCheckForUpdate":
        if (!sdk.ota || typeof sdk.ota.checkForUpdate !== "function") {
          return Promise.reject({ code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota is not attached." });
        }
        return Promise.resolve(sdk.ota.checkForUpdate(OgsWebGL_ToCamelOtaRequest(p))).then(OgsWebGL_ToSnakeOtaResult);

      case "otaDownloadUpdate":
        if (!sdk.ota || typeof sdk.ota.downloadUpdate !== "function") {
          return Promise.reject({ code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota.downloadUpdate is not available." });
        }
        return Promise.resolve(
          sdk.ota.downloadUpdate(p.manifest, OgsWebGL_ToCamelOtaRequest(p))
        ).then(function (dl) {
          var manifestOut = (dl && dl.manifest) || p.manifest || {};
          var bytes = dl && dl.data ? dl.data : new Uint8Array(0);
          var downloadId = "ogs_dl_" + (++OgsWebGL_State.downloadSeq);
          OgsWebGL_State.downloadedBundles[downloadId] = {
            manifest: manifestOut,
            bytes: bytes,
            sha256: (dl && dl.sha256) || ""
          };
          if (manifestOut.release_id) {
            OgsWebGL_State.releaseToDownloadId[manifestOut.release_id] = downloadId;
          }
          return {
            download_id: downloadId,
            release_id: manifestOut.release_id || "",
            version: manifestOut.version || "",
            sha256: (dl && dl.sha256) || "",
            size_bytes: bytes.byteLength !== undefined ? bytes.byteLength : bytes.length || 0,
            resumed_from_bytes: (dl && dl.resumedFromBytes) || 0
          };
        });

      case "otaApplyUpdate":
        if (!sdk.ota || typeof sdk.ota.applyUpdate !== "function") {
          return Promise.reject({ code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota.applyUpdate is not available." });
        }
        var targetManifest = p.manifest || null;
        var dlId = p.download_id || p.downloadId || "";
        if (!dlId && targetManifest && targetManifest.release_id) {
          dlId = OgsWebGL_State.releaseToDownloadId[targetManifest.release_id] || "";
        }
        if (!dlId && (p.release_id || p.releaseId)) {
          dlId = OgsWebGL_State.releaseToDownloadId[p.release_id || p.releaseId] || "";
        }
        var cachedEntry = dlId ? OgsWebGL_State.downloadedBundles[dlId] : null;
        if (!cachedEntry || !cachedEntry.bytes) {
          return Promise.reject({
            code: "OTA_DOWNLOAD_NOT_FOUND",
            message: "Downloaded OTA bundle bytes not found in WebGL cache; call otaDownloadUpdate first."
          });
        }
        var effectiveManifest = targetManifest || cachedEntry.manifest;
        if (typeof window.OGSDK_WEBGL_OTA_APPLY !== "function") {
          return Promise.reject({
            code: "OTA_APPLY_HANDLER_NOT_CONFIGURED",
            type: "https://ogs.studio/errors/ota-apply-handler-not-configured",
            title: "OTA Apply Handler Not Configured",
            status: 500,
            detail: "window.OGSDK_WEBGL_OTA_APPLY must be registered before calling otaApplyUpdate.",
            message: "No WebGL OTA apply handler is registered on window.OGSDK_WEBGL_OTA_APPLY."
          });
        }
        var hostApplyFn = window.OGSDK_WEBGL_OTA_APPLY;
        var applyOpts = OgsWebGL_ToCamelOtaRequest(p);
        var cleanupDownload = function () {
          if (dlId && OgsWebGL_State.downloadedBundles[dlId]) {
            delete OgsWebGL_State.downloadedBundles[dlId];
          }
          if (effectiveManifest && effectiveManifest.release_id && OgsWebGL_State.releaseToDownloadId[effectiveManifest.release_id] === dlId) {
            delete OgsWebGL_State.releaseToDownloadId[effectiveManifest.release_id];
          }
        };
        return Promise.resolve(
          sdk.ota.applyUpdate(effectiveManifest, cachedEntry.bytes, hostApplyFn, applyOpts)
        ).then(
          function (applyRes) {
            cleanupDownload();
            return OgsWebGL_ToSnakeOtaResult(applyRes);
          },
          function (applyErr) {
            cleanupDownload();
            return Promise.reject(applyErr);
          }
        );

      case "otaMarkReady":
        if (!sdk.ota || typeof sdk.ota.markReady !== "function") {
          return Promise.reject({ code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota.markReady is not available." });
        }
        return Promise.resolve(sdk.ota.markReady()).then(function (res) {
          if (res === false) {
            return { confirmed: false };
          }
          if (typeof res === "boolean") {
            return { confirmed: res };
          }
          var normalized = OgsWebGL_ToSnakeOtaResult(res || {});
          if (normalized.confirmed === undefined) {
            normalized.confirmed = true;
          }
          return normalized;
        });

      case "otaSetApplyBlocked":
        if (!sdk.ota || typeof sdk.ota.setApplyBlocked !== "function") {
          return Promise.reject({ code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota.setApplyBlocked is not available." });
        }
        sdk.ota.setApplyBlocked(Boolean(p.blocked));
        return Promise.resolve({ blocked: Boolean(p.blocked) });

      case "otaReportTelemetry":
        if (!sdk.ota || typeof sdk.ota.reportTelemetry !== "function") {
          return Promise.reject({ code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota.reportTelemetry is not available." });
        }
        return Promise.resolve(sdk.ota.reportTelemetry(p));

      default:
        var unknownErr = new Error("Unsupported WebGL bridge method: " + method);
        unknownErr.code = "OGS_UNSUPPORTED_METHOD";
        return Promise.reject(unknownErr);
    }
  },

  OgsWebGL_Init__deps: ["$OgsWebGL_State", "$OgsWebGL_AllocString", "$OgsWebGL_NormalizeError", "$OgsWebGL_BuildInitConfig"],
  OgsWebGL_Init: function (initOptionsPtr) {
    try {
      if (typeof window === "undefined" || !window.OGSDK) {
        return OgsWebGL_AllocString(
          JSON.stringify({
            ok: false,
            error: { code: "OGS_WEBGL_NOT_LOADED", message: "window.OGSDK is not attached on the host page." }
          })
        );
      }
      var raw = UTF8ToString(initOptionsPtr);
      var parsed = raw ? JSON.parse(raw) : {};
      var parsedConfig = OgsWebGL_BuildInitConfig(parsed, "STORE_SAFE");

      OgsWebGL_State.buildProfile = parsedConfig.buildProfile;
      OgsWebGL_State.downloadedBundles = {};
      OgsWebGL_State.releaseToDownloadId = {};
      OgsWebGL_State.appliedBundles = {};
      if (typeof window.OGSDK.init === "function") {
        window.OGSDK.init(parsedConfig);
      }
      OgsWebGL_State.initialized = true;

      return OgsWebGL_AllocString(
        JSON.stringify({
          ok: true,
          data: { initialized: true, build_profile: parsedConfig.buildProfile }
        })
      );
    } catch (err) {
      return OgsWebGL_AllocString(
        JSON.stringify({
          ok: false,
          error: OgsWebGL_NormalizeError(err)
        })
      );
    }
  },

  OgsWebGL_InvokeAsync__deps: ["$OgsWebGL_DispatchMethod", "$OgsWebGL_SendCallback"],
  OgsWebGL_InvokeAsync: function (requestIdPtr, methodPtr, payloadJsonPtr, gameObjectNamePtr, callbackMethodPtr) {
    var requestId = UTF8ToString(requestIdPtr);
    var method = UTF8ToString(methodPtr);
    var payloadText = UTF8ToString(payloadJsonPtr);
    var gameObjectName = UTF8ToString(gameObjectNamePtr);
    var callbackMethod = UTF8ToString(callbackMethodPtr);

    var payload;
    try {
      payload = payloadText ? JSON.parse(payloadText) : {};
    } catch (parseErr) {
      OgsWebGL_SendCallback(gameObjectName, callbackMethod, requestId, false, null, {
        code: "OGS_VALIDATION_ERROR",
        message: "Invalid JSON payload for '" + method + "': " + String(parseErr)
      });
      return;
    }

    try {
      Promise.resolve(OgsWebGL_DispatchMethod(method, payload)).then(
        function (data) {
          OgsWebGL_SendCallback(gameObjectName, callbackMethod, requestId, true, data, null);
        },
        function (err) {
          OgsWebGL_SendCallback(gameObjectName, callbackMethod, requestId, false, null, err);
        }
      );
    } catch (syncErr) {
      OgsWebGL_SendCallback(gameObjectName, callbackMethod, requestId, false, null, syncErr);
    }
  },

  OgsWebGL_OtaMarkReady__deps: ["$OgsWebGL_AllocString", "$OgsWebGL_ToSnakeOtaResult", "$OgsWebGL_NormalizeError"],
  OgsWebGL_OtaMarkReady: function (requestPtr) {
    try {
      if (typeof window === "undefined" || !window.OGSDK || !window.OGSDK.ota) {
        return OgsWebGL_AllocString(
          JSON.stringify({
            ok: false,
            error: { code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota is not attached." }
          })
        );
      }
      var watchdog = null;
      if (typeof window.OGSDK.getClient === "function") {
        var client = window.OGSDK.getClient();
        if (client && client.ota && client.ota.watchdog) {
          watchdog = client.ota.watchdog;
        }
      }
      if (watchdog && typeof watchdog.getState === "function" && watchdog.getState() === "ROLLED_BACK") {
        return OgsWebGL_AllocString(
          JSON.stringify({
            ok: true,
            data: { confirmed: false }
          })
        );
      }
      var res = window.OGSDK.ota.markReady();
      var data;
      if (res && typeof res.then === "function") {
        // OgsOtaClient.markReady() runs watchdog.markReady() synchronously before awaiting telemetry;
        // suppress unhandled rejection and reflect the authoritative synchronous watchdog state.
        res.then(function () {}, function () {});
        var confirmed = !(watchdog && typeof watchdog.getState === "function" && watchdog.getState() === "ROLLED_BACK");
        data = {
          confirmed: confirmed,
          confirmed_version: watchdog && typeof watchdog.getActiveVersion === "function" ? watchdog.getActiveVersion() : ""
        };
      } else if (typeof res === "boolean") {
        data = { confirmed: res };
      } else {
        data = OgsWebGL_ToSnakeOtaResult(res === undefined || res === null ? { confirmed: true } : res);
      }
      return OgsWebGL_AllocString(
        JSON.stringify({
          ok: true,
          data: data
        })
      );
    } catch (err) {
      return OgsWebGL_AllocString(
        JSON.stringify({
          ok: false,
          error: OgsWebGL_NormalizeError(err)
        })
      );
    }
  },

  OgsWebGL_OtaSetApplyBlocked__deps: ["$OgsWebGL_AllocString", "$OgsWebGL_NormalizeError"],
  OgsWebGL_OtaSetApplyBlocked: function (requestPtr) {
    try {
      if (typeof window === "undefined" || !window.OGSDK || !window.OGSDK.ota) {
        return OgsWebGL_AllocString(
          JSON.stringify({
            ok: false,
            error: { code: "OGS_OTA_NOT_AVAILABLE", message: "window.OGSDK.ota is not attached." }
          })
        );
      }
      var raw = UTF8ToString(requestPtr);
      var parsed = raw ? JSON.parse(raw) : {};
      var blocked = Boolean(parsed.blocked);
      window.OGSDK.ota.setApplyBlocked(blocked);
      return OgsWebGL_AllocString(
        JSON.stringify({
          ok: true,
          data: { blocked: blocked }
        })
      );
    } catch (err) {
      return OgsWebGL_AllocString(
        JSON.stringify({
          ok: false,
          error: OgsWebGL_NormalizeError(err)
        })
      );
    }
  }
});
