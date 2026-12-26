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
    loginWithPartner: true,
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
    trackEvent: true,
    getProfile: true,
    updateProfile: true,
    listRoles: true,
    savesList: true,
    savesGet: true,
    savesPut: true,
    savesDelete: true,
    catalogListItems: true,
    liveopsGetOffers: true,
    liveopsClaimCheckin: true,
    liveopsRedeemPromo: true,
    mailList: true,
    mailMarkRead: true,
    mailClaim: true,
    leaderboardsSubmit: true,
    leaderboardsGet: true,
    artGetActiveManifest: true,
    fontsGetLocaleFont: true,
    i18nLoadBundle: true,
    analyticsFlush: true,
    configGetPublicFlags: true,
    lobbyGetCatalog: true,
    lobbyGetLaunchSpec: true,
    lobbyPrepareGame: true,
    lobbyGetInstalledGames: true,
    lobbyClearGameCache: true,
    assetsList: true,
    assetsResolve: true,
    assetsDownload: true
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
    if (src.game_slug !== undefined || src.gameSlug !== undefined) {
      out.gameSlug = src.gameSlug !== undefined ? src.gameSlug : src.game_slug;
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
    if (err.current && typeof err.current === "object") {
      out.current = err.current;
    }
    return out;
  },

  $OgsWebGL_ExtractRawJsonField: function (jsonText, fieldName) {
    if (typeof jsonText !== "string" || !jsonText || !fieldName) {
      return null;
    }
    var len = jsonText.length;
    var i = 0;
    function skipWs() {
      while (i < len) {
        var ch = jsonText.charCodeAt(i);
        if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
          i += 1;
        } else {
          break;
        }
      }
    }
    function readString() {
      if (i >= len || jsonText.charCodeAt(i) !== 34) return null;
      var start = i;
      i += 1;
      while (i < len) {
        var ch = jsonText.charCodeAt(i);
        if (ch === 92) {
          i += 2;
        } else if (ch === 34) {
          i += 1;
          try {
            return JSON.parse(jsonText.slice(start, i));
          } catch (_e) {
            return null;
          }
        } else {
          i += 1;
        }
      }
      return null;
    }
    function skipValue() {
      skipWs();
      if (i >= len) return -1;
      var ch = jsonText.charCodeAt(i);
      if (ch === 34) {
        i += 1;
        while (i < len) {
          var c = jsonText.charCodeAt(i);
          if (c === 92) {
            i += 2;
          } else if (c === 34) {
            i += 1;
            return i;
          } else {
            i += 1;
          }
        }
        return -1;
      }
      if (ch === 123 || ch === 91) {
        var depth = 0;
        var inStr = false;
        while (i < len) {
          var cc = jsonText.charCodeAt(i);
          if (inStr) {
            if (cc === 92) {
              i += 2;
              continue;
            }
            if (cc === 34) inStr = false;
          } else {
            if (cc === 34) inStr = true;
            else if (cc === 123 || cc === 91) depth += 1;
            else if (cc === 125 || cc === 93) {
              depth -= 1;
              if (depth === 0) {
                i += 1;
                return i;
              }
            }
          }
          i += 1;
        }
        return -1;
      }
      while (i < len) {
        var d = jsonText.charCodeAt(i);
        if (d === 44 || d === 125 || d === 93 || d === 32 || d === 9 || d === 10 || d === 13) break;
        i += 1;
      }
      return i;
    }
    skipWs();
    if (i >= len || jsonText.charCodeAt(i) !== 123) return null;
    i += 1;
    while (i < len) {
      skipWs();
      if (i >= len || jsonText.charCodeAt(i) === 125) return null;
      var key = readString();
      if (key === null) return null;
      skipWs();
      if (i >= len || jsonText.charCodeAt(i) !== 58) return null;
      i += 1;
      skipWs();
      var valStart = i;
      var valEnd = skipValue();
      if (valEnd < 0) return null;
      if (key === fieldName) {
        return jsonText.slice(valStart, valEnd);
      }
      skipWs();
      if (i < len && jsonText.charCodeAt(i) === 44) {
        i += 1;
      } else {
        return null;
      }
    }
    return null;
  },

  $OgsWebGL_SendCallback__deps: ["$OgsWebGL_NormalizeError"],
  $OgsWebGL_SendCallback: function (gameObjectName, callbackMethod, requestId, ok, data, err) {
    var rawSplices = [];
    function prepareSlotForRaw(obj) {
      if (!obj || typeof obj !== "object" || typeof obj.rawPayloadJson !== "string") {
        return obj;
      }
      var sentinel = "__OGS_RAW_PAYLOAD_" + requestId + "_" + rawSplices.length + "__";
      rawSplices.push({ token: JSON.stringify(sentinel), raw: obj.rawPayloadJson });
      var copy = {};
      var keys = Object.keys(obj);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (k !== "rawPayloadJson") {
          copy[k] = obj[k];
        }
      }
      copy.payload = sentinel;
      copy.payload_json = obj.rawPayloadJson;
      return copy;
    }

    var envelope = {
      request_id: requestId,
      ok: Boolean(ok)
    };
    if (ok) {
      envelope.data = data === undefined ? null : prepareSlotForRaw(data);
    } else {
      var normErr = OgsWebGL_NormalizeError(err);
      if (normErr && normErr.current && typeof normErr.current === "object") {
        normErr.current = prepareSlotForRaw(normErr.current);
      }
      envelope.error = normErr;
    }
    var serialized = JSON.stringify(envelope);
    for (var s = 0; s < rawSplices.length; s++) {
      (function (token, rawVal) {
        serialized = serialized.replace(token, function () { return rawVal; });
      })(rawSplices[s].token, rawSplices[s].raw);
    }
    SendMessage(gameObjectName, callbackMethod, serialized);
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
    var gameSlug = p.gameSlug || p.game_slug || p.GameSlug;
    if (typeof gameSlug === "string" && gameSlug.length > 0) {
      cfg.gameSlug = gameSlug;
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

      case "loginWithPartner":
        return Promise.resolve(
          sdk.auth.loginWithPartner(p.partner_slug || p.partnerSlug || "", {
            token: p.token || undefined,
            partnerUid: p.partner_uid || p.partnerUid || undefined,
            timestamp: p.timestamp !== undefined ? p.timestamp : undefined,
            nonce: p.nonce || undefined,
            signature: p.signature || undefined,
            deviceIdHash: p.device_id_hash || p.deviceIdHash || undefined,
            displayName: p.display_name || p.displayName || undefined,
            device_id: p.device_id || p.deviceId || undefined,
            captcha_provider: p.captcha_provider || p.captchaProvider || undefined,
            captcha_token: p.captcha_token || p.captchaToken || undefined,
            device_proof: p.device_proof || p.deviceProof || undefined,
            use_cookie:
              p.use_cookie !== undefined
                ? Boolean(p.use_cookie)
                : p.useCookie !== undefined
                  ? Boolean(p.useCookie)
                  : undefined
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

      case "getProfile":
        return Promise.resolve(sdk.players.getProfile());

      case "updateProfile":
        return Promise.resolve(sdk.players.updateProfile(p));

      case "listRoles":
        return Promise.resolve(sdk.players.listRoles(p.server_id || p.serverId || undefined));

      case "savesList":
        return Promise.resolve(sdk.saves.list()).then(function (slots) {
          return { slots: slots };
        });

      case "savesGet":
        return Promise.resolve(sdk.saves.get(p.slot_key || p.slotKey || ""));

      case "savesPut":
        var putSlotKey = p.slot_key || p.slotKey || "";
        var putExpRev = p.expected_revision !== undefined ? p.expected_revision : p.expectedRevision;
        var rawSaveJson =
          typeof p.payload_json === "string"
            ? p.payload_json
            : typeof p.payloadJson === "string"
              ? p.payloadJson
              : typeof p.__raw_payload_json === "string"
                ? p.__raw_payload_json
                : null;
        if (rawSaveJson !== null) {
          if (typeof sdk.saves.putRaw === "function") {
            return Promise.resolve(sdk.saves.putRaw(putSlotKey, rawSaveJson, putExpRev));
          }
          return Promise.resolve(sdk.saves.put(putSlotKey, rawSaveJson, putExpRev));
        }
        return Promise.resolve(sdk.saves.put(putSlotKey, p.payload || {}, putExpRev));

      case "savesDelete":
        return Promise.resolve(sdk.saves.delete(p.slot_key || p.slotKey || "")).then(function () {
          return { deleted: true };
        });

      case "catalogListItems":
        return Promise.resolve(
          sdk.catalog.listItems({
            locale: p.locale || undefined,
            buildProfile: p.build_profile || p.buildProfile || undefined
          })
        );

      case "liveopsGetOffers":
        return Promise.resolve(
          sdk.liveops.getOffers({
            locale: p.locale || undefined,
            buildProfile: p.build_profile || p.buildProfile || undefined
          })
        );

      case "liveopsClaimCheckin":
        return Promise.resolve(
          sdk.liveops.claimCheckin(p.day, p.cycle_key || p.cycleKey || undefined)
        );

      case "liveopsRedeemPromo":
        return Promise.resolve(sdk.liveops.redeemPromo(p.code || ""));

      case "mailList":
        return Promise.resolve(sdk.mail.list(p.limit !== undefined ? p.limit : undefined)).then(function (items) {
          return { items: items };
        });

      case "mailMarkRead":
        return Promise.resolve(sdk.mail.markRead(p.mail_id || p.mailId || ""));

      case "mailClaim":
        return Promise.resolve(sdk.mail.claim(p.mail_id || p.mailId || ""));

      case "leaderboardsSubmit":
        return Promise.resolve(
          sdk.leaderboards.submit(
            p.board_key || p.boardKey || "",
            p.score,
            p.duration_sec !== undefined ? p.duration_sec : p.durationSec || 0,
            {
              season_id: p.season_id || p.seasonId || undefined,
              nonce: p.nonce || undefined,
              proof_hmac: p.proof_hmac || p.proofHmac || undefined,
              metadata: p.metadata || undefined
            }
          )
        );

      case "leaderboardsGet":
        return Promise.resolve(
          sdk.leaderboards.get(p.board_key || p.boardKey || "", {
            season: p.season || undefined,
            limit: p.limit !== undefined ? p.limit : undefined,
            aroundMe: Boolean(p.aroundMe || p.around_me)
          })
        );

      case "artGetActiveManifest":
        return Promise.resolve(
          sdk.art.getActiveManifest(p.game_slug || p.gameSlug || undefined, {
            locale: p.locale || undefined,
            platform: p.platform || "WEB",
            cachedETag: p.cached_etag || p.cachedETag || undefined
          })
        );

      case "fontsGetLocaleFont":
        return Promise.resolve(
          sdk.fonts.getLocaleFont(
            p.locale || undefined,
            p.game_slug || p.gameSlug || undefined,
            {
              platform: p.platform || "WEB",
              cachedETag: p.cached_etag || p.cachedETag || undefined
            }
          )
        );

      case "i18nLoadBundle":
        return Promise.resolve(
          sdk.i18n.loadBundle(
            p.locale || undefined,
            p.game_slug || p.gameSlug || undefined,
            {
              platform: p.platform || "WEB",
              cachedETag: p.cached_etag || p.cachedETag || undefined
            }
          )
        );

      case "analyticsFlush":
        return Promise.resolve(
          sdk.analytics.flush(
            p.session_id || p.sessionId ? { sessionId: p.session_id || p.sessionId } : undefined
          )
        );

      case "configGetPublicFlags":
        return Promise.resolve({ flags: sdk.config.getPublicFlags() });

      case "lobbyGetCatalog":
        return Promise.resolve(
          sdk.lobby.getCatalog({
            platform: p.platform || "WEB",
            locale: p.locale || undefined,
            cachedETag: p.cached_etag || p.cachedETag || undefined
          })
        );

      case "lobbyGetLaunchSpec":
        return Promise.resolve(
          sdk.lobby.getLaunchSpec(p.game_slug || p.gameSlug || "", {
            platform: p.platform || "WEB",
            locale: p.locale || undefined,
            channel: p.channel || undefined,
            bundleType: p.bundle_type || p.bundleType || undefined,
            bundleVersion: p.bundle_version || p.bundleVersion || undefined,
            nativeVersion: p.native_version || p.nativeVersion || undefined,
            deviceId: p.device_id || p.deviceId || undefined,
            openid: p.openid || undefined
          })
        );

      case "lobbyPrepareGame":
        return Promise.resolve(
          sdk.lobby.prepareGame(p.game_slug || p.gameSlug || "", {
            platform: p.platform || "WEB",
            channel: p.channel || undefined,
            bundleType: p.bundle_type || p.bundleType || undefined,
            nativeVersion: p.native_version || p.nativeVersion || undefined,
            locale: p.locale || undefined,
            deviceId: p.device_id || p.deviceId || undefined,
            openid: p.openid || undefined
          })
        ).then(function (ctx) {
          if (!ctx || typeof ctx !== "object") return ctx;
          // Omit raw Uint8Array bytes from JSON bridge envelope; browser host receives usable blob: localBundlePath
          // (and JS callers can still call window.OGSDK.lobby.readCachedGameBundle(gameSlug)).
          var out = {};
          var keys = Object.keys(ctx);
          for (var i = 0; i < keys.length; i++) {
            var k = keys[i];
            if (k !== "bundleBytes") {
              out[k] = ctx[k];
            }
          }
          return out;
        });

      case "lobbyGetInstalledGames":
        return Promise.resolve(sdk.lobby.getInstalledGames()).then(function (games) {
          return { games: games || [] };
        });

      case "lobbyClearGameCache":
        return Promise.resolve(sdk.lobby.clearGameCache(p.game_slug || p.gameSlug || "")).then(function () {
          return { cleared: true };
        });

      case "assetsList":
        return Promise.resolve(
          sdk.assets.listAssets({
            kind: p.kind || p.asset_kind || undefined,
            cursor: p.cursor || undefined,
            limit: typeof p.limit === "number" ? p.limit : undefined
          })
        );

      case "assetsResolve":
        return Promise.resolve(
          sdk.assets.resolveAsset(p.asset_id || p.assetId || "", {
            ttlSeconds: typeof p.ttl_seconds === "number" ? p.ttl_seconds : (typeof p.ttlSeconds === "number" ? p.ttlSeconds : undefined)
          })
        );

      case "assetsDownload": {
        var resumeU8;
        var resumeB64 = p.resume_bytes_b64 || p.resumeBytesB64 || "";
        if (resumeB64 && typeof atob === "function") {
          var binStr = atob(resumeB64);
          resumeU8 = new Uint8Array(binStr.length);
          for (var ri = 0; ri < binStr.length; ri++) {
            resumeU8[ri] = binStr.charCodeAt(ri);
          }
        }
        return Promise.resolve(
          sdk.assets.downloadAsset(p.asset_id || p.assetId || "", {
            ttlSeconds: typeof p.ttl_seconds === "number" ? p.ttl_seconds : (typeof p.ttlSeconds === "number" ? p.ttlSeconds : undefined),
            resumeBytes: resumeU8
          })
        ).then(function (res) {
          var b64 = "";
          if (res && res.bytes && res.bytes.length > 0) {
            var chars = [];
            for (var bi = 0; bi < res.bytes.length; bi++) {
              chars.push(String.fromCharCode(res.bytes[bi]));
            }
            b64 = typeof btoa === "function" ? btoa(chars.join("")) : "";
          }
          return {
            asset_id: res.assetId,
            sha256: res.sha256,
            size_bytes: res.sizeBytes,
            mime_type: res.mimeType,
            bytes_b64: b64,
            resolved_url: res.resolvedUrl,
            attempts: res.attempts,
            access: res.access
          };
        });
      }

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

  OgsWebGL_InvokeAsync__deps: ["$OgsWebGL_DispatchMethod", "$OgsWebGL_SendCallback", "$OgsWebGL_ExtractRawJsonField"],
  OgsWebGL_InvokeAsync: function (requestIdPtr, methodPtr, payloadJsonPtr, gameObjectNamePtr, callbackMethodPtr) {
    var requestId = UTF8ToString(requestIdPtr);
    var method = UTF8ToString(methodPtr);
    var payloadText = UTF8ToString(payloadJsonPtr);
    var gameObjectName = UTF8ToString(gameObjectNamePtr);
    var callbackMethod = UTF8ToString(callbackMethodPtr);

    var rawSavePayload = method === "savesPut" ? OgsWebGL_ExtractRawJsonField(payloadText, "payload") : null;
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
    if (
      method === "savesPut" &&
      payload &&
      typeof payload === "object" &&
      typeof payload.payload_json !== "string" &&
      typeof payload.payloadJson !== "string" &&
      typeof rawSavePayload === "string" &&
      rawSavePayload.charAt(0) === "{"
    ) {
      payload.__raw_payload_json = rawSavePayload;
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
