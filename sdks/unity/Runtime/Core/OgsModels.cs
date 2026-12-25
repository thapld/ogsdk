using System;
using System.Collections.Generic;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Canonical snake_case / OpenAPI JSON DTOs matching contracts/openapi/ogsdk-v1.yaml.
    /// Parsed and serialized via OgsMiniJson so Dictionary fields (art, audio, featureFlags)
    /// are preserved losslessly without UnityEngine.JsonUtility limitations.
    /// </summary>
    [Serializable]
    public sealed class OgsTargetScope
    {
        public string server_id = "default";
        public string role_id = "";
        public string content_ref = "";

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["server_id"] = string.IsNullOrEmpty(server_id) ? "default" : server_id
            };
            if (!string.IsNullOrEmpty(role_id)) d["role_id"] = role_id;
            if (!string.IsNullOrEmpty(content_ref)) d["content_ref"] = content_ref;
            return d;
        }
    }

    [Serializable]
    public sealed class OgsPlayerRoleReport
    {
        public string app_id = "";
        public string server_id = "default";
        public string server_name = "";
        public string role_id = "";
        public string role_name = "";
        public int role_level = 0;
        public int vip_level = 0;

        public Dictionary<string, object> ToDictionary()
        {
            return new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["app_id"] = app_id ?? "",
                ["server_id"] = server_id ?? "default",
                ["server_name"] = server_name ?? "",
                ["role_id"] = role_id ?? "",
                ["role_name"] = role_name ?? "",
                ["role_level"] = role_level,
                ["vip_level"] = vip_level
            };
        }
    }

    [Serializable]
    public sealed class OgsAuthTokenPair
    {
        public string access_token = "";
        public string refresh_token = "";
        public string token_type = "Bearer";
        public int expires_in = 900;
        public string openid = "";
        public string legacy_uid = "";

        public static OgsAuthTokenPair FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("Auth token pair response is null.");
            string accessToken = OgsJsonHelpers.GetRequiredString(dict, "access_token", "OgsAuthTokenPair");
            string openid = OgsJsonHelpers.GetRequiredString(dict, "openid", "OgsAuthTokenPair");
            return new OgsAuthTokenPair
            {
                access_token = accessToken,
                refresh_token = OgsJsonHelpers.GetString(dict, "refresh_token", ""),
                token_type = OgsJsonHelpers.GetString(dict, "token_type", "Bearer"),
                expires_in = OgsJsonHelpers.GetInt(dict, "expires_in", 900),
                openid = openid,
                legacy_uid = OgsJsonHelpers.GetString(dict, "legacy_uid", "")
            };
        }

        public override string ToString()
        {
            return $"OgsAuthTokenPair(openid={openid}, token_type={token_type}, expires_in={expires_in})";
        }
    }

    [Serializable]
    public sealed class OgsJwtClaims
    {
        public string iss = "";
        public string[] aud = Array.Empty<string>();
        public string sub = "";
        public string tenant_id = "";
        public string app_id = "";
        public string role = "";
        public int sv = 1;
        public bool is_guest = false;
        public int age = 0;
        public string legacy_uid = "";
        public long iat = 0;
        public long exp = 0;
    }

    [Serializable]
    public sealed class OgsPaymentPolicy
    {
        public string[] allowedMethods = Array.Empty<string>();
        public string walletOwnershipMode = "APP_OWNED_LEDGER";
    }

    [Serializable]
    public sealed class OgsAdPlacement
    {
        public string placementId = "";
        public string network = "";
        public int dailyCap = 0;
    }

    [Serializable]
    public sealed class OgsManifestUrls
    {
        public string i18n = "";
        public string fonts = "";
        public string art = "";
        public string audio = "";
    }

    [Serializable]
    public sealed class OgsRuntimeConfigResponse
    {
        public string tenantId = "";
        public string appId = "";
        public string configHash = "";
        public string buildProfile = "";
        public string[] authMethods = Array.Empty<string>();
        public OgsPaymentPolicy paymentPolicy = new OgsPaymentPolicy();
        public OgsAdPlacement[] adPlacements = Array.Empty<OgsAdPlacement>();
        public OgsManifestUrls manifestUrls = new OgsManifestUrls();
        public bool maintenance = false;
        public string minVersion = "";
        public bool forceUpdate = false;
        public Dictionary<string, object> featureFlags = new Dictionary<string, object>(StringComparer.Ordinal);

        public static OgsRuntimeConfigResponse FromDictionary(
            Dictionary<string, object> dict,
            IEnumerable<string> allowedProviders)
        {
            if (dict == null) throw new OgsValidationException("RuntimeConfig response is null.");
            string configHash = OgsJsonHelpers.GetString(dict, "configHash",
                OgsJsonHelpers.GetString(dict, "config_hash", ""));
            if (!string.IsNullOrEmpty(configHash))
            {
                OgsContractValidator.ValidateConfigHash(configHash);
            }

            var policyObj = OgsJsonHelpers.GetObject(dict, "paymentPolicy")
                ?? OgsJsonHelpers.GetObject(dict, "payment_policy");
            string[] rawMethods = policyObj != null
                ? OgsJsonHelpers.GetStringArray(policyObj, "allowedMethods")
                : Array.Empty<string>();
            if (rawMethods.Length == 0 && policyObj != null)
            {
                rawMethods = OgsJsonHelpers.GetStringArray(policyObj, "allowed_methods");
            }
            string[] filteredMethods = OgsContractValidator.FilterAllowedProviders(rawMethods, allowedProviders);

            var placementsList = new List<OgsAdPlacement>();
            var rawPlacements = OgsJsonHelpers.GetList(dict, "adPlacements")
                ?? OgsJsonHelpers.GetList(dict, "ad_placements");
            if (rawPlacements != null)
            {
                foreach (var item in rawPlacements)
                {
                    if (item is Dictionary<string, object> p)
                    {
                        placementsList.Add(new OgsAdPlacement
                        {
                            placementId = OgsJsonHelpers.GetString(p, "placementId", OgsJsonHelpers.GetString(p, "placement_id", "")),
                            network = OgsJsonHelpers.GetString(p, "network", ""),
                            dailyCap = OgsJsonHelpers.GetInt(p, "dailyCap", OgsJsonHelpers.GetInt(p, "daily_cap", 0))
                        });
                    }
                }
            }

            var urlsObj = OgsJsonHelpers.GetObject(dict, "manifestUrls")
                ?? OgsJsonHelpers.GetObject(dict, "manifest_urls");

            var flagsObj = OgsJsonHelpers.GetObject(dict, "featureFlags")
                ?? OgsJsonHelpers.GetObject(dict, "feature_flags");
            var flags = new Dictionary<string, object>(StringComparer.Ordinal);
            if (flagsObj != null)
            {
                foreach (var kv in flagsObj)
                {
                    flags[kv.Key] = kv.Value;
                }
            }

            return new OgsRuntimeConfigResponse
            {
                tenantId = OgsJsonHelpers.GetString(dict, "tenantId", OgsJsonHelpers.GetString(dict, "tenant_id", "")),
                appId = OgsJsonHelpers.GetString(dict, "appId", OgsJsonHelpers.GetString(dict, "app_id", "")),
                configHash = configHash,
                buildProfile = OgsJsonHelpers.GetString(dict, "buildProfile", OgsJsonHelpers.GetString(dict, "build_profile", "")),
                authMethods = OgsJsonHelpers.GetStringArray(dict, "authMethods"),
                paymentPolicy = new OgsPaymentPolicy
                {
                    allowedMethods = filteredMethods,
                    walletOwnershipMode = policyObj != null
                        ? OgsJsonHelpers.GetString(policyObj, "walletOwnershipMode",
                            OgsJsonHelpers.GetString(policyObj, "wallet_ownership_mode", "APP_OWNED_LEDGER"))
                        : "APP_OWNED_LEDGER"
                },
                adPlacements = placementsList.ToArray(),
                manifestUrls = new OgsManifestUrls
                {
                    i18n = OgsJsonHelpers.GetString(urlsObj, "i18n", ""),
                    fonts = OgsJsonHelpers.GetString(urlsObj, "fonts", ""),
                    art = OgsJsonHelpers.GetString(urlsObj, "art", ""),
                    audio = OgsJsonHelpers.GetString(urlsObj, "audio", "")
                },
                maintenance = OgsJsonHelpers.GetBool(dict, "maintenance", false),
                minVersion = OgsJsonHelpers.GetString(dict, "minVersion", OgsJsonHelpers.GetString(dict, "min_version", "")),
                forceUpdate = OgsJsonHelpers.GetBool(dict, "forceUpdate", OgsJsonHelpers.GetBool(dict, "force_update", false)),
                featureFlags = flags
            };
        }

        public Dictionary<string, object> ToDictionary()
        {
            var placements = new List<object>();
            if (adPlacements != null)
            {
                foreach (var p in adPlacements)
                {
                    placements.Add(new Dictionary<string, object>(StringComparer.Ordinal)
                    {
                        ["placementId"] = p.placementId ?? "",
                        ["network"] = p.network ?? "",
                        ["dailyCap"] = p.dailyCap
                    });
                }
            }
            return new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["tenantId"] = tenantId ?? "",
                ["appId"] = appId ?? "",
                ["configHash"] = configHash ?? "",
                ["buildProfile"] = buildProfile ?? "",
                ["authMethods"] = authMethods ?? Array.Empty<string>(),
                ["paymentPolicy"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["allowedMethods"] = paymentPolicy?.allowedMethods ?? Array.Empty<string>(),
                    ["walletOwnershipMode"] = paymentPolicy?.walletOwnershipMode ?? "APP_OWNED_LEDGER"
                },
                ["adPlacements"] = placements,
                ["manifestUrls"] = new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["i18n"] = manifestUrls?.i18n ?? "",
                    ["fonts"] = manifestUrls?.fonts ?? "",
                    ["art"] = manifestUrls?.art ?? "",
                    ["audio"] = manifestUrls?.audio ?? ""
                },
                ["maintenance"] = maintenance,
                ["minVersion"] = minVersion ?? "",
                ["forceUpdate"] = forceUpdate,
                ["featureFlags"] = featureFlags ?? new Dictionary<string, object>(StringComparer.Ordinal)
            };
        }
    }

    [Serializable]
    public sealed class OgsGameManifestFont
    {
        public string family = "";
        public string url = "";
        public string sha256 = "";
    }

    [Serializable]
    public sealed class OgsGameManifestSku
    {
        public string sku_id = "";
        public string currency = "";
        public string price_dec = "0";
    }

    [Serializable]
    public sealed class OgsGameManifestResponse
    {
        public string game_slug = "";
        public string tenant_id = "";
        public string locale = "en";
        public string config_hash = "";
        public OgsGameManifestFont[] fonts = Array.Empty<OgsGameManifestFont>();
        public string i18n = "";
        public Dictionary<string, string> art = new Dictionary<string, string>(StringComparer.Ordinal);
        public Dictionary<string, string> audio = new Dictionary<string, string>(StringComparer.Ordinal);
        public OgsGameManifestSku[] skus = Array.Empty<OgsGameManifestSku>();

        public static OgsGameManifestResponse FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("Game manifest response is null.");
            var fonts = new List<OgsGameManifestFont>();
            var rawFonts = OgsJsonHelpers.GetList(dict, "fonts");
            if (rawFonts != null)
            {
                foreach (var item in rawFonts)
                {
                    if (item is Dictionary<string, object> f)
                    {
                        fonts.Add(new OgsGameManifestFont
                        {
                            family = OgsJsonHelpers.GetString(f, "family", ""),
                            url = OgsJsonHelpers.GetString(f, "url", ""),
                            sha256 = OgsJsonHelpers.GetString(f, "sha256", "")
                        });
                    }
                }
            }

            var skus = new List<OgsGameManifestSku>();
            var rawSkus = OgsJsonHelpers.GetList(dict, "skus");
            if (rawSkus != null)
            {
                foreach (var item in rawSkus)
                {
                    if (item is Dictionary<string, object> s)
                    {
                        string priceDec = OgsJsonHelpers.GetRequiredString(s, "price_dec", "OgsGameManifestSku");
                        OgsDecimalAmount.Parse(priceDec);
                        skus.Add(new OgsGameManifestSku
                        {
                            sku_id = OgsJsonHelpers.GetString(s, "sku_id", ""),
                            currency = OgsJsonHelpers.GetString(s, "currency", ""),
                            price_dec = priceDec
                        });
                    }
                }
            }

            string configHash = OgsJsonHelpers.GetRequiredString(dict, "config_hash", "OgsGameManifestResponse");
            OgsContractValidator.ValidateConfigHash(configHash);

            return new OgsGameManifestResponse
            {
                game_slug = OgsJsonHelpers.GetString(dict, "game_slug", ""),
                tenant_id = OgsJsonHelpers.GetString(dict, "tenant_id", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                config_hash = configHash,
                fonts = fonts.ToArray(),
                i18n = OgsJsonHelpers.GetString(dict, "i18n", ""),
                art = OgsJsonHelpers.GetStringDictionary(dict, "art"),
                audio = OgsJsonHelpers.GetStringDictionary(dict, "audio"),
                skus = skus.ToArray()
            };
        }
    }

    [Serializable]
    public sealed class OgsPasskeyBeginResponse
    {
        public string challenge_id = "";
        public Dictionary<string, object> options = new Dictionary<string, object>(StringComparer.Ordinal);

        public static OgsPasskeyBeginResponse FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("Passkey begin response is null.");
            return new OgsPasskeyBeginResponse
            {
                challenge_id = OgsJsonHelpers.GetRequiredString(dict, "challenge_id", "OgsPasskeyBeginResponse"),
                options = OgsJsonHelpers.GetObject(dict, "options") ?? new Dictionary<string, object>(StringComparer.Ordinal)
            };
        }
    }

    [Serializable]
    public sealed class OgsPasskeyFinishRequest
    {
        public string challenge_id = "";
        public string tenant_id = "";
        public string app_id = "";
        public string label = "";
        public Dictionary<string, object> credential = new Dictionary<string, object>(StringComparer.Ordinal);

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["challenge_id"] = challenge_id ?? "",
                ["credential"] = credential ?? new Dictionary<string, object>(StringComparer.Ordinal)
            };
            if (!string.IsNullOrEmpty(tenant_id)) d["tenant_id"] = tenant_id;
            if (!string.IsNullOrEmpty(app_id)) d["app_id"] = app_id;
            if (!string.IsNullOrEmpty(label)) d["label"] = label;
            return d;
        }
    }

    [Serializable]
    public sealed class OgsPasskeySummary
    {
        public string credential_id = "";
        public string label = "";
        public string[] transports = Array.Empty<string>();
        public bool backup_eligible = false;
        public bool backup_state = false;
        public string created_at = "";
        public string last_used_at = "";

        public static OgsPasskeySummary FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("Passkey summary response is null.");
            return new OgsPasskeySummary
            {
                credential_id = OgsJsonHelpers.GetRequiredString(dict, "credential_id", "OgsPasskeySummary"),
                label = OgsJsonHelpers.GetString(dict, "label", ""),
                transports = OgsJsonHelpers.GetStringArray(dict, "transports"),
                backup_eligible = OgsJsonHelpers.GetBool(dict, "backup_eligible", false),
                backup_state = OgsJsonHelpers.GetBool(dict, "backup_state", false),
                created_at = OgsJsonHelpers.GetString(dict, "created_at", ""),
                last_used_at = OgsJsonHelpers.GetString(dict, "last_used_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsCheckoutSheetRequest
    {
        public string sku_id = "";
        public string build_profile = "";
        public string country_code = "";
        public OgsTargetScope target_scope;

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["sku_id"] = sku_id ?? "",
                ["build_profile"] = build_profile ?? "",
                ["country_code"] = country_code ?? ""
            };
            if (target_scope != null) d["target_scope"] = target_scope.ToDictionary();
            return d;
        }
    }

    [Serializable]
    public sealed class OgsCheckoutMethod
    {
        public string provider = "";
        public string display_name = "";
        public string flow_type = "";
    }

    [Serializable]
    public sealed class OgsCheckoutSheetResponse
    {
        public string sku_id = "";
        public string currency = "";
        public string price_dec = "0";
        public string build_profile = "";
        public OgsCheckoutMethod[] methods = Array.Empty<OgsCheckoutMethod>();

        public static OgsCheckoutSheetResponse FromDictionary(
            Dictionary<string, object> dict,
            IEnumerable<string> allowedProviders)
        {
            if (dict == null) throw new OgsValidationException("Checkout sheet response is null.");
            string priceDec = OgsJsonHelpers.GetRequiredString(dict, "price_dec", "OgsCheckoutSheetResponse");
            OgsDecimalAmount.Parse(priceDec);

            var allowed = new HashSet<string>(allowedProviders, StringComparer.Ordinal);
            var methods = new List<OgsCheckoutMethod>();
            var rawMethods = OgsJsonHelpers.GetList(dict, "methods");
            if (rawMethods != null)
            {
                foreach (var item in rawMethods)
                {
                    if (item is Dictionary<string, object> m)
                    {
                        string provider = OgsJsonHelpers.GetString(m, "provider", "");
                        if (allowed.Contains(provider))
                        {
                            methods.Add(new OgsCheckoutMethod
                            {
                                provider = provider,
                                display_name = OgsJsonHelpers.GetString(m, "display_name", ""),
                                flow_type = OgsJsonHelpers.GetString(m, "flow_type", "")
                            });
                        }
                    }
                }
            }

            return new OgsCheckoutSheetResponse
            {
                sku_id = OgsJsonHelpers.GetString(dict, "sku_id", ""),
                currency = OgsJsonHelpers.GetString(dict, "currency", ""),
                price_dec = priceDec,
                build_profile = OgsJsonHelpers.GetString(dict, "build_profile", ""),
                methods = methods.ToArray()
            };
        }
    }

    [Serializable]
    public sealed class OgsIapVerifyRequest
    {
        public string provider = "";
        public string sku_id = "";
        public string product_id = "";
        public string signed_transaction_jws = "";
        public string purchase_token = "";
        public OgsTargetScope target_scope;
        public string out_order_no = "";
        public string extras_params = "";

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["provider"] = provider ?? "",
                ["sku_id"] = sku_id ?? "",
                ["product_id"] = product_id ?? ""
            };
            if (!string.IsNullOrEmpty(signed_transaction_jws)) d["signed_transaction_jws"] = signed_transaction_jws;
            if (!string.IsNullOrEmpty(purchase_token)) d["purchase_token"] = purchase_token;
            if (target_scope != null) d["target_scope"] = target_scope.ToDictionary();
            if (!string.IsNullOrEmpty(out_order_no)) d["out_order_no"] = out_order_no;
            if (!string.IsNullOrEmpty(extras_params)) d["extras_params"] = extras_params;
            return d;
        }
    }

    [Serializable]
    public sealed class OgsBillingOrderResponse
    {
        public string external_order_id = "";
        public string status = "";
        public string sku_id = "";
        public string currency = "";
        public string gross_fiat_dec = "0";
        public string wallet_ownership_mode = "APP_OWNED_LEDGER";
        public string checkout_url = "";

        public static OgsBillingOrderResponse FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("Billing order response is null.");
            string grossFiatDec = OgsJsonHelpers.GetRequiredString(dict, "gross_fiat_dec", "OgsBillingOrderResponse");
            OgsDecimalAmount.Parse(grossFiatDec);
            return new OgsBillingOrderResponse
            {
                external_order_id = OgsJsonHelpers.GetRequiredString(dict, "external_order_id", "OgsBillingOrderResponse"),
                status = OgsJsonHelpers.GetString(dict, "status", ""),
                sku_id = OgsJsonHelpers.GetString(dict, "sku_id", ""),
                currency = OgsJsonHelpers.GetString(dict, "currency", ""),
                gross_fiat_dec = grossFiatDec,
                wallet_ownership_mode = OgsJsonHelpers.GetString(dict, "wallet_ownership_mode", "APP_OWNED_LEDGER"),
                checkout_url = OgsJsonHelpers.GetString(dict, "checkout_url", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsAdIntentRequest
    {
        public string placement_id = "";
        public OgsTargetScope target_scope;

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["placement_id"] = placement_id ?? ""
            };
            if (target_scope != null) d["target_scope"] = target_scope.ToDictionary();
            return d;
        }
    }

    [Serializable]
    public sealed class OgsAdIntentResponse
    {
        public string intent_id = "";
        public string placement_id = "";
        public string expires_at = "";

        public static OgsAdIntentResponse FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("Ad intent response is null.");
            return new OgsAdIntentResponse
            {
                intent_id = OgsJsonHelpers.GetRequiredString(dict, "intent_id", "OgsAdIntentResponse"),
                placement_id = OgsJsonHelpers.GetRequiredString(dict, "placement_id", "OgsAdIntentResponse"),
                expires_at = OgsJsonHelpers.GetString(dict, "expires_at", "")
            };
        }
    }

    // --- Wave 7A / 7B Game Services DTOs (1:1 with contracts/openapi/ogsdk-v1.yaml) ---

    [Serializable]
    public sealed class OgsRewardItem
    {
        public string type = "";
        public string currency = "";
        public string amount_dec = "";
        public string item_id = "";
        public long quantity = 0;

        public static OgsRewardItem FromDictionary(Dictionary<string, object> dict)
        {
            string type = OgsJsonHelpers.GetRequiredString(dict, "type", "OgsRewardItem");
            string amountDec = OgsJsonHelpers.GetString(dict, "amount_dec", "");
            if (string.Equals(type, "CURRENCY", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(amountDec))
            {
                OgsDecimalAmount.Parse(amountDec);
            }
            return new OgsRewardItem
            {
                type = type,
                currency = OgsJsonHelpers.GetString(dict, "currency", ""),
                amount_dec = amountDec,
                item_id = OgsJsonHelpers.GetString(dict, "item_id", ""),
                quantity = OgsJsonHelpers.GetLong(dict, "quantity", 0)
            };
        }

        public static OgsRewardItem[] FromList(List<object> list)
        {
            if (list == null) return Array.Empty<OgsRewardItem>();
            var outList = new List<OgsRewardItem>(list.Count);
            foreach (var item in list)
            {
                if (item is Dictionary<string, object> d) outList.Add(FromDictionary(d));
            }
            return outList.ToArray();
        }
    }

    [Serializable]
    public sealed class OgsPlayerBalance
    {
        public string currency = "";
        public string balance_dec = "0";

        public static OgsPlayerBalance FromDictionary(Dictionary<string, object> dict)
        {
            string bal = OgsJsonHelpers.GetRequiredString(dict, "balance_dec", "OgsPlayerBalance");
            OgsDecimalAmount.Parse(bal);
            return new OgsPlayerBalance
            {
                currency = OgsJsonHelpers.GetRequiredString(dict, "currency", "OgsPlayerBalance"),
                balance_dec = bal
            };
        }
    }

    [Serializable]
    public sealed class OgsPlayerProfile
    {
        public string openid = "";
        public string tenant_id = "";
        public string app_id = "";
        public string display_name = "";
        public string avatar_url = "";
        public string locale = "en";
        public string[] linked_providers = Array.Empty<string>();
        public bool mfa_enabled = false;
        public OgsPlayerRoleReport[] roles = Array.Empty<OgsPlayerRoleReport>();
        public OgsPlayerBalance[] balances = Array.Empty<OgsPlayerBalance>();

        public static OgsPlayerProfile FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("PlayerProfile response is null.");
            var roles = new List<OgsPlayerRoleReport>();
            var rawRoles = OgsJsonHelpers.GetList(dict, "roles");
            if (rawRoles != null)
            {
                foreach (var r in rawRoles)
                {
                    if (r is Dictionary<string, object> rd)
                    {
                        roles.Add(new OgsPlayerRoleReport
                        {
                            app_id = OgsJsonHelpers.GetString(rd, "app_id", ""),
                            server_id = OgsJsonHelpers.GetString(rd, "server_id", "default"),
                            server_name = OgsJsonHelpers.GetString(rd, "server_name", ""),
                            role_id = OgsJsonHelpers.GetString(rd, "role_id", ""),
                            role_name = OgsJsonHelpers.GetString(rd, "role_name", ""),
                            role_level = OgsJsonHelpers.GetInt(rd, "role_level", 0),
                            vip_level = OgsJsonHelpers.GetInt(rd, "vip_level", 0)
                        });
                    }
                }
            }
            var balances = new List<OgsPlayerBalance>();
            var rawBal = OgsJsonHelpers.GetList(dict, "balances");
            if (rawBal != null)
            {
                foreach (var b in rawBal)
                {
                    if (b is Dictionary<string, object> bd) balances.Add(OgsPlayerBalance.FromDictionary(bd));
                }
            }
            return new OgsPlayerProfile
            {
                openid = OgsJsonHelpers.GetRequiredString(dict, "openid", "OgsPlayerProfile"),
                tenant_id = OgsJsonHelpers.GetString(dict, "tenant_id", ""),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", ""),
                display_name = OgsJsonHelpers.GetString(dict, "display_name", ""),
                avatar_url = OgsJsonHelpers.GetString(dict, "avatar_url", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                linked_providers = OgsJsonHelpers.GetStringArray(dict, "linked_providers"),
                mfa_enabled = OgsJsonHelpers.GetBool(dict, "mfa_enabled", false),
                roles = roles.ToArray(),
                balances = balances.ToArray()
            };
        }
    }

    [Serializable]
    public sealed class OgsUpdateProfileRequest
    {
        public string display_name;
        public string avatar_url;
        public string locale;
        public Dictionary<string, object> metadata;

        public Dictionary<string, object> ToDictionary()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal);
            if (display_name != null) d["display_name"] = display_name;
            if (avatar_url != null) d["avatar_url"] = avatar_url;
            if (locale != null) d["locale"] = locale;
            if (metadata != null) d["metadata"] = metadata;
            return d;
        }
    }

    [Serializable]
    public sealed class OgsPlayerRolesListResponse
    {
        public string openid = "";
        public string app_id = "";
        public OgsPlayerRoleReport[] roles = Array.Empty<OgsPlayerRoleReport>();

        public static OgsPlayerRolesListResponse FromDictionary(Dictionary<string, object> dict)
        {
            var roles = new List<OgsPlayerRoleReport>();
            var rawRoles = OgsJsonHelpers.GetList(dict, "roles");
            if (rawRoles != null)
            {
                foreach (var r in rawRoles)
                {
                    if (r is Dictionary<string, object> rd)
                    {
                        roles.Add(new OgsPlayerRoleReport
                        {
                            app_id = OgsJsonHelpers.GetString(rd, "app_id", ""),
                            server_id = OgsJsonHelpers.GetString(rd, "server_id", "default"),
                            server_name = OgsJsonHelpers.GetString(rd, "server_name", ""),
                            role_id = OgsJsonHelpers.GetString(rd, "role_id", ""),
                            role_name = OgsJsonHelpers.GetString(rd, "role_name", ""),
                            role_level = OgsJsonHelpers.GetInt(rd, "role_level", 0),
                            vip_level = OgsJsonHelpers.GetInt(rd, "vip_level", 0)
                        });
                    }
                }
            }
            return new OgsPlayerRolesListResponse
            {
                openid = OgsJsonHelpers.GetString(dict, "openid", ""),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", ""),
                roles = roles.ToArray()
            };
        }
    }

    [Serializable]
    public sealed class OgsCloudSaveSummary
    {
        public string slot_key = "";
        public long revision = 0;
        public string payload_sha256 = "";
        public int size_bytes = 0;
        public string updated_at = "";

        public static OgsCloudSaveSummary FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsCloudSaveSummary
            {
                slot_key = OgsJsonHelpers.GetRequiredString(dict, "slot_key", "OgsCloudSaveSummary"),
                revision = OgsJsonHelpers.GetLong(dict, "revision", 0),
                payload_sha256 = OgsJsonHelpers.GetString(dict, "payload_sha256", ""),
                size_bytes = OgsJsonHelpers.GetInt(dict, "size_bytes", 0),
                updated_at = OgsJsonHelpers.GetString(dict, "updated_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsCloudSaveSlot
    {
        public string slot_key = "";
        public long revision = 0;
        public Dictionary<string, object> payload = new Dictionary<string, object>(StringComparer.Ordinal);
        public string payload_json = "{}";
        public string payload_sha256 = "";
        public int size_bytes = 0;
        public string updated_at = "";

        public static OgsCloudSaveSlot FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) throw new OgsValidationException("CloudSaveSlot response is null.");
            string rawPayloadJson = OgsJsonHelpers.GetString(dict, "payload_json", "");
            Dictionary<string, object> payloadObj;
            if (!string.IsNullOrEmpty(rawPayloadJson))
            {
                payloadObj = OgsMiniJson.DeserializeObject(rawPayloadJson) ?? new Dictionary<string, object>(StringComparer.Ordinal);
            }
            else
            {
                payloadObj = OgsJsonHelpers.GetObject(dict, "payload") ?? new Dictionary<string, object>(StringComparer.Ordinal);
                rawPayloadJson = OgsMiniJson.Serialize(payloadObj);
            }
            return new OgsCloudSaveSlot
            {
                slot_key = OgsJsonHelpers.GetRequiredString(dict, "slot_key", "OgsCloudSaveSlot"),
                revision = OgsJsonHelpers.GetLong(dict, "revision", 0),
                payload = payloadObj,
                payload_json = rawPayloadJson,
                payload_sha256 = OgsJsonHelpers.GetString(dict, "payload_sha256", ""),
                size_bytes = OgsJsonHelpers.GetInt(dict, "size_bytes", 0),
                updated_at = OgsJsonHelpers.GetString(dict, "updated_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsCatalogItemView
    {
        public string offer_id = "";
        public string sku_id = "";
        public string title = "";
        public string art_slot = "";
        public string currency = "";
        public string price_dec = "0";
        public string[] tags = Array.Empty<string>();
        public OgsRewardItem[] rewards = Array.Empty<OgsRewardItem>();
        public int max_per_user = 0;
        public bool store_safe = false;
        public string starts_at = "";
        public string expires_at = "";

        public static OgsCatalogItemView FromDictionary(Dictionary<string, object> dict)
        {
            string priceDec = OgsJsonHelpers.GetRequiredString(dict, "price_dec", "OgsCatalogItemView");
            OgsDecimalAmount.Parse(priceDec);
            return new OgsCatalogItemView
            {
                offer_id = OgsJsonHelpers.GetRequiredString(dict, "offer_id", "OgsCatalogItemView"),
                sku_id = OgsJsonHelpers.GetString(dict, "sku_id", ""),
                title = OgsJsonHelpers.GetString(dict, "title", ""),
                art_slot = OgsJsonHelpers.GetString(dict, "art_slot", ""),
                currency = OgsJsonHelpers.GetString(dict, "currency", ""),
                price_dec = priceDec,
                tags = OgsJsonHelpers.GetStringArray(dict, "tags"),
                rewards = OgsRewardItem.FromList(OgsJsonHelpers.GetList(dict, "rewards")),
                max_per_user = OgsJsonHelpers.GetInt(dict, "max_per_user", 0),
                store_safe = OgsJsonHelpers.GetBool(dict, "store_safe", false),
                starts_at = OgsJsonHelpers.GetString(dict, "starts_at", ""),
                expires_at = OgsJsonHelpers.GetString(dict, "expires_at", "")
            };
        }

        public static OgsCatalogItemView[] FromList(List<object> list)
        {
            if (list == null) return Array.Empty<OgsCatalogItemView>();
            var outList = new List<OgsCatalogItemView>(list.Count);
            foreach (var item in list)
            {
                if (item is Dictionary<string, object> d) outList.Add(FromDictionary(d));
            }
            return outList.ToArray();
        }
    }

    [Serializable]
    public sealed class OgsCatalogItemsResponse
    {
        public string build_profile = "";
        public string locale = "en";
        public OgsCatalogItemView[] items = Array.Empty<OgsCatalogItemView>();

        public static OgsCatalogItemsResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsCatalogItemsResponse
            {
                build_profile = OgsJsonHelpers.GetString(dict, "build_profile", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                items = OgsCatalogItemView.FromList(OgsJsonHelpers.GetList(dict, "items"))
            };
        }
    }

    [Serializable]
    public sealed class OgsCheckinDayReward
    {
        public int day = 0;
        public OgsRewardItem[] rewards = Array.Empty<OgsRewardItem>();
    }

    [Serializable]
    public sealed class OgsCheckinStatusView
    {
        public string cycle_key = "";
        public OgsCheckinDayReward[] days = Array.Empty<OgsCheckinDayReward>();
        public int[] claimed_days = Array.Empty<int>();
        public int current_streak = 0;
        public bool can_claim_today = false;
        public int next_day = 0;
        public string last_claimed_at = "";

        public static OgsCheckinStatusView FromDictionary(Dictionary<string, object> dict)
        {
            if (dict == null) return null;
            var days = new List<OgsCheckinDayReward>();
            var rawDays = OgsJsonHelpers.GetList(dict, "days");
            if (rawDays != null)
            {
                foreach (var d in rawDays)
                {
                    if (d is Dictionary<string, object> dd)
                    {
                        days.Add(new OgsCheckinDayReward
                        {
                            day = OgsJsonHelpers.GetInt(dd, "day", 0),
                            rewards = OgsRewardItem.FromList(OgsJsonHelpers.GetList(dd, "rewards"))
                        });
                    }
                }
            }
            var claimed = new List<int>();
            var rawClaimed = OgsJsonHelpers.GetList(dict, "claimed_days");
            if (rawClaimed != null)
            {
                foreach (var c in rawClaimed)
                {
                    if (c is long l) claimed.Add((int)l);
                    else if (c is int i) claimed.Add(i);
                }
            }
            return new OgsCheckinStatusView
            {
                cycle_key = OgsJsonHelpers.GetString(dict, "cycle_key", ""),
                days = days.ToArray(),
                claimed_days = claimed.ToArray(),
                current_streak = OgsJsonHelpers.GetInt(dict, "current_streak", 0),
                can_claim_today = OgsJsonHelpers.GetBool(dict, "can_claim_today", false),
                next_day = OgsJsonHelpers.GetInt(dict, "next_day", 0),
                last_claimed_at = OgsJsonHelpers.GetString(dict, "last_claimed_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsLiveOpsOffersResponse
    {
        public string build_profile = "";
        public string locale = "en";
        public OgsCatalogItemView[] offers = Array.Empty<OgsCatalogItemView>();
        public OgsCheckinStatusView checkin;

        public static OgsLiveOpsOffersResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsLiveOpsOffersResponse
            {
                build_profile = OgsJsonHelpers.GetString(dict, "build_profile", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                offers = OgsCatalogItemView.FromList(OgsJsonHelpers.GetList(dict, "offers")),
                checkin = OgsCheckinStatusView.FromDictionary(OgsJsonHelpers.GetObject(dict, "checkin"))
            };
        }
    }

    [Serializable]
    public sealed class OgsClaimCheckinResponse
    {
        public string cycle_key = "";
        public int day = 0;
        public int streak_count = 0;
        public OgsRewardItem[] rewards = Array.Empty<OgsRewardItem>();
        public string ledger_tx_id = "";
        public string claimed_at = "";

        public static OgsClaimCheckinResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsClaimCheckinResponse
            {
                cycle_key = OgsJsonHelpers.GetString(dict, "cycle_key", ""),
                day = OgsJsonHelpers.GetInt(dict, "day", 0),
                streak_count = OgsJsonHelpers.GetInt(dict, "streak_count", 0),
                rewards = OgsRewardItem.FromList(OgsJsonHelpers.GetList(dict, "rewards")),
                ledger_tx_id = OgsJsonHelpers.GetString(dict, "ledger_tx_id", ""),
                claimed_at = OgsJsonHelpers.GetString(dict, "claimed_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsRedeemPromoResponse
    {
        public string redemption_id = "";
        public string code_prefix = "";
        public OgsRewardItem[] rewards = Array.Empty<OgsRewardItem>();
        public string ledger_tx_id = "";
        public string redeemed_at = "";

        public static OgsRedeemPromoResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsRedeemPromoResponse
            {
                redemption_id = OgsJsonHelpers.GetString(dict, "redemption_id", ""),
                code_prefix = OgsJsonHelpers.GetString(dict, "code_prefix", ""),
                rewards = OgsRewardItem.FromList(OgsJsonHelpers.GetList(dict, "rewards")),
                ledger_tx_id = OgsJsonHelpers.GetString(dict, "ledger_tx_id", ""),
                redeemed_at = OgsJsonHelpers.GetString(dict, "redeemed_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsMailMessage
    {
        public string mail_id = "";
        public string tenant_id = "";
        public string app_id = "";
        public string openid = "";
        public string title = "";
        public string body = "";
        public OgsRewardItem[] attachments = Array.Empty<OgsRewardItem>();
        public string expires_at = "";
        public string read_at = "";
        public string claimed_at = "";
        public string claim_tx_id = "";
        public string settlement_state = "";
        public string created_at = "";

        public static OgsMailMessage FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsMailMessage
            {
                mail_id = OgsJsonHelpers.GetRequiredString(dict, "mail_id", "OgsMailMessage"),
                tenant_id = OgsJsonHelpers.GetString(dict, "tenant_id", ""),
                app_id = OgsJsonHelpers.GetString(dict, "app_id", ""),
                openid = OgsJsonHelpers.GetString(dict, "openid", ""),
                title = OgsJsonHelpers.GetString(dict, "title", ""),
                body = OgsJsonHelpers.GetString(dict, "body", ""),
                attachments = OgsRewardItem.FromList(OgsJsonHelpers.GetList(dict, "attachments")),
                expires_at = OgsJsonHelpers.GetString(dict, "expires_at", ""),
                read_at = OgsJsonHelpers.GetString(dict, "read_at", ""),
                claimed_at = OgsJsonHelpers.GetString(dict, "claimed_at", ""),
                claim_tx_id = OgsJsonHelpers.GetString(dict, "claim_tx_id", ""),
                settlement_state = OgsJsonHelpers.GetString(dict, "settlement_state", ""),
                created_at = OgsJsonHelpers.GetString(dict, "created_at", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsClaimMailResponse
    {
        public string mail_id = "";
        public string claimed_at = "";
        public OgsRewardItem[] rewards = Array.Empty<OgsRewardItem>();
        public string ledger_tx_id = "";

        public static OgsClaimMailResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsClaimMailResponse
            {
                mail_id = OgsJsonHelpers.GetRequiredString(dict, "mail_id", "OgsClaimMailResponse"),
                claimed_at = OgsJsonHelpers.GetString(dict, "claimed_at", ""),
                rewards = OgsRewardItem.FromList(OgsJsonHelpers.GetList(dict, "rewards")),
                ledger_tx_id = OgsJsonHelpers.GetString(dict, "ledger_tx_id", "")
            };
        }
    }

    [Serializable]
    public sealed class OgsSubmitScoreOptions
    {
        public string season_id;
        public string nonce;
        public string proof_hmac;
        public Dictionary<string, object> metadata;
    }

    [Serializable]
    public sealed class OgsSubmitScoreResponse
    {
        public string board_key = "";
        public string season_id = "";
        public bool accepted = false;
        public long best_score = 0;
        public bool improved = false;
        public long rank = 0;

        public static OgsSubmitScoreResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsSubmitScoreResponse
            {
                board_key = OgsJsonHelpers.GetString(dict, "board_key", ""),
                season_id = OgsJsonHelpers.GetString(dict, "season_id", ""),
                accepted = OgsJsonHelpers.GetBool(dict, "accepted", false),
                best_score = OgsJsonHelpers.GetLong(dict, "best_score", 0),
                improved = OgsJsonHelpers.GetBool(dict, "improved", false),
                rank = OgsJsonHelpers.GetLong(dict, "rank", 0)
            };
        }
    }

    [Serializable]
    public sealed class OgsLeaderboardEntryView
    {
        public long rank = 0;
        public string openid = "";
        public string display_name = "";
        public long score = 0;
        public int duration_sec = 0;
        public string submitted_at = "";
    }

    [Serializable]
    public sealed class OgsLeaderboardMeView
    {
        public long rank = 0;
        public long score = 0;
        public long total_players = 0;
    }

    [Serializable]
    public sealed class OgsLeaderboardResponse
    {
        public string board_key = "";
        public string season_id = "";
        public OgsLeaderboardEntryView[] entries = Array.Empty<OgsLeaderboardEntryView>();
        public OgsLeaderboardMeView me = new OgsLeaderboardMeView();

        public static OgsLeaderboardResponse FromDictionary(Dictionary<string, object> dict)
        {
            var entries = new List<OgsLeaderboardEntryView>();
            var rawEntries = OgsJsonHelpers.GetList(dict, "entries");
            if (rawEntries != null)
            {
                foreach (var e in rawEntries)
                {
                    if (e is Dictionary<string, object> ed)
                    {
                        entries.Add(new OgsLeaderboardEntryView
                        {
                            rank = OgsJsonHelpers.GetLong(ed, "rank", 0),
                            openid = OgsJsonHelpers.GetString(ed, "openid", ""),
                            display_name = OgsJsonHelpers.GetString(ed, "display_name", ""),
                            score = OgsJsonHelpers.GetLong(ed, "score", 0),
                            duration_sec = OgsJsonHelpers.GetInt(ed, "duration_sec", 0),
                            submitted_at = OgsJsonHelpers.GetString(ed, "submitted_at", "")
                        });
                    }
                }
            }
            var meObj = OgsJsonHelpers.GetObject(dict, "me");
            return new OgsLeaderboardResponse
            {
                board_key = OgsJsonHelpers.GetString(dict, "board_key", ""),
                season_id = OgsJsonHelpers.GetString(dict, "season_id", ""),
                entries = entries.ToArray(),
                me = new OgsLeaderboardMeView
                {
                    rank = OgsJsonHelpers.GetLong(meObj, "rank", 0),
                    score = OgsJsonHelpers.GetLong(meObj, "score", 0),
                    total_players = OgsJsonHelpers.GetLong(meObj, "total_players", 0)
                }
            };
        }
    }

    [Serializable]
    public sealed class OgsAnalyticsIngestResponse
    {
        public int accepted = 0;

        public static OgsAnalyticsIngestResponse FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsAnalyticsIngestResponse { accepted = OgsJsonHelpers.GetInt(dict, "accepted", 0) };
        }
    }

    [Serializable]
    public sealed class OgsArtManifestResult
    {
        public Dictionary<string, string> art = new Dictionary<string, string>(StringComparer.Ordinal);
        public OgsManifestUrls manifestUrls;
        public string configHash = "";
        public string etag = "";
        public string locale = "en";
        public bool notModified = false;

        public static OgsArtManifestResult FromDictionary(Dictionary<string, object> dict)
        {
            var urlsObj = OgsJsonHelpers.GetObject(dict, "manifest_urls") ?? OgsJsonHelpers.GetObject(dict, "manifestUrls");
            return new OgsArtManifestResult
            {
                art = OgsJsonHelpers.GetStringDictionary(dict, "art"),
                manifestUrls = urlsObj == null ? null : new OgsManifestUrls
                {
                    i18n = OgsJsonHelpers.GetString(urlsObj, "i18n", ""),
                    fonts = OgsJsonHelpers.GetString(urlsObj, "fonts", ""),
                    art = OgsJsonHelpers.GetString(urlsObj, "art", ""),
                    audio = OgsJsonHelpers.GetString(urlsObj, "audio", "")
                },
                configHash = OgsJsonHelpers.GetString(dict, "config_hash", OgsJsonHelpers.GetString(dict, "configHash", "")),
                etag = OgsJsonHelpers.GetString(dict, "etag", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                notModified = OgsJsonHelpers.GetBool(dict, "not_modified", OgsJsonHelpers.GetBool(dict, "notModified", false))
            };
        }
    }

    [Serializable]
    public sealed class OgsLocaleFontsResult
    {
        public OgsGameManifestFont[] fonts = Array.Empty<OgsGameManifestFont>();
        public string manifestUrl = "";
        public string configHash = "";
        public string etag = "";
        public string locale = "en";
        public bool notModified = false;

        public static OgsLocaleFontsResult FromDictionary(Dictionary<string, object> dict)
        {
            var fonts = new List<OgsGameManifestFont>();
            var rawFonts = OgsJsonHelpers.GetList(dict, "fonts");
            if (rawFonts != null)
            {
                foreach (var f in rawFonts)
                {
                    if (f is Dictionary<string, object> fd)
                    {
                        fonts.Add(new OgsGameManifestFont
                        {
                            family = OgsJsonHelpers.GetString(fd, "family", ""),
                            url = OgsJsonHelpers.GetString(fd, "url", ""),
                            sha256 = OgsJsonHelpers.GetString(fd, "sha256", "")
                        });
                    }
                }
            }
            return new OgsLocaleFontsResult
            {
                fonts = fonts.ToArray(),
                manifestUrl = OgsJsonHelpers.GetString(dict, "manifest_url", OgsJsonHelpers.GetString(dict, "manifestUrl", "")),
                configHash = OgsJsonHelpers.GetString(dict, "config_hash", OgsJsonHelpers.GetString(dict, "configHash", "")),
                etag = OgsJsonHelpers.GetString(dict, "etag", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                notModified = OgsJsonHelpers.GetBool(dict, "not_modified", OgsJsonHelpers.GetBool(dict, "notModified", false))
            };
        }
    }

    [Serializable]
    public sealed class OgsI18nBundleResult
    {
        public Dictionary<string, string> i18n = new Dictionary<string, string>(StringComparer.Ordinal);
        public string manifestUrl = "";
        public string configHash = "";
        public string etag = "";
        public string locale = "en";
        public bool notModified = false;

        public static OgsI18nBundleResult FromDictionary(Dictionary<string, object> dict)
        {
            return new OgsI18nBundleResult
            {
                i18n = OgsJsonHelpers.GetStringDictionary(dict, "i18n"),
                manifestUrl = OgsJsonHelpers.GetString(dict, "manifest_url", OgsJsonHelpers.GetString(dict, "manifestUrl", "")),
                configHash = OgsJsonHelpers.GetString(dict, "config_hash", OgsJsonHelpers.GetString(dict, "configHash", "")),
                etag = OgsJsonHelpers.GetString(dict, "etag", ""),
                locale = OgsJsonHelpers.GetString(dict, "locale", "en"),
                notModified = OgsJsonHelpers.GetBool(dict, "not_modified", OgsJsonHelpers.GetBool(dict, "notModified", false))
            };
        }
    }
}
