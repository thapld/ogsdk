package com.ogsstudio.sdk

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URLEncoder
import java.util.Locale

// ----------------------------------------------------------------------------
// Wave 7A / 7B Game Services DTOs (1:1 with contracts/openapi/ogsdk-v1.yaml)
// Android API 24+ compatible, strictly zero non-store tokens.
// ----------------------------------------------------------------------------

data class OgsRewardItem @JvmOverloads constructor(
    val type: String,
    val currency: String? = null,
    val amountDec: String? = null,
    val itemId: String? = null,
    val quantity: Long? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("type", type)
        currency?.let { put("currency", it) }
        amountDec?.let { put("amount_dec", it) }
        itemId?.let { put("item_id", it) }
        quantity?.let { put("quantity", it) }
    }
}

data class OgsPlayerBalance(
    val currency: String,
    val balanceDec: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("currency", currency)
        .put("balance_dec", balanceDec)
}

data class OgsPlayerProfile(
    val openid: String,
    val tenantId: String,
    val appId: String,
    val displayName: String,
    val avatarUrl: String,
    val locale: String,
    val linkedProviders: List<String>,
    val mfaEnabled: Boolean,
    val roles: List<OgsPlayerRole>,
    val balances: List<OgsPlayerBalance>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("openid", openid)
        put("tenant_id", tenantId)
        put("app_id", appId)
        put("display_name", displayName)
        put("avatar_url", avatarUrl)
        put("locale", locale)
        put("linked_providers", JSONArray(linkedProviders))
        put("mfa_enabled", mfaEnabled)
        val rolesArr = JSONArray()
        for (r in roles) rolesArr.put(r.toJson())
        put("roles", rolesArr)
        val balArr = JSONArray()
        for (b in balances) balArr.put(b.toJson())
        put("balances", balArr)
    }
}

data class OgsUpdateProfileRequest @JvmOverloads constructor(
    val displayName: String? = null,
    val avatarUrl: String? = null,
    val locale: String? = null,
    val metadataJson: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        displayName?.let { put("display_name", it) }
        avatarUrl?.let { put("avatar_url", it) }
        locale?.let { put("locale", it) }
        metadataJson?.takeIf { it.isNotBlank() }?.let { put("metadata", JSONObject(it)) }
    }
}

data class OgsPlayerRolesList(
    val openid: String,
    val appId: String,
    val roles: List<OgsPlayerRole>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("openid", openid)
        put("app_id", appId)
        val arr = JSONArray()
        for (r in roles) arr.put(r.toJson())
        put("roles", arr)
    }
}

data class OgsCloudSaveSummary(
    val slotKey: String,
    val revision: Long,
    val payloadSha256: String,
    val sizeBytes: Int,
    val updatedAt: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("slot_key", slotKey)
        .put("revision", revision)
        .put("payload_sha256", payloadSha256)
        .put("size_bytes", sizeBytes)
        .put("updated_at", updatedAt)
}

data class OgsCloudSaveSlot(
    val slotKey: String,
    val revision: Long,
    val payloadJson: String,
    val payloadSha256: String,
    val sizeBytes: Int,
    val updatedAt: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("slot_key", slotKey)
        .put("revision", revision)
        .put("payload", JSONObject(payloadJson))
        .put("payload_sha256", payloadSha256)
        .put("size_bytes", sizeBytes)
        .put("updated_at", updatedAt)
}

data class OgsCatalogItem @JvmOverloads constructor(
    val offerId: String,
    val skuId: String? = null,
    val title: String,
    val artSlot: String? = null,
    val currency: String,
    val priceDec: String,
    val tags: List<String>,
    val rewards: List<OgsRewardItem>,
    val maxPerUser: Int,
    val storeSafe: Boolean,
    val startsAt: String? = null,
    val expiresAt: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("offer_id", offerId)
        skuId?.let { put("sku_id", it) }
        put("title", title)
        artSlot?.let { put("art_slot", it) }
        put("currency", currency)
        put("price_dec", priceDec)
        put("tags", JSONArray(tags))
        val rwArr = JSONArray()
        for (r in rewards) rwArr.put(r.toJson())
        put("rewards", rwArr)
        put("max_per_user", maxPerUser)
        put("store_safe", storeSafe)
        startsAt?.let { put("starts_at", it) }
        expiresAt?.let { put("expires_at", it) }
    }
}

data class OgsCatalogItemsResponse(
    val buildProfile: String,
    val locale: String,
    val items: List<OgsCatalogItem>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("build_profile", buildProfile)
        put("locale", locale)
        val arr = JSONArray()
        for (i in items) arr.put(i.toJson())
        put("items", arr)
    }
}

data class OgsCheckinDayReward(
    val day: Int,
    val rewards: List<OgsRewardItem>
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("day", day)
        val arr = JSONArray()
        for (r in rewards) arr.put(r.toJson())
        put("rewards", arr)
    }
}

data class OgsCheckinStatus @JvmOverloads constructor(
    val cycleKey: String,
    val days: List<OgsCheckinDayReward>,
    val claimedDays: List<Int>,
    val currentStreak: Int,
    val canClaimToday: Boolean,
    val nextDay: Int,
    val lastClaimedAt: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("cycle_key", cycleKey)
        val daysArr = JSONArray()
        for (d in days) daysArr.put(d.toJson())
        put("days", daysArr)
        val claimedArr = JSONArray()
        for (c in claimedDays) claimedArr.put(c)
        put("claimed_days", claimedArr)
        put("current_streak", currentStreak)
        put("can_claim_today", canClaimToday)
        put("next_day", nextDay)
        lastClaimedAt?.let { put("last_claimed_at", it) }
    }
}

data class OgsLiveOpsOffersResponse @JvmOverloads constructor(
    val buildProfile: String,
    val locale: String,
    val offers: List<OgsCatalogItem>,
    val checkin: OgsCheckinStatus? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("build_profile", buildProfile)
        put("locale", locale)
        val arr = JSONArray()
        for (o in offers) arr.put(o.toJson())
        put("offers", arr)
        checkin?.let { put("checkin", it.toJson()) }
    }
}

data class OgsClaimCheckinResponse @JvmOverloads constructor(
    val cycleKey: String,
    val day: Int,
    val streakCount: Int,
    val rewards: List<OgsRewardItem>,
    val ledgerTxId: String? = null,
    val claimedAt: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("cycle_key", cycleKey)
        put("day", day)
        put("streak_count", streakCount)
        val arr = JSONArray()
        for (r in rewards) arr.put(r.toJson())
        put("rewards", arr)
        ledgerTxId?.let { put("ledger_tx_id", it) }
        put("claimed_at", claimedAt)
    }
}

data class OgsRedeemPromoResponse @JvmOverloads constructor(
    val redemptionId: String,
    val codePrefix: String? = null,
    val rewards: List<OgsRewardItem>,
    val ledgerTxId: String? = null,
    val redeemedAt: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("redemption_id", redemptionId)
        codePrefix?.let { put("code_prefix", it) }
        val arr = JSONArray()
        for (r in rewards) arr.put(r.toJson())
        put("rewards", arr)
        ledgerTxId?.let { put("ledger_tx_id", it) }
        put("redeemed_at", redeemedAt)
    }
}

data class OgsMailMessage @JvmOverloads constructor(
    val mailId: String,
    val tenantId: String,
    val appId: String,
    val openid: String,
    val title: String,
    val body: String,
    val attachments: List<OgsRewardItem>,
    val expiresAt: String? = null,
    val readAt: String? = null,
    val claimedAt: String? = null,
    val claimTxId: String? = null,
    val settlementState: String? = null,
    val createdAt: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("mail_id", mailId)
        put("tenant_id", tenantId)
        put("app_id", appId)
        put("openid", openid)
        put("title", title)
        put("body", body)
        val arr = JSONArray()
        for (a in attachments) arr.put(a.toJson())
        put("attachments", arr)
        expiresAt?.let { put("expires_at", it) }
        readAt?.let { put("read_at", it) }
        claimedAt?.let { put("claimed_at", it) }
        claimTxId?.let { put("claim_tx_id", it) }
        settlementState?.let { put("settlement_state", it) }
        put("created_at", createdAt)
    }
}

data class OgsClaimMailResponse @JvmOverloads constructor(
    val mailId: String,
    val claimedAt: String,
    val rewards: List<OgsRewardItem>,
    val ledgerTxId: String? = null
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("mail_id", mailId)
        put("claimed_at", claimedAt)
        val arr = JSONArray()
        for (r in rewards) arr.put(r.toJson())
        put("rewards", arr)
        ledgerTxId?.let { put("ledger_tx_id", it) }
    }
}

data class OgsSubmitScoreResponse(
    val boardKey: String,
    val seasonId: String,
    val accepted: Boolean,
    val bestScore: Long,
    val improved: Boolean,
    val rank: Long
) {
    fun toJson(): JSONObject = JSONObject()
        .put("board_key", boardKey)
        .put("season_id", seasonId)
        .put("accepted", accepted)
        .put("best_score", bestScore)
        .put("improved", improved)
        .put("rank", rank)
}

data class OgsLeaderboardEntry(
    val rank: Long,
    val openid: String,
    val displayName: String,
    val score: Long,
    val durationSec: Int,
    val submittedAt: String
) {
    fun toJson(): JSONObject = JSONObject()
        .put("rank", rank)
        .put("openid", openid)
        .put("display_name", displayName)
        .put("score", score)
        .put("duration_sec", durationSec)
        .put("submitted_at", submittedAt)
}

data class OgsLeaderboardMe(
    val rank: Long,
    val score: Long,
    val totalPlayers: Long
) {
    fun toJson(): JSONObject = JSONObject()
        .put("rank", rank)
        .put("score", score)
        .put("total_players", totalPlayers)
}

data class OgsLeaderboardResponse(
    val boardKey: String,
    val seasonId: String,
    val entries: List<OgsLeaderboardEntry>,
    val me: OgsLeaderboardMe
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("board_key", boardKey)
        put("season_id", seasonId)
        val arr = JSONArray()
        for (e in entries) arr.put(e.toJson())
        put("entries", arr)
        put("me", me.toJson())
    }
}

data class OgsAnalyticsIngestResponse(val accepted: Int) {
    fun toJson(): JSONObject = JSONObject().put("accepted", accepted)
}

data class OgsArtManifestResult @JvmOverloads constructor(
    val art: Map<String, String>,
    val manifestUrls: OgsManifestUrls? = null,
    val configHash: String,
    val etag: String? = null,
    val locale: String,
    val notModified: Boolean
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("art", JSONObject(art))
        manifestUrls?.let { put("manifest_urls", it.toJson()) }
        put("config_hash", configHash)
        etag?.let { put("etag", it) }
        put("locale", locale)
        put("not_modified", notModified)
    }
}

data class OgsLocaleFontsResult @JvmOverloads constructor(
    val fonts: List<OgsGameManifestFont>,
    val manifestUrl: String? = null,
    val configHash: String,
    val etag: String? = null,
    val locale: String,
    val notModified: Boolean
) {
    fun toJson(): JSONObject = JSONObject().apply {
        val arr = JSONArray()
        for (f in fonts) arr.put(f.toJson())
        put("fonts", arr)
        manifestUrl?.let { put("manifest_url", it) }
        put("config_hash", configHash)
        etag?.let { put("etag", it) }
        put("locale", locale)
        put("not_modified", notModified)
    }
}

data class OgsI18nBundleResult @JvmOverloads constructor(
    val i18n: Map<String, String>,
    val manifestUrl: String? = null,
    val configHash: String,
    val etag: String? = null,
    val locale: String,
    val notModified: Boolean
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("i18n", JSONObject(i18n))
        manifestUrl?.let { put("manifest_url", it) }
        put("config_hash", configHash)
        etag?.let { put("etag", it) }
        put("locale", locale)
        put("not_modified", notModified)
    }
}

// ----------------------------------------------------------------------------
// JSON Parsers & Validators
// ----------------------------------------------------------------------------

internal object OgsGameServicesParser {
    private val KEY_REGEX = Regex("^[a-zA-Z0-9._-]{1,64}$")

    fun validateSlotKey(slotKey: String): String {
        val trimmed = slotKey.trim()
        if (!KEY_REGEX.matches(trimmed) || trimmed == "." || trimmed == "..") {
            throw OgsValidationException("slotKey must match ^[a-zA-Z0-9._-]{1,64}$ and cannot be '.' or '..'.")
        }
        return trimmed
    }

    fun validateBoardKey(boardKey: String): String {
        val trimmed = boardKey.trim()
        if (!KEY_REGEX.matches(trimmed) || trimmed == "." || trimmed == "..") {
            throw OgsValidationException("boardKey must match ^[a-zA-Z0-9._-]{1,64}$ and cannot be '.' or '..'.")
        }
        return trimmed
    }

    fun resolveCatalogBuildProfile(activeProfile: String, requested: String?): String {
        val norm = requested?.trim()?.uppercase(Locale.ROOT) ?: ""
        if (activeProfile == "STORE_SAFE") {
            if (norm.isNotEmpty() && norm != "STORE_SAFE") {
                throw OgsPolicyException("buildProfile '$requested' is forbidden under STORE_SAFE build profile.")
            }
            return "STORE_SAFE"
        }
        return norm.ifEmpty { activeProfile }
    }

    fun resolveGameSlug(explicitSlug: String?, config: OgsConfig): String {
        val raw = (explicitSlug?.takeIf { it.isNotBlank() }
            ?: config.gameSlug.takeIf { it.isNotBlank() }
            ?: config.appId).trim().lowercase(Locale.ROOT).replace('_', '-')
        OgsContractValidator.validateGameSlug(raw)
        return raw
    }

    fun parseRewardList(arr: JSONArray?): List<OgsRewardItem> {
        if (arr == null) return emptyList()
        val out = ArrayList<OgsRewardItem>(arr.length())
        for (i in 0 until arr.length()) {
            val r = arr.getJSONObject(i)
            val type = r.getString("type")
            val amountDec = r.optNullableString("amount_dec")
            if (type.equals("CURRENCY", ignoreCase = true) && amountDec != null && !OgsDecimalAmount.isValid(amountDec)) {
                throw OgsValidationException("Invalid reward amount_dec '$amountDec'.")
            }
            out += OgsRewardItem(
                type = type,
                currency = r.optNullableString("currency"),
                amountDec = amountDec,
                itemId = r.optNullableString("item_id"),
                quantity = if (r.has("quantity") && !r.isNull("quantity")) r.getLong("quantity") else null
            )
        }
        return out
    }

    fun parsePlayerRole(obj: JSONObject): OgsPlayerRole = OgsPlayerRole(
        appId = obj.optSafeString("app_id", ""),
        serverId = obj.optSafeString("server_id", "default"),
        serverName = obj.optSafeString("server_name", ""),
        roleId = obj.optSafeString("role_id", ""),
        roleName = obj.optSafeString("role_name", ""),
        roleLevel = obj.optInt("role_level", 0),
        vipLevel = if (obj.has("vip_level") && !obj.isNull("vip_level")) obj.getInt("vip_level") else null
    )

    fun parsePlayerProfile(json: JSONObject): OgsPlayerProfile {
        val rolesArr = json.optJSONArray("roles")
        val roles = ArrayList<OgsPlayerRole>(rolesArr?.length() ?: 0)
        if (rolesArr != null) {
            for (i in 0 until rolesArr.length()) {
                roles += parsePlayerRole(rolesArr.getJSONObject(i))
            }
        }
        val balArr = json.optJSONArray("balances")
        val balances = ArrayList<OgsPlayerBalance>(balArr?.length() ?: 0)
        if (balArr != null) {
            for (i in 0 until balArr.length()) {
                val b = balArr.getJSONObject(i)
                val balDec = b.getString("balance_dec")
                if (!OgsDecimalAmount.isValid(balDec)) {
                    throw OgsValidationException("Invalid balance_dec '$balDec'.")
                }
                balances += OgsPlayerBalance(currency = b.getString("currency"), balanceDec = balDec)
            }
        }
        val providersArr = json.optJSONArray("linked_providers")
        val providers = if (providersArr != null) OgsContractValidator.jsonArrayToStringList(providersArr) else emptyList()
        return OgsPlayerProfile(
            openid = json.getString("openid"),
            tenantId = json.getString("tenant_id"),
            appId = json.getString("app_id"),
            displayName = json.optSafeString("display_name", ""),
            avatarUrl = json.optSafeString("avatar_url", ""),
            locale = json.optSafeString("locale", "en"),
            linkedProviders = providers,
            mfaEnabled = json.optBoolean("mfa_enabled", false),
            roles = roles,
            balances = balances
        )
    }

    fun parseCloudSaveSummary(obj: JSONObject): OgsCloudSaveSummary = OgsCloudSaveSummary(
        slotKey = obj.getString("slot_key"),
        revision = obj.getLong("revision"),
        payloadSha256 = obj.getString("payload_sha256"),
        sizeBytes = obj.getInt("size_bytes"),
        updatedAt = obj.getString("updated_at")
    )

    fun parseCloudSaveSlot(obj: JSONObject): OgsCloudSaveSlot {
        val payloadObj = obj.getJSONObject("payload")
        return OgsCloudSaveSlot(
            slotKey = obj.getString("slot_key"),
            revision = obj.getLong("revision"),
            payloadJson = payloadObj.toString(),
            payloadSha256 = obj.getString("payload_sha256"),
            sizeBytes = obj.getInt("size_bytes"),
            updatedAt = obj.getString("updated_at")
        )
    }

    fun parseCatalogItem(obj: JSONObject): OgsCatalogItem {
        val priceDec = obj.getString("price_dec")
        if (!OgsDecimalAmount.isValid(priceDec)) {
            throw OgsValidationException("Invalid catalog price_dec '$priceDec'.")
        }
        val tagsArr = obj.optJSONArray("tags")
        return OgsCatalogItem(
            offerId = obj.getString("offer_id"),
            skuId = obj.optNullableString("sku_id"),
            title = obj.getString("title"),
            artSlot = obj.optNullableString("art_slot"),
            currency = obj.getString("currency"),
            priceDec = priceDec,
            tags = if (tagsArr != null) OgsContractValidator.jsonArrayToStringList(tagsArr) else emptyList(),
            rewards = parseRewardList(obj.optJSONArray("rewards")),
            maxPerUser = obj.optInt("max_per_user", 0),
            storeSafe = obj.optBoolean("store_safe", false),
            startsAt = obj.optNullableString("starts_at"),
            expiresAt = obj.optNullableString("expires_at")
        )
    }

    fun parseCheckinStatus(obj: JSONObject): OgsCheckinStatus {
        val daysArr = obj.optJSONArray("days")
        val days = ArrayList<OgsCheckinDayReward>(daysArr?.length() ?: 0)
        if (daysArr != null) {
            for (i in 0 until daysArr.length()) {
                val d = daysArr.getJSONObject(i)
                days += OgsCheckinDayReward(
                    day = d.getInt("day"),
                    rewards = parseRewardList(d.optJSONArray("rewards"))
                )
            }
        }
        val claimedArr = obj.optJSONArray("claimed_days")
        val claimed = ArrayList<Int>(claimedArr?.length() ?: 0)
        if (claimedArr != null) {
            for (i in 0 until claimedArr.length()) {
                claimed += claimedArr.getInt(i)
            }
        }
        return OgsCheckinStatus(
            cycleKey = obj.getString("cycle_key"),
            days = days,
            claimedDays = claimed,
            currentStreak = obj.optInt("current_streak", 0),
            canClaimToday = obj.optBoolean("can_claim_today", false),
            nextDay = obj.optInt("next_day", 0),
            lastClaimedAt = obj.optNullableString("last_claimed_at")
        )
    }

    fun parseMailMessage(obj: JSONObject): OgsMailMessage = OgsMailMessage(
        mailId = obj.getString("mail_id"),
        tenantId = obj.getString("tenant_id"),
        appId = obj.getString("app_id"),
        openid = obj.getString("openid"),
        title = obj.getString("title"),
        body = obj.getString("body"),
        attachments = parseRewardList(obj.optJSONArray("attachments")),
        expiresAt = obj.optNullableString("expires_at"),
        readAt = obj.optNullableString("read_at"),
        claimedAt = obj.optNullableString("claimed_at"),
        claimTxId = obj.optNullableString("claim_tx_id"),
        settlementState = obj.optNullableString("settlement_state"),
        createdAt = obj.getString("created_at")
    )

    fun parseLeaderboardResponse(json: JSONObject): OgsLeaderboardResponse {
        val entriesArr = json.optJSONArray("entries")
        val entries = ArrayList<OgsLeaderboardEntry>(entriesArr?.length() ?: 0)
        if (entriesArr != null) {
            for (i in 0 until entriesArr.length()) {
                val e = entriesArr.getJSONObject(i)
                entries += OgsLeaderboardEntry(
                    rank = e.getLong("rank"),
                    openid = e.getString("openid"),
                    displayName = e.optSafeString("display_name", ""),
                    score = e.getLong("score"),
                    durationSec = e.getInt("duration_sec"),
                    submittedAt = e.getString("submitted_at")
                )
            }
        }
        val meObj = json.getJSONObject("me")
        val me = OgsLeaderboardMe(
            rank = meObj.getLong("rank"),
            score = meObj.getLong("score"),
            totalPlayers = meObj.getLong("total_players")
        )
        return OgsLeaderboardResponse(
            boardKey = json.getString("board_key"),
            seasonId = json.getString("season_id"),
            entries = entries,
            me = me
        )
    }

    fun toJsonValue(v: Any?): Any = when (v) {
        null -> JSONObject.NULL
        is Double -> if (v.isFinite()) v else JSONObject.NULL
        is Float -> if (v.isFinite()) v else JSONObject.NULL
        is JSONObject, is JSONArray, is String, is Boolean, is Int, is Long -> v
        is Map<*, *> -> {
            val obj = JSONObject()
            for ((k, mv) in v) {
                if (k != null) {
                    try {
                        obj.put(k.toString(), toJsonValue(mv))
                    } catch (_: Exception) {
                        // Skip non-serializable property value safely.
                    }
                }
            }
            obj
        }
        is List<*> -> {
            val arr = JSONArray()
            for (item in v) {
                try {
                    arr.put(toJsonValue(item))
                } catch (_: Exception) {
                    // Skip non-serializable array element safely.
                }
            }
            arr
        }
        else -> v.toString()
    }
}

// ----------------------------------------------------------------------------
// Ergonomic Game Services Namespace Clients
// ----------------------------------------------------------------------------

class OgsPlayersClient(
    private val http: OgsHttpClient,
    private val auth: OgsAuthClient
) {
    fun getProfile(): OgsPlayerProfile {
        val json = http.requestJson("GET", "/v1/player/profile", authenticated = true)
        return OgsGameServicesParser.parsePlayerProfile(json)
    }

    fun updateProfile(request: OgsUpdateProfileRequest): OgsPlayerProfile {
        if (!request.avatarUrl.isNullOrEmpty()) {
            OgsUrlValidator.validateApiOrBundleUrl(request.avatarUrl, allowInsecureLocalhost = false)
        }
        val json = http.requestJson(
            method = "PUT",
            path = "/v1/player/profile",
            body = request.toJson(),
            authenticated = true
        )
        return OgsGameServicesParser.parsePlayerProfile(json)
    }

    fun syncRole(role: OgsPlayerRole): Boolean = auth.upsertPlayerRole(role)

    @JvmOverloads
    fun listRoles(serverId: String? = null): OgsPlayerRolesList {
        val query = if (!serverId.isNullOrBlank()) mapOf("server_id" to serverId) else emptyMap()
        val json = http.requestJson("GET", "/v1/player/roles", query = query, authenticated = true)
        val arr = json.optJSONArray("roles")
        val roles = ArrayList<OgsPlayerRole>(arr?.length() ?: 0)
        if (arr != null) {
            for (i in 0 until arr.length()) {
                roles += OgsGameServicesParser.parsePlayerRole(arr.getJSONObject(i))
            }
        }
        return OgsPlayerRolesList(
            openid = json.optSafeString("openid", ""),
            appId = json.optSafeString("app_id", ""),
            roles = roles
        )
    }
}

class OgsSavesClient(private val http: OgsHttpClient) {
    fun list(): List<OgsCloudSaveSummary> {
        val json = http.requestJson("GET", "/v1/saves", authenticated = true)
        val arr = json.optJSONArray("slots") ?: return emptyList()
        val out = ArrayList<OgsCloudSaveSummary>(arr.length())
        for (i in 0 until arr.length()) {
            out += OgsGameServicesParser.parseCloudSaveSummary(arr.getJSONObject(i))
        }
        return out
    }

    fun get(slotKey: String): OgsCloudSaveSlot {
        val safeKey = OgsGameServicesParser.validateSlotKey(slotKey)
        val json = http.requestJson("GET", "/v1/saves/$safeKey", authenticated = true)
        return OgsGameServicesParser.parseCloudSaveSlot(json)
    }

    /**
     * Atomically saves a raw JSON object string without re-parsing numbers or mutating strings.
     * Throws OgsSaveConflictException (HTTP 409 SAVE_REVISION_CONFLICT) carrying current server slot on CAS conflict.
     */
    @JvmOverloads
    fun put(slotKey: String, payloadJson: String, expectedRevision: Long? = null): OgsCloudSaveSlot {
        val safeKey = OgsGameServicesParser.validateSlotKey(slotKey)
        val trimmed = payloadJson.trim()
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
            throw OgsValidationException("Cloud save payload must be a valid JSON object.")
        }
        // Validate syntax without altering the verbatim string transmitted on the wire.
        try {
            JSONObject(trimmed)
        } catch (e: Exception) {
            throw OgsValidationException("Invalid cloud save JSON object: ${e.message}")
        }
        if (expectedRevision != null && expectedRevision < 0L) {
            throw OgsValidationException("expectedRevision must be >= 0.")
        }
        val rawBody = if (expectedRevision != null) {
            """{"expected_revision":$expectedRevision,"payload":$trimmed}"""
        } else {
            """{"payload":$trimmed}"""
        }
        val json = http.requestJsonRawBody(
            method = "PUT",
            path = "/v1/saves/$safeKey",
            rawBody = rawBody,
            authenticated = true
        )
        return OgsGameServicesParser.parseCloudSaveSlot(json)
    }

    @JvmOverloads
    fun put(slotKey: String, payload: JSONObject, expectedRevision: Long? = null): OgsCloudSaveSlot =
        put(slotKey, payload.toString(), expectedRevision)

    fun delete(slotKey: String) {
        val safeKey = OgsGameServicesParser.validateSlotKey(slotKey)
        http.requestJson("DELETE", "/v1/saves/$safeKey", authenticated = true)
    }
}

class OgsCatalogClient(
    private val config: OgsConfig,
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient
) {
    @JvmOverloads
    fun listItems(locale: String? = null, buildProfile: String? = null): OgsCatalogItemsResponse {
        val bp = OgsGameServicesParser.resolveCatalogBuildProfile(billingBridge.buildProfile(), buildProfile)
        val json = http.requestJson(
            method = "GET",
            path = "/v1/catalog/items",
            query = mapOf(
                "locale" to (locale ?: config.locale),
                "buildProfile" to bp
            ),
            authenticated = true
        )
        val arr = json.optJSONArray("items")
        val items = ArrayList<OgsCatalogItem>(arr?.length() ?: 0)
        if (arr != null) {
            for (i in 0 until arr.length()) {
                items += OgsGameServicesParser.parseCatalogItem(arr.getJSONObject(i))
            }
        }
        return OgsCatalogItemsResponse(
            buildProfile = json.getString("build_profile"),
            locale = json.getString("locale"),
            items = items
        )
    }
}

class OgsLiveOpsClient(
    private val config: OgsConfig,
    private val billingBridge: OgsBillingBridge,
    private val http: OgsHttpClient
) {
    @JvmOverloads
    fun getOffers(locale: String? = null, buildProfile: String? = null): OgsLiveOpsOffersResponse {
        val bp = OgsGameServicesParser.resolveCatalogBuildProfile(billingBridge.buildProfile(), buildProfile)
        val json = http.requestJson(
            method = "GET",
            path = "/v1/liveops/offers",
            query = mapOf(
                "locale" to (locale ?: config.locale),
                "buildProfile" to bp
            ),
            authenticated = true
        )
        val offersArr = json.optJSONArray("offers")
        val offers = ArrayList<OgsCatalogItem>(offersArr?.length() ?: 0)
        if (offersArr != null) {
            for (i in 0 until offersArr.length()) {
                offers += OgsGameServicesParser.parseCatalogItem(offersArr.getJSONObject(i))
            }
        }
        val checkinObj = json.optJSONObject("checkin")
        return OgsLiveOpsOffersResponse(
            buildProfile = json.getString("build_profile"),
            locale = json.getString("locale"),
            offers = offers,
            checkin = checkinObj?.let { OgsGameServicesParser.parseCheckinStatus(it) }
        )
    }

    @JvmOverloads
    fun claimCheckin(day: Int, cycleKey: String? = null): OgsClaimCheckinResponse {
        if (day < 1) throw OgsValidationException("day must be >= 1.")
        val body = JSONObject().put("day", day)
        if (!cycleKey.isNullOrBlank()) body.put("cycle_key", cycleKey.trim())
        val json = http.requestJson(
            method = "POST",
            path = "/v1/liveops/checkin/claim",
            body = body,
            authenticated = true
        )
        return OgsClaimCheckinResponse(
            cycleKey = json.getString("cycle_key"),
            day = json.getInt("day"),
            streakCount = json.getInt("streak_count"),
            rewards = OgsGameServicesParser.parseRewardList(json.optJSONArray("rewards")),
            ledgerTxId = json.optNullableString("ledger_tx_id"),
            claimedAt = json.getString("claimed_at")
        )
    }

    fun redeemPromo(code: String): OgsRedeemPromoResponse {
        val trimmed = code.trim()
        if (trimmed.length !in 3..64) {
            throw OgsValidationException("Promo code must be between 3 and 64 characters.")
        }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/liveops/promo/redeem",
            body = JSONObject().put("code", trimmed),
            authenticated = true
        )
        return OgsRedeemPromoResponse(
            redemptionId = json.getString("redemption_id"),
            codePrefix = json.optNullableString("code_prefix"),
            rewards = OgsGameServicesParser.parseRewardList(json.optJSONArray("rewards")),
            ledgerTxId = json.optNullableString("ledger_tx_id"),
            redeemedAt = json.getString("redeemed_at")
        )
    }
}

class OgsMailClient(private val http: OgsHttpClient) {
    @JvmOverloads
    fun list(limit: Int? = null): List<OgsMailMessage> {
        if (limit != null && limit !in 1..50) {
            throw OgsValidationException("limit must be between 1 and 50.")
        }
        val query = if (limit != null) mapOf("limit" to limit.toString()) else emptyMap()
        val json = http.requestJson("GET", "/v1/mail", query = query, authenticated = true)
        val arr = json.optJSONArray("items") ?: return emptyList()
        val out = ArrayList<OgsMailMessage>(arr.length())
        for (i in 0 until arr.length()) {
            out += OgsGameServicesParser.parseMailMessage(arr.getJSONObject(i))
        }
        return out
    }

    fun markRead(mailId: String): OgsMailMessage {
        val safeId = mailId.trim()
        if (safeId.isEmpty()) throw OgsValidationException("mailId is required.")
        val encoded = URLEncoder.encode(safeId, "UTF-8")
        val json = http.requestJson("POST", "/v1/mail/$encoded/read", authenticated = true)
        return OgsGameServicesParser.parseMailMessage(json)
    }

    fun claim(mailId: String): OgsClaimMailResponse {
        val safeId = mailId.trim()
        if (safeId.isEmpty()) throw OgsValidationException("mailId is required.")
        val encoded = URLEncoder.encode(safeId, "UTF-8")
        val json = http.requestJson("POST", "/v1/mail/$encoded/claim", authenticated = true)
        return OgsClaimMailResponse(
            mailId = json.getString("mail_id"),
            claimedAt = json.getString("claimed_at"),
            rewards = OgsGameServicesParser.parseRewardList(json.optJSONArray("rewards")),
            ledgerTxId = json.optNullableString("ledger_tx_id")
        )
    }
}

class OgsLeaderboardsClient(private val http: OgsHttpClient) {
    @JvmOverloads
    fun submit(
        boardKey: String,
        score: Long,
        durationSec: Int,
        seasonId: String? = null,
        nonce: String? = null,
        proofHmac: String? = null,
        metadataJson: String? = null
    ): OgsSubmitScoreResponse {
        val safeKey = OgsGameServicesParser.validateBoardKey(boardKey)
        if (score < 0L) throw OgsValidationException("score must be >= 0.")
        if (durationSec < 0) throw OgsValidationException("durationSec must be >= 0.")
        val body = JSONObject().apply {
            put("score", score)
            put("duration_sec", durationSec)
            seasonId?.takeIf { it.isNotBlank() }?.let { put("season_id", it) }
            nonce?.takeIf { it.isNotBlank() }?.let { put("nonce", it) }
            proofHmac?.takeIf { it.isNotBlank() }?.let { put("proof_hmac", it) }
            metadataJson?.takeIf { it.isNotBlank() }?.let { put("metadata", JSONObject(it)) }
        }
        val json = http.requestJson(
            method = "POST",
            path = "/v1/leaderboards/$safeKey/submit",
            body = body,
            authenticated = true
        )
        return OgsSubmitScoreResponse(
            boardKey = json.getString("board_key"),
            seasonId = json.getString("season_id"),
            accepted = json.getBoolean("accepted"),
            bestScore = json.getLong("best_score"),
            improved = json.getBoolean("improved"),
            rank = json.getLong("rank")
        )
    }

    @JvmOverloads
    fun get(
        boardKey: String,
        season: String? = null,
        limit: Int? = null,
        aroundMe: Boolean = false
    ): OgsLeaderboardResponse {
        val safeKey = OgsGameServicesParser.validateBoardKey(boardKey)
        if (limit != null && limit !in 1..100) {
            throw OgsValidationException("limit must be between 1 and 100.")
        }
        val query = LinkedHashMap<String, String?>()
        if (!season.isNullOrBlank()) query["season"] = season
        if (limit != null) query["limit"] = limit.toString()
        if (aroundMe) query["aroundMe"] = "true"
        val json = http.requestJson("GET", "/v1/leaderboards/$safeKey", query = query, authenticated = true)
        return OgsGameServicesParser.parseLeaderboardResponse(json)
    }
}

class OgsArtClient(
    private val config: OgsConfig,
    private val manifest: OgsManifestClient
) {
    @JvmOverloads
    fun getActiveManifest(
        gameSlug: String? = null,
        locale: String = config.locale,
        platform: String = "ANDROID",
        cachedETag: String? = null
    ): OgsArtManifestResult {
        val slug = OgsGameServicesParser.resolveGameSlug(gameSlug, config)
        val res = manifest.fetchManifest(slug, locale, platform, cachedETag)
        return OgsArtManifestResult(
            art = res.data.art,
            manifestUrls = manifest.getCachedRuntimeConfig()?.manifestUrls,
            configHash = res.data.configHash,
            etag = res.etag,
            locale = res.data.locale,
            notModified = res.notModified
        )
    }
}

class OgsFontsClient(
    private val config: OgsConfig,
    private val manifest: OgsManifestClient
) {
    @JvmOverloads
    fun getLocaleFont(
        locale: String = config.locale,
        gameSlug: String? = null,
        platform: String = "ANDROID",
        cachedETag: String? = null
    ): OgsLocaleFontsResult {
        val slug = OgsGameServicesParser.resolveGameSlug(gameSlug, config)
        val res = manifest.fetchManifest(slug, locale, platform, cachedETag)
        return OgsLocaleFontsResult(
            fonts = res.data.fonts,
            manifestUrl = manifest.getCachedRuntimeConfig()?.manifestUrls?.fonts,
            configHash = res.data.configHash,
            etag = res.etag,
            locale = res.data.locale,
            notModified = res.notModified
        )
    }
}

class OgsI18nClient(
    private val config: OgsConfig,
    private val manifest: OgsManifestClient,
    private val http: OgsHttpClient
) {
    @JvmOverloads
    fun loadBundle(
        locale: String = config.locale,
        gameSlug: String? = null,
        platform: String = "ANDROID",
        cachedETag: String? = null
    ): OgsI18nBundleResult {
        val slug = OgsGameServicesParser.resolveGameSlug(gameSlug, config)
        val res = manifest.fetchManifest(slug, locale, platform, cachedETag)
        val url = res.data.i18n.ifBlank { manifest.getCachedRuntimeConfig()?.manifestUrls?.i18n ?: "" }
        val map = LinkedHashMap<String, String>()
        if (url.isNotBlank()) {
            try {
                val resp = http.getAbsoluteUrl(url)
                if (resp.statusCode in 200..299 && resp.body.isNotBlank()) {
                    val obj = JSONObject(resp.body)
                    val keys = obj.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        if (!obj.isNull(k)) {
                            map[k] = obj.get(k).toString()
                        }
                    }
                }
            } catch (_: Exception) {
                // Graceful fallback to empty map while still exposing manifestUrl.
            }
        }
        return OgsI18nBundleResult(
            i18n = map,
            manifestUrl = url.ifBlank { null },
            configHash = res.data.configHash,
            etag = res.etag,
            locale = res.data.locale,
            notModified = res.notModified
        )
    }
}

class OgsAnalyticsClient(
    private val telemetry: OgsTelemetryClient,
    private val http: OgsHttpClient
) {
    private val retryLock = Any()
    private val consecutive5xxByEvent = java.util.IdentityHashMap<OgsTelemetryEvent, Int>()

    @JvmOverloads
    fun track(eventName: String, props: Map<String, Any?> = emptyMap()): OgsTelemetryEvent? =
        telemetry.track(eventName, props)

    @JvmOverloads
    fun flush(sessionId: String? = null): OgsAnalyticsIngestResponse {
        val maxBatchBytes = 56 * 1024
        val max5xxRetriesBeforeBisect = 3

        fun serializeEvent(ev: OgsTelemetryEvent): Pair<JSONObject, Int>? {
            return try {
                val evObj = JSONObject().apply {
                    put("name", ev.event)
                    put("props", OgsGameServicesParser.toJsonValue(ev.props))
                    put("client_ts", ev.timestampMs / 1000L)
                    if (!sessionId.isNullOrBlank()) put("session_id", sessionId)
                }
                val rawStr = evObj.toString()
                if (rawStr.indexOf('\u0000') >= 0 || rawStr.contains("\\u0000")) return null
                val bytes = rawStr.toByteArray(Charsets.UTF_8).size
                if (13 + bytes > maxBatchBytes) null else (evObj to bytes)
            } catch (_: Exception) {
                null
            }
        }

        fun splitBySize(items: List<OgsTelemetryEvent>): List<List<OgsTelemetryEvent>> {
            val chunks = ArrayList<List<OgsTelemetryEvent>>()
            var current = ArrayList<OgsTelemetryEvent>()
            var currentBytes = 13 // {"events":[]}
            for (ev in items) {
                val ser = serializeEvent(ev) ?: continue
                val sep = if (current.isNotEmpty()) 1 else 0
                if (current.size >= 50 || (current.isNotEmpty() && currentBytes + sep + ser.second > maxBatchBytes)) {
                    chunks.add(current)
                    current = ArrayList()
                    current.add(ev)
                    currentBytes = 13 + ser.second
                } else {
                    current.add(ev)
                    currentBytes += sep + ser.second
                }
            }
            if (current.isNotEmpty()) {
                chunks.add(current)
            }
            return chunks
        }

        fun isServer500PoisonCandidate(e: Throwable): Boolean =
            e is OgsException && e.httpStatus == 500

        fun isTransientError(e: Throwable): Boolean = when (e) {
            is OgsNetworkException -> true
            is OgsException -> e.httpStatus == 0 || e.httpStatus == 401 || e.httpStatus == 408 || e.httpStatus == 429 || e.httpStatus >= 500
            else -> true
        }

        var totalAccepted = 0
        var anyChunkSucceeded = false
        val countedInFlush = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<OgsTelemetryEvent, Boolean>())
        val held500Events = ArrayList<OgsTelemetryEvent>()
        var last500Error: Exception? = null

        fun sendChunk(chunk: List<OgsTelemetryEvent>, remaining: List<List<OgsTelemetryEvent>>) {
            val eventsArr = JSONArray()
            for (ev in chunk) {
                val ser = serializeEvent(ev) ?: continue
                eventsArr.put(ser.first)
            }
            if (eventsArr.length() == 0) return
            try {
                val resp = http.requestJson(
                    method = "POST",
                    path = "/v1/analytics/events",
                    body = JSONObject().put("events", eventsArr),
                    authenticated = true
                )
                anyChunkSucceeded = true
                synchronized(retryLock) {
                    for (ev in chunk) consecutive5xxByEvent.remove(ev)
                }
                totalAccepted += resp.optInt("accepted", eventsArr.length())
            } catch (e: Exception) {
                // NEVER bisect on 502/503/504 (gateway/outage statuses): requeue immediately with 1 request per flush.
                if (isServer500PoisonCandidate(e)) {
                    last500Error = e
                    var maxAttempts = 0
                    synchronized(retryLock) {
                        for (ev in chunk) {
                            var count = consecutive5xxByEvent[ev] ?: 0
                            // Count at most ONE attempt per flush per event (never per bisect recursion level).
                            if (countedInFlush.add(ev)) {
                                count += 1
                                consecutive5xxByEvent[ev] = count
                            }
                            if (count > maxAttempts) maxAttempts = count
                        }
                    }
                    if (maxAttempts < max5xxRetriesBeforeBisect) {
                        val toRequeue = ArrayList<OgsTelemetryEvent>(held500Events.size + chunk.size)
                        toRequeue.addAll(held500Events)
                        toRequeue.addAll(chunk)
                        for (rem in remaining) toRequeue.addAll(rem)
                        telemetry.requeueFront(toRequeue)
                        throw e
                    }
                    if (chunk.size > 1) {
                        val mid = chunk.size / 2
                        val left = chunk.subList(0, mid)
                        val right = chunk.subList(mid, chunk.size)
                        val nextRem = ArrayList<List<OgsTelemetryEvent>>(remaining.size + 1)
                        nextRem.add(right)
                        nextRem.addAll(remaining)
                        sendChunk(left, nextRem)
                        sendChunk(right, remaining)
                        return
                    }
                    // Single 500-failing event: drop only if another chunk succeeded in this flush; otherwise hold.
                    if (anyChunkSucceeded) {
                        synchronized(retryLock) { consecutive5xxByEvent.remove(chunk[0]) }
                    } else {
                        held500Events.add(chunk[0])
                    }
                    return
                }
                if (isTransientError(e)) {
                    val toRequeue = ArrayList<OgsTelemetryEvent>(chunk.size)
                    if (!anyChunkSucceeded) toRequeue.addAll(held500Events)
                    toRequeue.addAll(chunk)
                    for (rem in remaining) toRequeue.addAll(rem)
                    telemetry.requeueFront(toRequeue)
                    throw e
                }
                // Only bisect on payload-level client rejections (400/413/422); drop directly on 403/404 to avoid bisect storms.
                val isBisectable = e is OgsException && (e.httpStatus == 400 || e.httpStatus == 413 || e.httpStatus == 422)
                if (chunk.size > 1 && isBisectable) {
                    val mid = chunk.size / 2
                    val left = chunk.subList(0, mid)
                    val right = chunk.subList(mid, chunk.size)
                    val nextRem = ArrayList<List<OgsTelemetryEvent>>(remaining.size + 1)
                    nextRem.add(right)
                    nextRem.addAll(remaining)
                    sendChunk(left, nextRem)
                    sendChunk(right, remaining)
                }
            }
        }

        while (telemetry.pendingCount() > 0) {
            val taken = telemetry.takeBatch(50)
            if (taken.isEmpty()) break
            val chunks = splitBySize(taken)
            for (i in chunks.indices) {
                val rem = if (i + 1 < chunks.size) chunks.subList(i + 1, chunks.size) else emptyList()
                sendChunk(chunks[i], rem)
            }
        }
        if (held500Events.isNotEmpty()) {
            if (anyChunkSucceeded) {
                // Mid-bisect recovery guard: retry each earlier held single event ONCE while the server is healthy.
                // Deliver it if it succeeds; drop ONLY if it still returns 500 on this single-event retry.
                for (idx in held500Events.indices) {
                    val ev = held500Events[idx]
                    val ser = serializeEvent(ev) ?: continue
                    val singleArr = JSONArray().put(ser.first)
                    try {
                        val resp = http.requestJson(
                            method = "POST",
                            path = "/v1/analytics/events",
                            body = JSONObject().put("events", singleArr),
                            authenticated = true
                        )
                        synchronized(retryLock) { consecutive5xxByEvent.remove(ev) }
                        totalAccepted += resp.optInt("accepted", 1)
                    } catch (retryErr: Exception) {
                        if (isServer500PoisonCandidate(retryErr)) {
                            synchronized(retryLock) { consecutive5xxByEvent.remove(ev) }
                        } else if (isTransientError(retryErr)) {
                            telemetry.requeueFront(held500Events.subList(idx, held500Events.size))
                            throw retryErr
                        } else {
                            synchronized(retryLock) { consecutive5xxByEvent.remove(ev) }
                        }
                    }
                }
            } else {
                // Full 500 outage (zero chunks succeeded): requeue ALL held events without dropping any and throw.
                telemetry.requeueFront(held500Events)
                throw last500Error!!
            }
        }
        return OgsAnalyticsIngestResponse(totalAccepted)
    }

    fun pendingCount(): Int = telemetry.pendingCount()
    fun onError(listener: (OgsErrorReport) -> Unit) = telemetry.onError(listener)
    @JvmOverloads
    fun reportError(error: Throwable, context: Map<String, Any?> = emptyMap()): OgsErrorReport =
        telemetry.reportError(error, context)
}

/**
 * Ergonomic `config` namespace facade exposing typed feature flags, runtime config fetching,
 * LiveOps callbacks, and backward-compatible forwarding properties for OgsInitConfig fields.
 */
class OgsConfigClient(
    val initConfig: OgsConfig,
    private val manifest: OgsManifestClient
) {
    val appId: String get() = initConfig.appId
    val tenantHint: String get() = initConfig.tenantHint
    val locale: String get() = initConfig.locale
    val version: String get() = initConfig.version
    val baseUrl: String get() = initConfig.baseUrl
    val appKey: String get() = initConfig.appKey
    val tenantId: String get() = initConfig.tenantId
    val timeoutMs: Int get() = initConfig.timeoutMs
    val allowInsecureLocalhost: Boolean get() = initConfig.allowInsecureLocalhost
    val initialBundleVersion: String get() = initConfig.initialBundleVersion
    val otaCacheDir: File? get() = initConfig.otaCacheDir
    val deviceId: String? get() = initConfig.deviceId
    val gameSlug: String get() = initConfig.gameSlug

    fun getPublicFlags(): Map<String, Any> =
        manifest.getCachedRuntimeConfig()?.featureFlags ?: emptyMap()

    @JvmOverloads
    fun getFlagBool(key: String, defaultValue: Boolean = false): Boolean =
        manifest.getFlagBool(key, defaultValue)

    @JvmOverloads
    fun getFlagString(key: String, defaultValue: String = ""): String =
        manifest.getFlagString(key, defaultValue)

    @JvmOverloads
    fun getFlagInt(key: String, defaultValue: Int = 0): Int =
        manifest.getFlagInt(key, defaultValue)

    fun getCachedRuntimeConfig(): OgsRuntimeConfig? = manifest.getCachedRuntimeConfig()

    @JvmOverloads
    fun fetchRuntimeConfig(
        platform: String = "ANDROID",
        locale: String = initConfig.locale
    ): OgsCachedResult<OgsRuntimeConfig> = manifest.fetchRuntimeConfig(platform, locale)

    fun onMaintenance(listener: (OgsMaintenanceInfo) -> Unit) = manifest.onMaintenance(listener)
    fun onForceUpdate(listener: (minVersion: String, storeUrl: String) -> Unit) = manifest.onForceUpdate(listener)
    fun onKillSwitch(listener: (module: String, reason: String) -> Unit) = manifest.onKillSwitch(listener)
}
