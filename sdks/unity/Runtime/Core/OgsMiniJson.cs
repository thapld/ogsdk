using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace OgsStudio.Sdk
{
    /// <summary>
    /// Zero-dependency, reflection-free RFC 8259 JSON parser and serializer for Unity C#.
    /// Replaces UnityEngine.JsonUtility wherever Dictionary fields (art, audio, featureFlags),
    /// native envelopes ({ "ok": true/false, ... }), or RFC 7807 Problem Details must be preserved.
    /// </summary>
    public static class OgsMiniJson
    {
        private const int MaxDepth = 64;

        public static object Deserialize(string json)
        {
            if (json == null)
            {
                throw new OgsValidationException("JSON input cannot be null.");
            }
            var parser = new Parser(json);
            object value = parser.ParseValue(0);
            parser.SkipWhitespace();
            if (!parser.IsAtEnd)
            {
                throw new OgsValidationException($"Unexpected trailing characters in JSON at index {parser.Position}.");
            }
            return value;
        }

        public static Dictionary<string, object> DeserializeObject(string json)
        {
            object parsed = Deserialize(json);
            if (parsed is Dictionary<string, object> dict)
            {
                return dict;
            }
            throw new OgsValidationException("Expected a JSON object.");
        }

        public static string Serialize(object value)
        {
            var sb = new StringBuilder(256);
            SerializeValue(value, sb, 0);
            return sb.ToString();
        }

        private static void SerializeValue(object value, StringBuilder sb, int depth)
        {
            if (depth > MaxDepth)
            {
                throw new OgsValidationException("JSON serialization exceeded maximum nesting depth.");
            }
            if (value == null)
            {
                sb.Append("null");
                return;
            }
            if (value is string s)
            {
                SerializeString(s, sb);
                return;
            }
            if (value is bool b)
            {
                sb.Append(b ? "true" : "false");
                return;
            }
            if (value is int || value is long || value is short || value is sbyte
                || value is uint || value is ulong || value is ushort || value is byte)
            {
                sb.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
                return;
            }
            if (value is decimal dec)
            {
                sb.Append(dec.ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is double d)
            {
                if (double.IsNaN(d) || double.IsInfinity(d))
                {
                    throw new OgsValidationException("Cannot serialize NaN or Infinity to JSON.");
                }
                sb.Append(d.ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            if (value is float f)
            {
                if (float.IsNaN(f) || float.IsInfinity(f))
                {
                    throw new OgsValidationException("Cannot serialize NaN or Infinity to JSON.");
                }
                sb.Append(f.ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            if (value is IDictionary<string, object> dictObj)
            {
                SerializeDictionary(dictObj, sb, depth + 1);
                return;
            }
            if (value is IDictionary<string, string> dictStr)
            {
                sb.Append('{');
                bool first = true;
                foreach (var kv in dictStr)
                {
                    if (!first) sb.Append(',');
                    first = false;
                    SerializeString(kv.Key ?? "", sb);
                    sb.Append(':');
                    SerializeValue(kv.Value, sb, depth + 1);
                }
                sb.Append('}');
                return;
            }
            if (value is IDictionary rawDict)
            {
                sb.Append('{');
                bool first = true;
                foreach (DictionaryEntry entry in rawDict)
                {
                    if (!first) sb.Append(',');
                    first = false;
                    SerializeString(Convert.ToString(entry.Key, CultureInfo.InvariantCulture) ?? "", sb);
                    sb.Append(':');
                    SerializeValue(entry.Value, sb, depth + 1);
                }
                sb.Append('}');
                return;
            }
            if (value is IEnumerable enumerable)
            {
                sb.Append('[');
                bool first = true;
                foreach (object item in enumerable)
                {
                    if (!first) sb.Append(',');
                    first = false;
                    SerializeValue(item, sb, depth + 1);
                }
                sb.Append(']');
                return;
            }
            SerializeString(Convert.ToString(value, CultureInfo.InvariantCulture) ?? "", sb);
        }

        private static void SerializeDictionary(IDictionary<string, object> dict, StringBuilder sb, int depth)
        {
            sb.Append('{');
            bool first = true;
            foreach (var kv in dict)
            {
                if (!first) sb.Append(',');
                first = false;
                SerializeString(kv.Key ?? "", sb);
                sb.Append(':');
                SerializeValue(kv.Value, sb, depth);
            }
            sb.Append('}');
        }

        private static void SerializeString(string str, StringBuilder sb)
        {
            sb.Append('"');
            for (int i = 0; i < str.Length; i++)
            {
                char c = str[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20)
                        {
                            sb.Append("\\u");
                            sb.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            sb.Append('"');
        }

        private sealed class Parser
        {
            private readonly string _json;
            private int _pos;

            public int Position => _pos;
            public bool IsAtEnd => _pos >= _json.Length;

            public Parser(string json)
            {
                _json = json;
                _pos = 0;
            }

            public void SkipWhitespace()
            {
                while (_pos < _json.Length)
                {
                    char c = _json[_pos];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                    {
                        _pos++;
                    }
                    else
                    {
                        break;
                    }
                }
            }

            public object ParseValue(int depth)
            {
                if (depth > MaxDepth)
                {
                    throw new OgsValidationException("JSON nesting depth exceeds maximum allowed limit.");
                }
                SkipWhitespace();
                if (IsAtEnd)
                {
                    throw new OgsValidationException("Unexpected end of JSON input.");
                }

                char c = _json[_pos];
                switch (c)
                {
                    case '{': return ParseObject(depth + 1);
                    case '[': return ParseArray(depth + 1);
                    case '"': return ParseString();
                    case 't': return ParseLiteral("true", true);
                    case 'f': return ParseLiteral("false", false);
                    case 'n': return ParseLiteral("null", null);
                    default:
                        if (c == '-' || (c >= '0' && c <= '9'))
                        {
                            return ParseNumber();
                        }
                        throw new OgsValidationException($"Unexpected character '{c}' in JSON at index {_pos}.");
                }
            }

            private Dictionary<string, object> ParseObject(int depth)
            {
                _pos++; // '{'
                var dict = new Dictionary<string, object>(StringComparer.Ordinal);
                SkipWhitespace();
                if (!IsAtEnd && _json[_pos] == '}')
                {
                    _pos++;
                    return dict;
                }

                while (true)
                {
                    SkipWhitespace();
                    if (IsAtEnd || _json[_pos] != '"')
                    {
                        throw new OgsValidationException($"Expected JSON object key string at index {_pos}.");
                    }
                    string key = ParseString();
                    SkipWhitespace();
                    if (IsAtEnd || _json[_pos] != ':')
                    {
                        throw new OgsValidationException($"Expected ':' after key '{key}' at index {_pos}.");
                    }
                    _pos++; // ':'
                    object val = ParseValue(depth);
                    dict[key] = val;

                    SkipWhitespace();
                    if (IsAtEnd)
                    {
                        throw new OgsValidationException("Unterminated JSON object.");
                    }
                    if (_json[_pos] == '}')
                    {
                        _pos++;
                        return dict;
                    }
                    if (_json[_pos] != ',')
                    {
                        throw new OgsValidationException($"Expected ',' or '}}' in JSON object at index {_pos}.");
                    }
                    _pos++; // ','
                }
            }

            private List<object> ParseArray(int depth)
            {
                _pos++; // '['
                var list = new List<object>();
                SkipWhitespace();
                if (!IsAtEnd && _json[_pos] == ']')
                {
                    _pos++;
                    return list;
                }

                while (true)
                {
                    list.Add(ParseValue(depth));
                    SkipWhitespace();
                    if (IsAtEnd)
                    {
                        throw new OgsValidationException("Unterminated JSON array.");
                    }
                    if (_json[_pos] == ']')
                    {
                        _pos++;
                        return list;
                    }
                    if (_json[_pos] != ',')
                    {
                        throw new OgsValidationException($"Expected ',' or ']' in JSON array at index {_pos}.");
                    }
                    _pos++; // ','
                }
            }

            private string ParseString()
            {
                _pos++; // opening '"'
                var sb = new StringBuilder();
                while (_pos < _json.Length)
                {
                    char c = _json[_pos++];
                    if (c == '"')
                    {
                        return sb.ToString();
                    }
                    if (c < 0x20)
                    {
                        throw new OgsValidationException($"Unescaped control character in JSON string at index {_pos - 1}.");
                    }
                    if (c == '\\')
                    {
                        if (IsAtEnd)
                        {
                            throw new OgsValidationException("Unterminated escape sequence in JSON string.");
                        }
                        char esc = _json[_pos++];
                        switch (esc)
                        {
                            case '"': sb.Append('"'); break;
                            case '\\': sb.Append('\\'); break;
                            case '/': sb.Append('/'); break;
                            case 'b': sb.Append('\b'); break;
                            case 'f': sb.Append('\f'); break;
                            case 'n': sb.Append('\n'); break;
                            case 'r': sb.Append('\r'); break;
                            case 't': sb.Append('\t'); break;
                            case 'u':
                                if (_pos + 4 > _json.Length)
                                {
                                    throw new OgsValidationException("Incomplete \\u escape sequence in JSON string.");
                                }
                                string hex = _json.Substring(_pos, 4);
                                if (!ushort.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ushort codeUnit))
                                {
                                    throw new OgsValidationException($"Invalid \\u escape '\\u{hex}' in JSON string.");
                                }
                                _pos += 4;
                                sb.Append((char)codeUnit);
                                break;
                            default:
                                throw new OgsValidationException($"Invalid escape character '\\{esc}' in JSON string.");
                        }
                    }
                    else
                    {
                        sb.Append(c);
                    }
                }
                throw new OgsValidationException("Unterminated JSON string.");
            }

            private object ParseNumber()
            {
                int start = _pos;
                bool isFloat = false;
                if (_json[_pos] == '-') _pos++;
                if (IsAtEnd) throw new OgsValidationException("Invalid JSON number.");
                if (_json[_pos] == '0')
                {
                    _pos++;
                }
                else if (_json[_pos] >= '1' && _json[_pos] <= '9')
                {
                    while (!IsAtEnd && _json[_pos] >= '0' && _json[_pos] <= '9') _pos++;
                }
                else
                {
                    throw new OgsValidationException($"Invalid JSON number at index {start}.");
                }

                if (!IsAtEnd && _json[_pos] == '.')
                {
                    isFloat = true;
                    _pos++;
                    int fracStart = _pos;
                    while (!IsAtEnd && _json[_pos] >= '0' && _json[_pos] <= '9') _pos++;
                    if (_pos == fracStart) throw new OgsValidationException($"Invalid fractional JSON number at index {start}.");
                }
                if (!IsAtEnd && (_json[_pos] == 'e' || _json[_pos] == 'E'))
                {
                    isFloat = true;
                    _pos++;
                    if (!IsAtEnd && (_json[_pos] == '+' || _json[_pos] == '-')) _pos++;
                    int expStart = _pos;
                    while (!IsAtEnd && _json[_pos] >= '0' && _json[_pos] <= '9') _pos++;
                    if (_pos == expStart) throw new OgsValidationException($"Invalid exponent JSON number at index {start}.");
                }

                string raw = _json.Substring(start, _pos - start);
                if (!isFloat && long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long lVal))
                {
                    return lVal;
                }
                if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double dVal)
                    && !double.IsNaN(dVal) && !double.IsInfinity(dVal))
                {
                    return dVal;
                }
                throw new OgsValidationException($"Invalid numeric literal '{raw}' in JSON.");
            }

            private object ParseLiteral(string literal, object result)
            {
                if (_pos + literal.Length <= _json.Length
                    && string.Compare(_json, _pos, literal, 0, literal.Length, StringComparison.Ordinal) == 0)
                {
                    _pos += literal.Length;
                    return result;
                }
                throw new OgsValidationException($"Expected literal '{literal}' in JSON at index {_pos}.");
            }
        }
    }

    /// <summary>
    /// Typed JSON accessors and native bridge envelope / RFC 7807 Problem Details unwrapper.
    /// </summary>
    public static class OgsJsonHelpers
    {
        public static string GetString(Dictionary<string, object> dict, string key, string defaultValue = "")
        {
            if (dict == null || !dict.TryGetValue(key, out object val) || val == null)
            {
                return defaultValue;
            }
            if (val is string s) return s;
            return Convert.ToString(val, CultureInfo.InvariantCulture) ?? defaultValue;
        }

        public static string GetRequiredString(Dictionary<string, object> dict, string key, string context = "payload")
        {
            string val = GetString(dict, key, null);
            if (string.IsNullOrEmpty(val))
            {
                throw new OgsValidationException($"Missing required string field '{key}' in {context}.");
            }
            return val;
        }

        public static bool GetBool(Dictionary<string, object> dict, string key, bool defaultValue = false)
        {
            if (dict == null || !dict.TryGetValue(key, out object val) || val == null)
            {
                return defaultValue;
            }
            if (val is bool b) return b;
            return defaultValue;
        }

        public static int GetInt(Dictionary<string, object> dict, string key, int defaultValue = 0)
        {
            if (dict == null || !dict.TryGetValue(key, out object val) || val == null)
            {
                return defaultValue;
            }
            if (val is long l) return checked((int)l);
            if (val is int i) return i;
            if (val is double d) return checked((int)d);
            return defaultValue;
        }

        public static long GetLong(Dictionary<string, object> dict, string key, long defaultValue = 0L)
        {
            if (dict == null || !dict.TryGetValue(key, out object val) || val == null)
            {
                return defaultValue;
            }
            if (val is long l) return l;
            if (val is int i) return i;
            if (val is double d) return checked((long)d);
            return defaultValue;
        }

        public static Dictionary<string, object> GetObject(Dictionary<string, object> dict, string key)
        {
            if (dict != null && dict.TryGetValue(key, out object val) && val is Dictionary<string, object> obj)
            {
                return obj;
            }
            return null;
        }

        public static List<object> GetList(Dictionary<string, object> dict, string key)
        {
            if (dict != null && dict.TryGetValue(key, out object val) && val is List<object> list)
            {
                return list;
            }
            return null;
        }

        public static string[] GetStringArray(Dictionary<string, object> dict, string key)
        {
            var list = GetList(dict, key);
            if (list == null) return Array.Empty<string>();
            var result = new List<string>(list.Count);
            foreach (var item in list)
            {
                if (item is string s)
                {
                    result.Add(s);
                }
            }
            return result.ToArray();
        }

        public static Dictionary<string, string> GetStringDictionary(Dictionary<string, object> dict, string key)
        {
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            var obj = GetObject(dict, key);
            if (obj == null) return result;
            foreach (var kv in obj)
            {
                if (kv.Value is string s)
                {
                    result[kv.Key] = s;
                }
                else if (kv.Value != null)
                {
                    result[kv.Key] = Convert.ToString(kv.Value, CultureInfo.InvariantCulture) ?? "";
                }
            }
            return result;
        }

        /// <summary>
        /// Unwraps the canonical native bridge envelope { "ok": true, "data": ... } or throws
        /// OgsSdkException on { "ok": false, "error": ... } or RFC 7807 Problem Details payloads.
        /// Never silently falls back to an empty DTO on error.
        /// </summary>
        public static object UnwrapNativeEnvelope(string rawJson, string operationName)
        {
            if (string.IsNullOrWhiteSpace(rawJson))
            {
                throw new OgsSdkException(
                    "OGS_NATIVE_EMPTY_RESPONSE",
                    $"Native bridge returned an empty response for '{operationName}'.");
            }

            object parsed = OgsMiniJson.Deserialize(rawJson);
            if (!(parsed is Dictionary<string, object> dict))
            {
                return parsed;
            }

            if (dict.TryGetValue("ok", out object okVal) && okVal is bool ok)
            {
                if (!ok)
                {
                    ThrowFromErrorObject(dict.TryGetValue("error", out object errObj) ? errObj : dict, operationName);
                }
                return dict.TryGetValue("data", out object dataVal) ? dataVal : null;
            }

            // Detect direct RFC 7807 Problem Details or structured error payloads without wrapper.
            if (IsErrorPayload(dict))
            {
                ThrowFromErrorObject(dict, operationName);
            }

            return dict;
        }

        public static Dictionary<string, object> UnwrapNativeEnvelopeObject(string rawJson, string operationName)
        {
            object data = UnwrapNativeEnvelope(rawJson, operationName);
            if (data is Dictionary<string, object> obj)
            {
                return obj;
            }
            throw new OgsSdkException(
                "OGS_NATIVE_INVALID_RESPONSE",
                $"Native bridge returned non-object data for '{operationName}'.");
        }

        private static bool IsErrorPayload(Dictionary<string, object> dict)
        {
            if (dict.TryGetValue("status", out object statusVal) && (statusVal is long || statusVal is int))
            {
                long code = Convert.ToInt64(statusVal, CultureInfo.InvariantCulture);
                if (code >= 400 && code <= 599)
                {
                    return true;
                }
            }
            if (dict.TryGetValue("error", out object errVal) && errVal != null)
            {
                if (errVal is Dictionary<string, object>) return true;
                if (errVal is string errStr && !string.IsNullOrEmpty(errStr)) return true;
            }
            bool hasCode = dict.TryGetValue("code", out object codeObj) && codeObj is string codeStr && !string.IsNullOrEmpty(codeStr);
            bool hasProblemDetail = dict.ContainsKey("detail") || dict.ContainsKey("title") || dict.ContainsKey("message");
            if (hasCode && hasProblemDetail)
            {
                // Ensure we do not misclassify valid domain payloads.
                bool looksLikeDomainDto =
                    dict.ContainsKey("access_token")
                    || dict.ContainsKey("release_id")
                    || dict.ContainsKey("game_slug")
                    || dict.ContainsKey("sku_id")
                    || dict.ContainsKey("external_order_id")
                    || dict.ContainsKey("intent_id")
                    || dict.ContainsKey("configHash")
                    || dict.ContainsKey("challenge_id")
                    || dict.ContainsKey("credential_id");
                if (!looksLikeDomainDto)
                {
                    return true;
                }
            }
            return false;
        }

        private static void ThrowFromErrorObject(object errorObj, string operationName)
        {
            if (errorObj is string errMessage && !string.IsNullOrEmpty(errMessage))
            {
                throw new OgsSdkException("OGS_NATIVE_BRIDGE_ERROR", $"{operationName} failed: {errMessage}");
            }

            if (errorObj is Dictionary<string, object> errDict)
            {
                string code = GetString(errDict, "code", "OGS_NATIVE_BRIDGE_ERROR");
                string title = GetString(errDict, "title", "");
                string detail = GetString(errDict, "detail", "");
                string message = GetString(errDict, "message", "");
                if (string.IsNullOrEmpty(message))
                {
                    message = !string.IsNullOrEmpty(detail)
                        ? detail
                        : (!string.IsNullOrEmpty(title) ? title : $"{operationName} failed.");
                }
                int httpStatus = GetInt(errDict, "http_status", GetInt(errDict, "status", 0));
                string requestId = GetString(errDict, "request_id", null);
                string problemType = GetString(errDict, "type", null);
                string instance = GetString(errDict, "instance", null);

                if (string.Equals(code, "OGS_PROFILE_POLICY_DENIED", StringComparison.Ordinal))
                {
                    throw new OgsPolicyException(message);
                }
                if (string.Equals(code, "OGS_VALIDATION_ERROR", StringComparison.Ordinal))
                {
                    throw new OgsValidationException(message);
                }
                if (httpStatus == 409 && string.Equals(code, "SAVE_REVISION_CONFLICT", StringComparison.Ordinal))
                {
                    OgsCloudSaveSlot currentSlot = null;
                    if (errDict.TryGetValue("current", out var rawCur) && rawCur is Dictionary<string, object> curDict)
                    {
                        currentSlot = OgsCloudSaveSlot.FromDictionary(curDict);
                    }
                    throw new OgsSaveConflictException(currentSlot, message, requestId);
                }
                if (httpStatus == 428 || string.Equals(code, "STEP_UP_REQUIRED", StringComparison.Ordinal))
                {
                    string challengeId = GetString(errDict, "challenge_id", GetString(errDict, "challengeId", ""));
                    string scope = GetString(errDict, "scope", "");
                    int expiresIn = GetInt(errDict, "expires_in", GetInt(errDict, "expiresIn", 300));
                    var methods = new List<string>();
                    if (errDict.TryGetValue("allowed_methods", out var rawMethods) && rawMethods is List<object> methodList)
                    {
                        foreach (var item in methodList)
                        {
                            if (item is string s && !string.IsNullOrEmpty(s)) methods.Add(s);
                        }
                    }
                    else if (errDict.TryGetValue("allowedMethods", out var rawMethodsCamel) && rawMethodsCamel is List<object> methodListCamel)
                    {
                        foreach (var item in methodListCamel)
                        {
                            if (item is string s && !string.IsNullOrEmpty(s)) methods.Add(s);
                        }
                    }
                    throw new OgsStepUpRequiredException(
                        challengeId: challengeId,
                        scope: scope,
                        allowedMethods: methods.ToArray(),
                        expiresIn: expiresIn,
                        message: message,
                        requestId: requestId);
                }
                if (string.Equals(code, "CAPTCHA_REQUIRED", StringComparison.Ordinal))
                {
                    string provider = GetString(errDict, "captcha_provider", GetString(errDict, "provider", "altcha"));
                    string riskTier = GetString(errDict, "risk_tier", GetString(errDict, "riskTier", "medium"));
                    OgsAltchaChallenge challenge = null;
                    if (errDict.TryGetValue("challenge", out var rawCh) && rawCh is Dictionary<string, object> chDict)
                    {
                        challenge = OgsAltchaChallenge.FromDictionary(chDict);
                    }
                    throw new OgsCaptchaRequiredException(
                        provider: provider,
                        riskTier: riskTier,
                        challenge: challenge,
                        message: message,
                        requestId: requestId);
                }
                throw new OgsSdkException(code, message, httpStatus, requestId, problemType, title, detail, instance);
            }

            throw new OgsSdkException("OGS_NATIVE_BRIDGE_ERROR", $"{operationName} failed with an unknown native error.");
        }
    }
}
