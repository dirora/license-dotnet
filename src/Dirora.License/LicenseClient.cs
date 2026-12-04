using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Dirora.License;

/// <summary>Stable error codes of the licence API.</summary>
public static class ErrorCodes
{
    public const string InvalidRequest = "invalid_request";
    public const string TenantNotFound = "tenant_not_found";
    public const string LicenseNotFound = "license_not_found";
    public const string KeyReplaced = "key_replaced";
    public const string LicenseBlocked = "license_blocked";
    public const string ActivationLimit = "activation_limit_reached";
    public const string ActivationCodeRequired = "activation_code_required";
    public const string ActivationCodeInvalid = "activation_code_invalid";
    public const string MachineNotActivated = "machine_not_activated";
    public const string ReleaseNotFound = "release_not_found";
    public const string UpdateNotCovered = "update_not_covered";
    public const string FileUnavailable = "file_unavailable";
    public const string VirtualMachine = "virtual_machine_not_allowed";
    public const string NoSeatAvailable = "no_seat_available";
    public const string TrialNotAvailable = "trial_not_available";
    public const string TrialLimit = "trial_limit_reached";
    public const string SignInRequired = "sign_in_required";
    public const string DeviceCodeInvalid = "device_code_invalid";
    public const string NoSeat = "no_seat";
    public const string UsageLimit = "usage_limit_reached";
    public const string MeterNotFound = "meter_not_found";
    public const string RateLimited = "rate_limited";
}

/// <summary>A refusal from the licence API: <see cref="Code"/> is stable, the message English.</summary>
public sealed class LicenseApiException : Exception
{
    public int Status { get; }
    public string Code { get; }
    public LicenseApiException(int status, string code, string message) : base($"licence API {status} {code}: {message}")
    { Status = status; Code = code; }
}

/// <summary>The answer was not signed by your shop's key, or not for this request.</summary>
public sealed class BadSignatureException : Exception
{
    public BadSignatureException(string message = "licence answer signature does not verify") : base(message) { }
}

/// <summary>A downloaded file does not match the signed SHA-256.</summary>
public sealed class ChecksumMismatchException : Exception
{
    public ChecksumMismatchException() : base("downloaded file checksum mismatch") { }
}

/// <summary>The person did not allow the sign-in, or it expired.</summary>
public sealed class SignInException : Exception
{
    public string Reason { get; }
    public SignInException(string reason) : base("sign-in " + reason) { Reason = reason; }
}

/// <summary>A signed answer or document: payload bytes and their signature; Kid names the key.</summary>
public sealed record SignedToken(
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("payload")] string Payload,
    [property: JsonPropertyName("signature")] string Signature,
    [property: JsonPropertyName("kid")] string? Kid = null);

/// <summary>A verified licence answer.</summary>
public sealed class Token
{
    [JsonPropertyName("v")] public int Version { get; set; }
    [JsonPropertyName("license_id")] public string LicenseId { get; set; } = "";
    [JsonPropertyName("product_id")] public string ProductId { get; set; } = "";
    [JsonPropertyName("tenant_id")] public string TenantId { get; set; } = "";
    [JsonPropertyName("machine_fingerprint")] public string MachineFingerprint { get; set; } = "";
    /// <summary>valid | lapsed | blocked</summary>
    [JsonPropertyName("status")] public string Status { get; set; } = "";
    [JsonPropertyName("reason")] public string? Reason { get; set; }
    /// <summary>perpetual | subscription | trial</summary>
    [JsonPropertyName("license_type")] public string LicenseType { get; set; } = "";
    [JsonPropertyName("expires_at")] public string? ExpiresAt { get; set; }
    [JsonPropertyName("updates_policy")] public string UpdatesPolicy { get; set; } = "";
    [JsonPropertyName("updates_until")] public string? UpdatesUntil { get; set; }
    [JsonPropertyName("support_policy")] public string SupportPolicy { get; set; } = "";
    [JsonPropertyName("support_until")] public string? SupportUntil { get; set; }
    [JsonPropertyName("features")] public List<string> Features { get; set; } = new();
    [JsonPropertyName("issued_at")] public string IssuedAt { get; set; } = "";
    [JsonPropertyName("checkin_after")] public string CheckinAfter { get; set; } = "";
    [JsonPropertyName("valid_until")] public string ValidUntil { get; set; } = "";
    [JsonPropertyName("nonce")] public string? Nonce { get; set; }
    /// <summary>node_locked, or floating: a lease — renew (Check) and Release on exit.</summary>
    [JsonPropertyName("license_model")] public string? LicenseModel { get; set; }
    /// <summary>key | user (signed in)</summary>
    [JsonPropertyName("auth")] public string? Auth { get; set; }
    [JsonPropertyName("seats")] public int Seats { get; set; }
    /// <summary>Activated with a licence file; no check-ins.</summary>
    [JsonPropertyName("offline")] public bool Offline { get; set; }
    /// <summary>SKU of the licence's current plan; null when the product has none.</summary>
    [JsonPropertyName("sku")] public string? Sku { get; set; }

    static DateTimeOffset? Parse(string? s) =>
        DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    public bool HasFeature(string name) => Features.Contains(name);
    public bool IsTrial => LicenseType == "trial";

    public int TrialDaysLeft(DateTimeOffset now)
    {
        var end = Parse(ExpiresAt);
        if (!IsTrial || end is null || now >= end) return 0;
        return (int)((end.Value - now).TotalDays) + 1;
    }

    /// <summary>Whether a build released at <paramref name="buildDate"/> is within the updates period.</summary>
    public bool CoversBuild(DateTimeOffset buildDate)
    {
        if (UpdatesPolicy != "term") return true;
        var until = Parse(UpdatesUntil);
        return until is not null && buildDate <= until;
    }

    /// <summary>The gate before the software starts working.</summary>
    public bool CanRun(string fingerprint, DateTimeOffset? buildDate, DateTimeOffset now)
    {
        if (Status == "blocked" || MachineFingerprint != fingerprint) return false;
        var validUntil = Parse(ValidUntil);
        if (validUntil is null || now > validUntil) return false;
        var issued = Parse(IssuedAt);
        if (issued is not null && now < issued.Value.AddMinutes(-10)) return false; // clock set back
        if (Status == "lapsed" || UpdatesPolicy == "term") return buildDate is null || CoversBuild(buildDate.Value);
        return Status == "valid";
    }

    public bool NeedsCheckin(DateTimeOffset now)
    {
        var after = Parse(CheckinAfter);
        return after is null || now >= after;
    }
}

public static class TokenVerifier
{
    /// <summary>A public key's id: the first 16 hex characters of its SHA-256.</summary>
    public static string KeyId(byte[] publicKey) => Convert.ToHexString(SHA256.HashData(publicKey)).ToLowerInvariant()[..16];

    /// <summary>Verify a signature with the key named by kid (or any key) and return the payload bytes.</summary>
    public static byte[] VerifyBytes(IReadOnlyDictionary<string, byte[]> keys, SignedToken signed)
    {
        byte[] raw, sig;
        try
        {
            raw = Convert.FromBase64String(signed.Payload);
            sig = Convert.FromBase64String(signed.Signature);
        }
        catch (Exception e) when (e is FormatException or ArgumentNullException) { throw new BadSignatureException(); }
        if (sig.Length != 64) throw new BadSignatureException();
        IEnumerable<byte[]> candidates = !string.IsNullOrEmpty(signed.Kid)
            ? (keys.TryGetValue(signed.Kid, out var k) ? new[] { k } : Array.Empty<byte[]>())
            : keys.Values;
        foreach (var pub in candidates)
        {
            var v = new Ed25519Signer();
            v.Init(false, new Ed25519PublicKeyParameters(pub, 0));
            v.BlockUpdate(raw, 0, raw.Length);
            if (v.VerifySignature(sig)) return raw;
        }
        throw new BadSignatureException();
    }

    /// <summary>Check a signed answer against one shop key and parse its payload.</summary>
    public static Token Verify(byte[] publicKey, SignedToken signed) =>
        JsonSerializer.Deserialize<Token>(VerifyBytes(new Dictionary<string, byte[]> { [KeyId(publicKey)] = publicKey }, signed))
        ?? throw new BadSignatureException("empty payload");
}

public sealed class LicenseConfig
{
    public required string Tenant { get; init; }
    public required string PublicKeyHex { get; init; }
    /// <summary>Further keys to accept (ship old and new during a key rotation).</summary>
    public IReadOnlyList<string> ExtraPublicKeysHex { get; init; } = Array.Empty<string>();
    /// <summary>Product id: trials and sign-in need it.</summary>
    public string? ProductId { get; init; }
    /// <summary>Sign-in only, used when ProductId is empty: names the product by its SKU
    /// (it stays the same when the shop renames the product).</summary>
    public string? Sku { get; init; }
    public string BaseUrl { get; init; } = LicenseClient.DefaultBaseUrl;
    public string? Fingerprint { get; init; }
    public string? MachineLabel { get; init; }
    public string AppVersion { get; init; } = "";
    public DateTimeOffset? BuildDate { get; init; }
    public string? CachePath { get; init; }
    public bool SendHardwareInfo { get; init; } = true;
    public HttpClient? HttpClient { get; init; }
    public Func<DateTimeOffset>? Now { get; init; }
}

public sealed record LicenseState(Token? Token, bool CanRun, bool Online, Exception? Error);

public sealed record SignIn(string DeviceCode, string UserCode, string VerificationUrl, int ExpiresIn, int Interval, DateTimeOffset Started);

public sealed class ManifestRelease
{
    [JsonPropertyName("version")] public string Version { get; set; } = "";
    [JsonPropertyName("channel")] public string Channel { get; set; } = "";
    [JsonPropertyName("released_at")] public string ReleasedAt { get; set; } = "";
    [JsonPropertyName("file_id")] public string? FileId { get; set; }
    [JsonPropertyName("file_name")] public string? FileName { get; set; }
    [JsonPropertyName("file_size")] public long FileSize { get; set; }
    [JsonPropertyName("sha256")] public string? Sha256 { get; set; }
}

/// <summary>The verified update manifest.</summary>
public sealed class UpdateInfo
{
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("update_available")] public bool UpdateAvailable { get; set; }
    [JsonPropertyName("latest")] public ManifestRelease? Latest { get; set; }
    /// <summary>A newer version outside the updates period (renew to get it).</summary>
    [JsonPropertyName("newer_blocked")] public ManifestRelease? NewerBlocked { get; set; }
    [JsonPropertyName("machine_fingerprint")] public string MachineFingerprint { get; set; } = "";
    [JsonPropertyName("nonce")] public string Nonce { get; set; } = "";
}

/// <summary>A usage meter's verified state.</summary>
public sealed class Usage
{
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("meter")] public string Meter { get; set; } = "";
    [JsonPropertyName("used")] public long Used { get; set; }
    [JsonPropertyName("limit")] public long Limit { get; set; }
    [JsonPropertyName("remaining")] public long Remaining { get; set; }
    [JsonPropertyName("period")] public string Period { get; set; } = "";
    [JsonPropertyName("machine_fingerprint")] public string MachineFingerprint { get; set; } = "";
    [JsonPropertyName("nonce")] public string Nonce { get; set; } = "";
}

/// <summary>Talks to the licence API for one installation of your product.</summary>
public sealed class LicenseClient
{
    public const string DefaultBaseUrl = "https://api.dirora.com/api/licenses/v";

    readonly LicenseConfig _cfg;
    readonly Dictionary<string, byte[]> _keys = new();
    readonly string _base;
    readonly HttpClient _http;
    readonly Func<DateTimeOffset> _now;
    HardwareInfo? _hw;

    public string Fingerprint { get; }
    public string LicenseKey { get; private set; } = "";
    public string ActivationSecret { get; private set; } = "";
    public bool SignedIn => ActivationSecret != "";

    sealed class CacheFile
    {
        [JsonPropertyName("license_key")] public string? LicenseKey { get; set; }
        [JsonPropertyName("activation_secret")] public string? ActivationSecret { get; set; }
        [JsonPropertyName("token")] public SignedToken? Token { get; set; }
        [JsonPropertyName("pending_offline_nonce")] public string? PendingOfflineNonce { get; set; }
    }

    static readonly JsonSerializerOptions JsonOpts = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public LicenseClient(LicenseConfig cfg)
    {
        if (string.IsNullOrEmpty(cfg.Tenant)) throw new ArgumentException("Tenant is required");
        foreach (var h in new[] { cfg.PublicKeyHex }.Concat(cfg.ExtraPublicKeysHex))
        {
            byte[] pub;
            try { pub = Convert.FromHexString(h.Trim()); } catch (FormatException) { pub = Array.Empty<byte>(); }
            if (pub.Length != 32) throw new ArgumentException("public keys must be 64 hex characters");
            _keys[TokenVerifier.KeyId(pub)] = pub;
        }
        _cfg = cfg;
        _base = cfg.BaseUrl.TrimEnd('/');
        _http = cfg.HttpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        _now = cfg.Now ?? (() => DateTimeOffset.UtcNow);
        Fingerprint = string.IsNullOrEmpty(cfg.Fingerprint) ? Machine.Fingerprint(cfg.Tenant) : cfg.Fingerprint;
        var c = LoadCache();
        LicenseKey = c?.LicenseKey ?? "";
        ActivationSecret = c?.ActivationSecret ?? "";
    }

    public Token Verify(SignedToken signed) =>
        JsonSerializer.Deserialize<Token>(TokenVerifier.VerifyBytes(_keys, signed)) ?? throw new BadSignatureException("empty payload");

    static string NewNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();

    HardwareInfo Hardware() => !_cfg.SendHardwareInfo
        ? new HardwareInfo(new Dictionary<string, string>(), false)
        : _hw ??= Machine.Collect(_cfg.Tenant);

    async Task<HttpResponseMessage> PostAsync(string path, JsonObject body, CancellationToken ct, bool stream = false)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, _base + path) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
        var res = await _http.SendAsync(req, stream ? HttpCompletionOption.ResponseHeadersRead : HttpCompletionOption.ResponseContentRead, ct);
        if ((int)res.StatusCode >= 400)
        {
            string code = "", msg = "";
            try
            {
                using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
                if (doc.RootElement.TryGetProperty("error", out var e)) code = e.GetString() ?? "";
                if (doc.RootElement.TryGetProperty("message", out var m)) msg = m.GetString() ?? "";
            }
            catch (JsonException) { }
            res.Dispose();
            throw new LicenseApiException((int)res.StatusCode, code, msg);
        }
        return res;
    }

    async Task<JsonElement> PostDataAsync(string path, JsonObject body, CancellationToken ct)
    {
        using var res = await PostAsync(path, body, ct);
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        return doc.RootElement.GetProperty("data").Clone();
    }

    JsonObject ClientInfo(JsonObject body, string? nonce)
    {
        var hw = Hardware();
        body["tenant"] = _cfg.Tenant;
        body["machine_fingerprint"] = Fingerprint;
        body["machine_label"] = _cfg.MachineLabel ?? Environment.MachineName;
        body["platform"] = Machine.Platform();
        body["app_version"] = _cfg.AppVersion;
        var comps = new JsonObject();
        foreach (var (k, v) in hw.Components) comps[k] = v;
        body["components"] = comps;
        body["virtual"] = hw.Virtual;
        if (nonce is not null) body["nonce"] = nonce;
        return body;
    }

    JsonObject Credential(JsonObject body)
    {
        if (ActivationSecret != "") body["activation_secret"] = ActivationSecret;
        else if (LicenseKey != "") body["license_key"] = LicenseKey;
        else throw new LicenseApiException(0, ErrorCodes.MachineNotActivated, "no licence activated on this machine");
        return body;
    }

    Token Accept(SignedToken signed, string nonce, CacheFile store)
    {
        var tok = Verify(signed);
        if (tok.Nonce != nonce || tok.MachineFingerprint != Fingerprint)
            throw new BadSignatureException("licence answer is not for this request");
        store.Token = signed;
        SaveCache(store);
        return tok;
    }

    async Task<Token> TokenCallAsync(string path, JsonObject body, CacheFile store, CancellationToken ct)
    {
        var nonce = NewNonce();
        var data = await PostDataAsync(path, ClientInfo(body, nonce), ct);
        return Accept(data.Deserialize<SignedToken>()!, nonce, store);
    }

    /// <summary>Register this machine (or take a floating seat) with a licence key.</summary>
    public async Task<Token> ActivateAsync(string licenseKey, string activationCode = "", CancellationToken ct = default)
    {
        var key = licenseKey.Trim().ToUpperInvariant();
        var tok = await TokenCallAsync("/activate", new JsonObject { ["license_key"] = key, ["activation_code"] = activationCode },
            new CacheFile { LicenseKey = key }, ct);
        LicenseKey = key;
        ActivationSecret = "";
        return tok;
    }

    /// <summary>Check in online (renews a floating seat).</summary>
    public Task<Token> ValidateAsync(CancellationToken ct = default) =>
        TokenCallAsync("/validate", Credential(new JsonObject()),
            new CacheFile { LicenseKey = NullIfEmpty(LicenseKey), ActivationSecret = NullIfEmpty(ActivationSecret) }, ct);

    static string? NullIfEmpty(string s) => s == "" ? null : s;

    /// <summary>Free a floating seat when the app closes (the licence stays on the machine).</summary>
    public async Task ReleaseAsync(CancellationToken ct = default)
    {
        if (LicenseKey == "" && ActivationSecret == "") return;
        using var _ = await PostAsync("/deactivate", Credential(new JsonObject { ["tenant"] = _cfg.Tenant, ["machine_fingerprint"] = Fingerprint }), ct);
    }

    /// <summary>Free this machine's place and forget the licence on it.</summary>
    public async Task DeactivateAsync(CancellationToken ct = default)
    {
        await ReleaseAsync(ct);
        LicenseKey = "";
        ActivationSecret = "";
        if (_cfg.CachePath is not null && File.Exists(_cfg.CachePath)) File.Delete(_cfg.CachePath);
    }

    /// <summary>Start-up routine: cached answer while fresh, online when due, cache as fallback within the offline grace.</summary>
    public async Task<LicenseState> CheckAsync(CancellationToken ct = default)
    {
        var now = _now();
        var cached = CachedToken();
        var bd = _cfg.BuildDate;
        if (cached is not null && (cached.Offline || !cached.NeedsCheckin(now))) return new(cached, cached.CanRun(Fingerprint, bd, now), false, null);
        Exception err;
        try
        {
            var tok = await ValidateAsync(ct);
            return new(tok, tok.CanRun(Fingerprint, bd, _now()), true, null);
        }
        catch (LicenseApiException e) when (e.Status is > 0 and < 500 and not 429) { return new(null, false, false, e); }
        catch (Exception e) when (e is LicenseApiException or HttpRequestException or TaskCanceledException or BadSignatureException) { err = e; }
        return cached is not null ? new(cached, cached.CanRun(Fingerprint, bd, now), false, err) : new(null, false, false, err);
    }

    /// <summary>Start (or resume) this machine's free trial of <see cref="LicenseConfig.ProductId"/>.</summary>
    public async Task<Token> StartTrialAsync(string email = "", CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_cfg.ProductId)) throw new InvalidOperationException("ProductId is required for trials");
        var nonce = NewNonce();
        var d = await PostDataAsync("/trials/start", ClientInfo(new JsonObject { ["product_id"] = _cfg.ProductId, ["email"] = email }, nonce), ct);
        var key = d.GetProperty("license_key").GetString()!.ToUpperInvariant();
        var tok = Accept(d.GetProperty("token").Deserialize<SignedToken>()!, nonce, new CacheFile { LicenseKey = key });
        LicenseKey = key;
        ActivationSecret = "";
        return tok;
    }

    /// <summary>Begin signing this machine in with a customer account: show UserCode and open VerificationUrl.</summary>
    public async Task<SignIn> StartSignInAsync(CancellationToken ct = default)
    {
        JsonObject product;
        if (!string.IsNullOrEmpty(_cfg.ProductId)) product = new JsonObject { ["product_id"] = _cfg.ProductId };
        else if (!string.IsNullOrEmpty(_cfg.Sku)) product = new JsonObject { ["sku"] = _cfg.Sku };
        else throw new InvalidOperationException("ProductId or Sku is required for sign-in");
        var d = await PostDataAsync("/device/start", ClientInfo(product, null), ct);
        return new SignIn(d.GetProperty("device_code").GetString()!, d.GetProperty("user_code").GetString()!,
            d.GetProperty("verification_url").GetString()!, d.GetProperty("expires_in").GetInt32(), d.GetProperty("interval").GetInt32(), _now());
    }

    /// <summary>Ask once; null while waiting for approval.</summary>
    public async Task<Token?> PollSignInAsync(SignIn s, CancellationToken ct = default)
    {
        var nonce = NewNonce();
        var d = await PostDataAsync("/device/poll", new JsonObject { ["tenant"] = _cfg.Tenant, ["device_code"] = s.DeviceCode, ["nonce"] = nonce }, ct);
        switch (d.GetProperty("status").GetString())
        {
            case "pending": return null;
            case "denied": throw new SignInException("denied");
            case "expired": throw new SignInException("expired");
        }
        var secret = d.GetProperty("activation_secret").GetString()!;
        var tok = Accept(d.GetProperty("token").Deserialize<SignedToken>()!, nonce, new CacheFile { ActivationSecret = secret });
        LicenseKey = "";
        ActivationSecret = secret;
        return tok;
    }

    public async Task<Token> WaitForSignInAsync(SignIn s, CancellationToken ct = default)
    {
        while (true)
        {
            var tok = await PollSignInAsync(s, ct);
            if (tok is not null) return tok;
            if (_now() > s.Started.AddSeconds(s.ExpiresIn)) throw new SignInException("expired");
            await Task.Delay(TimeSpan.FromSeconds(Math.Max(s.Interval, 2)), ct);
        }
    }

    /// <summary>Request text for a machine without internet (save as a .req file).</summary>
    public string OfflineRequest(string licenseKey)
    {
        if (_cfg.CachePath is null) throw new InvalidOperationException("CachePath is required for offline activation");
        var nonce = NewNonce();
        var req = ClientInfo(new JsonObject
        {
            ["v"] = 1, ["kind"] = "offline_request", ["license_key"] = licenseKey.Trim().ToUpperInvariant(), ["product_id"] = _cfg.ProductId ?? "",
        }, nonce);
        req.Remove("tenant");
        var cache = LoadCache() ?? new CacheFile();
        cache.PendingOfflineNonce = nonce;
        SaveCache(cache);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(req.ToJsonString()));
    }

    /// <summary>Check and store the licence file answering this machine's request.</summary>
    public Token ImportOfflineLicence(string fileContent)
    {
        JsonElement f;
        try { f = JsonDocument.Parse(fileContent).RootElement; }
        catch (JsonException) { throw new ArgumentException("not a licence file"); }
        if (!f.TryGetProperty("kind", out var kind) || kind.GetString() != "dirora_offline_licence") throw new ArgumentException("not a licence file");
        var pending = LoadCache()?.PendingOfflineNonce ?? throw new InvalidOperationException("no offline request is pending on this machine");
        var signed = f.GetProperty("token").Deserialize<SignedToken>()!;
        var tok = Verify(signed);
        if (!tok.Offline || tok.Nonce != pending || tok.MachineFingerprint != Fingerprint)
            throw new BadSignatureException("licence file is not for this request");
        SaveCache(new CacheFile { Token = signed });
        LicenseKey = "";
        ActivationSecret = "";
        return tok;
    }

    /// <summary>Count amount on a usage meter (0 reads it).</summary>
    public async Task<Usage> ReportUsageAsync(string meter, long amount = 1, string idempotencyKey = "", CancellationToken ct = default)
    {
        var nonce = NewNonce();
        var d = await PostDataAsync("/usage", Credential(new JsonObject
        {
            ["tenant"] = _cfg.Tenant, ["machine_fingerprint"] = Fingerprint, ["meter"] = meter, ["amount"] = amount,
            ["idempotency_key"] = idempotencyKey, ["nonce"] = nonce,
        }), ct);
        var u = JsonSerializer.Deserialize<Usage>(TokenVerifier.VerifyBytes(_keys, d.Deserialize<SignedToken>()!))!;
        if (u.Kind != "usage" || u.Nonce != nonce || u.MachineFingerprint != Fingerprint) throw new BadSignatureException("usage answer is not for this request");
        return u;
    }

    /// <summary>The verified update manifest (<paramref name="channel"/>: stable | beta).</summary>
    public async Task<UpdateInfo> CheckForUpdateAsync(string channel = "stable", CancellationToken ct = default)
    {
        var nonce = NewNonce();
        var d = await PostDataAsync("/updates/check", Credential(new JsonObject
        {
            ["tenant"] = _cfg.Tenant, ["machine_fingerprint"] = Fingerprint, ["current_version"] = _cfg.AppVersion,
            ["platform"] = Machine.Platform(), ["arch"] = Machine.Arch(), ["channel"] = channel, ["nonce"] = nonce,
        }), ct);
        if (!d.TryGetProperty("manifest", out var m) || m.ValueKind != JsonValueKind.Object) throw new BadSignatureException();
        var info = JsonSerializer.Deserialize<UpdateInfo>(TokenVerifier.VerifyBytes(_keys, m.Deserialize<SignedToken>()!))!;
        if (info.Kind != "update" || info.Nonce != nonce || info.MachineFingerprint != Fingerprint) throw new BadSignatureException("update answer is not for this request");
        return info;
    }

    /// <summary>Stream a release (from the manifest) into <paramref name="output"/>, checking the signed SHA-256.</summary>
    public async Task DownloadAsync(ManifestRelease release, Stream output, CancellationToken ct = default)
    {
        using var res = await PostAsync("/releases/download", Credential(new JsonObject
        {
            ["tenant"] = _cfg.Tenant, ["machine_fingerprint"] = Fingerprint, ["file_id"] = release.FileId,
        }), ct, stream: true);
        var want = (release.Sha256 ?? (res.Headers.TryGetValues("X-Checksum-SHA256", out var v) ? v.First() : "")).ToLowerInvariant();
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var body = await res.Content.ReadAsStreamAsync(ct);
        var buf = new byte[1 << 16];
        int n;
        while ((n = await body.ReadAsync(buf, ct)) > 0)
        {
            sha.AppendData(buf, 0, n);
            await output.WriteAsync(buf.AsMemory(0, n), ct);
        }
        if (want != "" && want != Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant()) throw new ChecksumMismatchException();
    }

    CacheFile? LoadCache()
    {
        if (_cfg.CachePath is null || !File.Exists(_cfg.CachePath)) return null;
        try { return JsonSerializer.Deserialize<CacheFile>(File.ReadAllText(_cfg.CachePath)); }
        catch (JsonException) { return null; }
    }

    void SaveCache(CacheFile f)
    {
        if (_cfg.CachePath is null) return;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_cfg.CachePath))!);
        var tmp = _cfg.CachePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(f, JsonOpts));
        File.Move(tmp, _cfg.CachePath, overwrite: true);
    }

    Token? CachedToken()
    {
        var c = LoadCache();
        if (c?.Token is null) return null;
        try { return Verify(c.Token); } catch (BadSignatureException) { return null; }
    }
}
