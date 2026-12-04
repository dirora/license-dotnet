using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Dirora.License;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

public class LicenseTests
{
    const string Key = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE";

    static JsonElement Vector() => JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "token-v2.json"))).RootElement;

    [Fact]
    public void ServerVectorVerifiesKidAndManifest()
    {
        var v = Vector();
        var pub = Convert.FromHexString(v.GetProperty("public_key_hex").GetString()!);
        Assert.Equal(v.GetProperty("kid").GetString(), TokenVerifier.KeyId(pub));
        var signed = v.GetProperty("response").GetProperty("data").Deserialize<SignedToken>()!;
        var tok = TokenVerifier.Verify(pub, signed);
        Assert.Equal("valid", tok.Status);
        Assert.Equal("node_locked", tok.LicenseModel);
        var fp = tok.MachineFingerprint;
        var now = DateTimeOffset.Parse("2026-11-30T00:00:00Z");
        Assert.True(tok.CanRun(fp, DateTimeOffset.Parse("2027-01-01T00:00:00Z"), now));
        Assert.False(tok.CanRun(fp, DateTimeOffset.Parse("2027-08-01T00:00:00Z"), now));
        var raw = Encoding.UTF8.GetString(Convert.FromBase64String(signed.Payload)).Replace("\"valid\"", "\"VALID\"");
        Assert.Throws<BadSignatureException>(() => TokenVerifier.Verify(pub, signed with { Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)) }));
        var keys = new Dictionary<string, byte[]> { [TokenVerifier.KeyId(pub)] = pub };
        var m = JsonDocument.Parse(TokenVerifier.VerifyBytes(keys, v.GetProperty("update_manifest").Deserialize<SignedToken>()!)).RootElement;
        Assert.Equal(Convert.ToHexString(SHA256.HashData("binary"u8.ToArray())).ToLowerInvariant(), m.GetProperty("latest").GetProperty("sha256").GetString());
    }

    sealed class FakeApi : HttpMessageHandler
    {
        public readonly Ed25519PrivateKeyParameters Priv;
        public readonly string PubHex;
        readonly string _kid;
        public bool Floating, Approved, Offline;
        public readonly HashSet<string> Seats = new();
        readonly HashSet<string> _seen = new();
        long _used;
        string _deviceFp = "";
        /// <summary>How the last sign-in named the product: "product_id=… sku=…".</summary>
        public string SignInFor = "";

        public FakeApi()
        {
            var gen = new Ed25519KeyPairGenerator();
            gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
            var kp = gen.GenerateKeyPair();
            Priv = (Ed25519PrivateKeyParameters)kp.Private;
            var pub = ((Ed25519PublicKeyParameters)kp.Public).GetEncoded();
            PubHex = Convert.ToHexString(pub);
            _kid = TokenVerifier.KeyId(pub);
        }

        public JsonObject Sign(JsonObject payload)
        {
            var p = Encoding.UTF8.GetBytes(payload.ToJsonString());
            var s = new Ed25519Signer();
            s.Init(true, Priv);
            s.BlockUpdate(p, 0, p.Length);
            return new JsonObject { ["alg"] = "Ed25519", ["kid"] = _kid, ["payload"] = Convert.ToBase64String(p), ["signature"] = Convert.ToBase64String(s.GenerateSignature()) };
        }

        static string Iso(DateTimeOffset d) => d.ToString("yyyy-MM-ddTHH:mm:ssZ");

        JsonObject Token(string fp, string nonce, string auth, JsonObject? extra = null)
        {
            var now = DateTimeOffset.UtcNow;
            var valid = Floating ? TimeSpan.FromMinutes(10) : TimeSpan.FromHours(48);
            var p = new JsonObject
            {
                ["v"] = 2, ["status"] = "valid", ["machine_fingerprint"] = fp, ["nonce"] = nonce, ["updates_policy"] = "lifetime",
                ["license_model"] = Floating ? "floating" : "node_locked", ["auth"] = auth, ["sku"] = "PLAN-PRO",
                ["issued_at"] = Iso(now), ["checkin_after"] = Iso(now + valid / 2), ["valid_until"] = Iso(now + valid),
            };
            foreach (var (k, v) in extra ?? new JsonObject()) p[k] = v?.DeepClone();
            return Sign(p);
        }

        static HttpResponseMessage Json(HttpStatusCode code, JsonNode body) => new(code) { Content = new StringContent(body.ToJsonString()) };
        static HttpResponseMessage Data(JsonNode data) => Json(HttpStatusCode.OK, new JsonObject { ["data"] = data });

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            if (Offline) throw new HttpRequestException("offline");
            var b = JsonNode.Parse(await req.Content!.ReadAsStringAsync(ct))!.AsObject();
            string S(string k) => b[k]?.GetValue<string>() ?? "";
            var ok = S("license_key") == Key || S("activation_secret") == "secret-1";
            switch (req.RequestUri!.AbsolutePath)
            {
                case "/activate" or "/validate":
                    if (!ok) return Json(HttpStatusCode.NotFound, new JsonObject { ["error"] = "license_not_found" });
                    if (Floating)
                    {
                        if (!Seats.Contains(S("machine_fingerprint")) && Seats.Count >= 1) return Json(HttpStatusCode.Conflict, new JsonObject { ["error"] = "no_seat_available" });
                        Seats.Add(S("machine_fingerprint"));
                    }
                    return Data(Token(S("machine_fingerprint"), S("nonce"), S("activation_secret") != "" ? "user" : "key"));
                case "/deactivate":
                    Seats.Remove(S("machine_fingerprint"));
                    return Data(new JsonObject());
                case "/trials/start":
                    return Data(new JsonObject { ["license_key"] = "TTTTT-TTTTT-TTTTT-TTTTT-TTTTT",
                        ["token"] = Token(S("machine_fingerprint"), S("nonce"), "key", new JsonObject { ["license_type"] = "trial", ["expires_at"] = Iso(DateTimeOffset.UtcNow.AddDays(14)) }) });
                case "/device/start":
                    _deviceFp = S("machine_fingerprint");
                    SignInFor = $"product_id={S("product_id")} sku={S("sku")}";
                    return Data(new JsonObject { ["device_code"] = "dev-1", ["user_code"] = "ABCD-EFGH", ["verification_url"] = "https://shop/account/device", ["expires_in"] = 900, ["interval"] = 0 });
                case "/device/poll":
                    if (!Approved) return Data(new JsonObject { ["status"] = "pending" });
                    return Data(new JsonObject { ["status"] = "approved", ["activation_secret"] = "secret-1", ["token"] = Token(_deviceFp, S("nonce"), "user") });
                case "/usage":
                {
                    var amount = b["amount"]!.GetValue<long>();
                    var k = S("idempotency_key");
                    if (k != "" && _seen.Contains(k)) amount = 0;
                    if (_used + amount > 3) return Json(HttpStatusCode.Conflict, new JsonObject { ["error"] = "usage_limit_reached" });
                    _used += amount;
                    if (k != "") _seen.Add(k);
                    return Data(Sign(new JsonObject { ["kind"] = "usage", ["meter"] = S("meter"), ["used"] = _used, ["limit"] = 3, ["remaining"] = 3 - _used,
                        ["machine_fingerprint"] = S("machine_fingerprint"), ["nonce"] = S("nonce") }));
                }
                case "/updates/check":
                    return Data(new JsonObject { ["manifest"] = Sign(new JsonObject { ["kind"] = "update", ["machine_fingerprint"] = S("machine_fingerprint"), ["nonce"] = S("nonce"),
                        ["update_available"] = true, ["latest"] = new JsonObject { ["version"] = "2.0.0", ["file_id"] = "f-1",
                            ["sha256"] = Convert.ToHexString(SHA256.HashData("binary"u8.ToArray())).ToLowerInvariant() } }) });
                case "/releases/download":
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent("binary"u8.ToArray()) };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    static string TempCache() => Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString(), "licence.json");

    static LicenseClient Make(FakeApi api, string fp, string cache, TimeSpan? skew = null, string? pub = null, string[]? extra = null) => new(new LicenseConfig
    {
        Tenant = "shop", PublicKeyHex = pub ?? api.PubHex, ExtraPublicKeysHex = extra ?? Array.Empty<string>(), ProductId = "p-1",
        Fingerprint = fp, BaseUrl = "http://licence.test", CachePath = cache, HttpClient = new HttpClient(api),
        Now = () => DateTimeOffset.UtcNow + (skew ?? TimeSpan.Zero),
    });

    [Fact]
    public async Task ActivateCheckOffline()
    {
        var api = new FakeApi();
        var cache = TempCache();
        var c = Make(api, "fp-1", cache);
        var e = await Assert.ThrowsAsync<LicenseApiException>(() => c.ActivateAsync("zzzzz-zzzzz-zzzzz-zzzzz-zzzzz"));
        Assert.Equal(ErrorCodes.LicenseNotFound, e.Code);
        await c.ActivateAsync(Key.ToLowerInvariant());
        Assert.True((await c.CheckAsync()).CanRun);
        api.Offline = true;
        var later = await Make(api, "fp-1", cache, TimeSpan.FromHours(30)).CheckAsync();
        Assert.True(later.CanRun);
        Assert.False(later.Online);
        Assert.False((await Make(api, "fp-1", cache, TimeSpan.FromHours(72)).CheckAsync()).CanRun);
    }

    [Fact]
    public async Task KeyRotationAcceptsExtraKey()
    {
        var api = new FakeApi();
        var old = new FakeApi().PubHex;
        await Make(api, "fp", TempCache(), pub: old, extra: new[] { api.PubHex }).ActivateAsync(Key);
        await Assert.ThrowsAsync<BadSignatureException>(() => Make(api, "fp", TempCache(), pub: old).ActivateAsync(Key));
    }

    [Fact]
    public async Task FloatingSeatAndRelease()
    {
        var api = new FakeApi { Floating = true };
        var a = Make(api, "fp-a", TempCache());
        var b = Make(api, "fp-b", TempCache());
        Assert.Equal("floating", (await a.ActivateAsync(Key)).LicenseModel);
        Assert.Equal(ErrorCodes.NoSeatAvailable, (await Assert.ThrowsAsync<LicenseApiException>(() => b.ActivateAsync(Key))).Code);
        await a.ReleaseAsync();
        Assert.NotEqual("", a.LicenseKey);
        await b.ActivateAsync(Key);
    }

    [Fact]
    public async Task TrialAndSignIn()
    {
        var api = new FakeApi();
        var cache = TempCache();
        var c = Make(api, "fp-1", cache);
        var trial = await c.StartTrialAsync("me@example.com");
        Assert.True(trial.IsTrial);
        Assert.True(trial.TrialDaysLeft(DateTimeOffset.UtcNow) >= 13);
        var s = await c.StartSignInAsync();
        Assert.Equal("ABCD-EFGH", s.UserCode);
        Assert.Null(await c.PollSignInAsync(s));
        api.Approved = true;
        var tok = await c.WaitForSignInAsync(s);
        Assert.Equal("user", tok.Auth);
        Assert.Equal("PLAN-PRO", tok.Sku);
        Assert.Equal("product_id=p-1 sku=", api.SignInFor);
        Assert.True(c.SignedIn);
        Assert.True((await c.CheckAsync()).CanRun);
        Assert.True(Make(api, "fp-1", cache).SignedIn);
    }

    [Fact]
    public async Task SignInBySku()
    {
        var api = new FakeApi();
        var c = new LicenseClient(new LicenseConfig
        {
            Tenant = "shop", PublicKeyHex = api.PubHex, Sku = "PLAN-FREE", Fingerprint = "fp-s", BaseUrl = "http://licence.test",
            CachePath = TempCache(), HttpClient = new HttpClient(api),
        });
        await c.StartSignInAsync();
        Assert.Equal("product_id= sku=PLAN-FREE", api.SignInFor);
        var none = new LicenseClient(new LicenseConfig
        {
            Tenant = "shop", PublicKeyHex = api.PubHex, Fingerprint = "fp-n", BaseUrl = "http://licence.test",
            CachePath = TempCache(), HttpClient = new HttpClient(api),
        });
        await Assert.ThrowsAsync<InvalidOperationException>(() => none.StartSignInAsync());
    }

    [Fact]
    public async Task UsageUpdatesDownload()
    {
        var api = new FakeApi();
        var c = Make(api, "fp-1", TempCache());
        await c.ActivateAsync(Key);
        Assert.Equal(2, (await c.ReportUsageAsync("exports", 2, "job-1")).Used);
        Assert.Equal(2, (await c.ReportUsageAsync("exports", 2, "job-1")).Used);
        Assert.Equal(ErrorCodes.UsageLimit, (await Assert.ThrowsAsync<LicenseApiException>(() => c.ReportUsageAsync("exports", 2, "job-2"))).Code);
        var info = await c.CheckForUpdateAsync();
        Assert.True(info.UpdateAvailable);
        var ms = new MemoryStream();
        await c.DownloadAsync(info.Latest!, ms);
        Assert.Equal("binary", Encoding.UTF8.GetString(ms.ToArray()));
        info.Latest!.Sha256 = new string('0', 64);
        await Assert.ThrowsAsync<ChecksumMismatchException>(() => c.DownloadAsync(info.Latest, new MemoryStream()));
    }

    [Fact]
    public async Task OfflineRequestAndImport()
    {
        var api = new FakeApi();
        var cache = TempCache();
        var c = Make(api, "fp-air", cache);
        var req = JsonNode.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(c.OfflineRequest(Key))))!.AsObject();
        Assert.Equal("offline_request", req["kind"]!.GetValue<string>());
        var now = DateTimeOffset.UtcNow;
        string Answer(string nonce) => new JsonObject { ["kind"] = "dirora_offline_licence", ["v"] = 1, ["token"] = api.Sign(new JsonObject {
            ["v"] = 2, ["status"] = "valid", ["machine_fingerprint"] = "fp-air", ["nonce"] = nonce, ["offline"] = true, ["updates_policy"] = "lifetime",
            ["issued_at"] = now.ToString("yyyy-MM-ddTHH:mm:ssZ"), ["checkin_after"] = now.AddDays(365).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["valid_until"] = now.AddDays(365).ToString("yyyy-MM-ddTHH:mm:ssZ") }) }.ToJsonString();
        Assert.Throws<BadSignatureException>(() => c.ImportOfflineLicence(Answer("other")));
        Assert.True(c.ImportOfflineLicence(Answer(req["nonce"]!.GetValue<string>())).Offline);
        api.Offline = true;
        var st = await Make(api, "fp-air", cache).CheckAsync();
        Assert.True(st.CanRun);
        Assert.Null(st.Error);
    }

    [Fact]
    public void HardwareIsHashed()
    {
        var hw = Machine.Collect("shop");
        Assert.All(hw.Components.Values, v => Assert.Equal(64, v.Length));
        Assert.True(Machine.LooksVirtual("VMware Virtual Platform"));
        Assert.False(Machine.LooksVirtual("ThinkPad X1"));
    }
}
