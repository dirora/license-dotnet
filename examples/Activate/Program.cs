// Activate a licence (key, sign-in or trial) and check it, the way an app does on start-up.
//   dotnet run --project examples/Activate -- your-shop <public-key-hex> [LICENCE-KEY]
//   dotnet run --project examples/Activate -- your-shop <public-key-hex> --signin <product-id>
//   dotnet run --project examples/Activate -- your-shop <public-key-hex> --trial <product-id>
using Dirora.License;

var client = new LicenseClient(new LicenseConfig
{
    Tenant = args[0],
    PublicKeyHex = args[1],
    ProductId = args.Length > 3 ? args[3] : null,
    AppVersion = "1.0.0",
    BuildDate = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero),
    CachePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ExampleApp", "licence.json"),
});
try
{
    if (args.Length > 2 && args[2] == "--signin")
    {
        var s = await client.StartSignInAsync();
        Console.WriteLine($"Open {s.VerificationUrl} and approve code {s.UserCode}");
        await client.WaitForSignInAsync(s);
    }
    else if (args.Length > 2 && args[2] == "--trial") await client.StartTrialAsync();
    else if (args.Length > 2) await client.ActivateAsync(args[2]);
}
catch (LicenseApiException e) { Console.Error.WriteLine($"failed: {e.Code}"); return 1; }
var state = await client.CheckAsync();
if (!state.CanRun) { Console.Error.WriteLine($"licence not valid for this build: {state.Error?.Message}"); return 1; }
Console.WriteLine($"licensed ({state.Token!.Status}, {state.Token.LicenseModel}, updates until {state.Token.UpdatesUntil ?? "lifetime"}, online={state.Online})");
if (state.Token.LicenseModel == "floating") await client.ReleaseAsync(); // free the seat on exit
return 0;
