// Q047. Observe a real elapsed-hour refresh without changing the reference clock.
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run the feed-transition probe in a separate network namespace");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
using var manifest = JsonDocument.Parse(File.ReadAllBytes(args[1]));
using var common = JsonDocument.Parse(File.ReadAllBytes(args[2]));
var assemblies = new List<object>();
foreach (var assembly in new[] { typeof(DnsWebService).Assembly, typeof(DnsDatagram).Assembly,
                                Assembly.Load("DnsServerCore.ApplicationCommon") })
{
    string name = assembly.GetName().Name!;
    string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    var expected = name == "DnsServerCore.ApplicationCommon"
        ? common.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
            .Single(row => row.GetProperty("identity").GetString() == assembly.FullName).GetProperty("sha256")
        : manifest.RootElement.GetProperty("build_sha256").GetProperty(name);
    if (sha256 != expected.GetString())
        throw new InvalidDataException($"Reference assembly digest mismatch: {name}");
    assemblies.Add(new { identity = assembly.FullName, sha256 });
}

string password = Console.ReadLine() ?? throw new InvalidDataException("Missing fixture credential");
string peer = $"http://127.0.0.1:{ushort.Parse(args[4], CultureInfo.InvariantCulture)}/";
Environment.SetEnvironmentVariable("DNS_SERVER_ADMIN_PASSWORD", password);
Environment.SetEnvironmentVariable("DNS_SERVER_WEB_SERVICE_HTTP_PORT", "53555");
Environment.SetEnvironmentVariable("DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES", "127.0.0.1");
await using var server = new DnsWebService(true, args[3], new Uri("http://127.0.0.1:9/no-update"));
await server.StartAsync(true);
using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
{
    BaseAddress = new Uri("http://127.0.0.1:53555/api/"), Timeout = TimeSpan.FromSeconds(6)
};
var login = await Post("user/login", new() { ["user"] = "admin", ["pass"] = password });
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.GetProperty("token").GetString());
Console.WriteLine(JsonSerializer.Serialize(new {
    pid = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
}));

var lists = server.DnsServer.BlockListZoneManager;
var allowField = lists.GetType().GetField("_allowListZone", BindingFlags.Instance | BindingFlags.NonPublic)
    ?? throw new MissingFieldException("Pinned allow-list observer field was not found");
string[] markers = ["old", "obsolete", "current", "canary"];
DateTime previous = default;
while (Console.ReadLine() is string command)
{
    switch (command)
    {
        case "block" or "allow" or "disabled":
            previous = lists.BlockListLastUpdatedOn;
            string prefix = command switch { "allow" => "!", "disabled" => "#", _ => "" };
            await Post("settings/set", new() {
                ["enableBlocking"] = "true", ["blockingType"] = "NxDomain",
                ["blockListUpdateIntervalHours"] = "1",
                ["blockListUrls"] = prefix + peer + "subject," + peer + "canary",
            });
            break;
        case "refresh":
            previous = lists.BlockListLastUpdatedOn;
            await Post("settings/forceUpdateBlockLists", new());
            break;
        case "finish":
            await WaitFor(() => lists.BlockListLastUpdatedOn > previous);
            break;
        case "settled":
            await WaitFor(() => IsBlocked("canary") && (IsBlocked("current") || IsAllowed("current")));
            break;
        case "checkpoint":
            previous = lists.BlockListLastUpdatedOn;
            break;
        case "snapshot":
            break;
        default:
            throw new InvalidDataException("Invalid feed-transition command");
    }
    var readback = (await Post("settings/get", new())).GetProperty("response");
    string[] urls = readback.GetProperty("blockListUrls").EnumerateArray().Select(row => row.GetString()!).ToArray();
    if (urls.Length != 2 || urls[1] != peer + "canary"
        || !new[] { peer + "subject", "!" + peer + "subject", "#" + peer + "subject" }.Contains(urls[0])
        || !lists.BlockListUrls.SequenceEqual(urls)
        || readback.GetProperty("blockListUpdateIntervalHours").GetInt32() != 1 || !lists.BlockListUpdateEnabled
        || !readback.GetProperty("enableBlocking").GetBoolean()
        || readback.GetProperty("blockingType").GetString() != "NxDomain")
        throw new InvalidDataException("Unexpected feed-transition management readback");
    string role = urls[0].StartsWith('!') ? "allow" : urls[0].StartsWith('#') ? "disabled" : "block";
    Console.WriteLine(JsonSerializer.Serialize(new {
        command, role, utc_now = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
        last_updated_on_utc = lists.BlockListLastUpdatedOn.ToString("O", CultureInfo.InvariantCulture),
        automatic_refresh_enabled = lists.BlockListUpdateEnabled, global_blocking_enabled = readback.GetProperty("enableBlocking").GetBoolean(), canary_configured = true,
        blocked = markers.Where(IsBlocked).ToArray(),
        allowed = markers.Where(IsAllowed).ToArray(),
    }));
}
await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Advisory dependency loaded");

bool IsBlocked(string marker)
{
    var question = new DnsQuestionRecord(marker + ".lab.example.com", DnsResourceRecordType.A, DnsClass.IN);
    var query = new DnsDatagram(100, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
                              DnsResponseCode.NoError, [question]);
    var reply = lists.Query(query);
    if (reply is not null && reply.RCODE != DnsResponseCode.NxDomain)
        throw new InvalidDataException("Unexpected blocking response");
    return reply is not null;
}

bool IsAllowed(string marker) =>
    ((IReadOnlyDictionary<string, object>)allowField.GetValue(lists)!).ContainsKey(marker + ".lab.example.com");

static async Task WaitFor(Func<bool> ready)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    while (!ready())
        await Task.Delay(10, timeout.Token);
}

async Task<JsonElement> Post(string path, Dictionary<string, string> fields)
{
    using var form = new FormUrlEncodedContent(fields);
    using var response = await http.PostAsync(path, form);
    using var result = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
    if (response.StatusCode != HttpStatusCode.OK || result.RootElement.GetProperty("status").GetString() != "ok")
        throw new InvalidDataException($"Original API request failed: {path}");
    return result.RootElement.Clone();
}
