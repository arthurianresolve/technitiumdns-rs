// Development-only original settings API and source-bind observation.
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5 || new FileInfo("/proc/self/ns/net").LinkTarget == args[0])
    throw new ArgumentException("Run through the isolated source-settings harness");
CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from source-settings capture") : null;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[1]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputs = JsonDocument.Parse(File.ReadAllText(args[3]));
var spec = inputs.RootElement;
if (spec.GetProperty("case").GetString() != "S05-SOURCE-ADMISSION")
    throw new InvalidDataException("Wrong source-settings fixture");
var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies").EnumerateArray()
    .Single(row => row.GetProperty("identity").GetString()!.StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsWebService).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon") }
    .Select(assembly =>
    {
        string name = assembly.GetName().Name!;
        string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
        string? expected = name == "DnsServerCore.ApplicationCommon"
            ? common.GetProperty("sha256").GetString() : pins.GetProperty(name).GetString();
        if (digest != expected)
            throw new InvalidDataException($"Reference assembly digest mismatch: {name}");
        return new { identity = assembly.FullName, sha256 = digest };
    }).ToArray();

var web = IPEndPoint.Parse(spec.GetProperty("web").GetString()!);
var dns = IPEndPoint.Parse(spec.GetProperty("dns").GetString()!);
var peerAddress = IPEndPoint.Parse(spec.GetProperty("peer").GetString()!);
var selected = IPAddress.Parse(spec.GetProperty("selected_address").GetString()!);
var answerAddress = IPAddress.Parse(spec.GetProperty("answer").GetString()!);
int observationMs = spec.GetProperty("observation_ms").GetInt32();
if (!web.Address.Equals(IPAddress.Loopback) || !dns.Address.Equals(IPAddress.Loopback) ||
    peerAddress.Address.ToString() != "192.0.2.200" || !selected.Equals(IPAddress.Parse("192.0.2.11")))
    throw new InvalidDataException("Source-settings network endpoints changed");

using var upstream = new UdpClient(peerAddress);
using (var observer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
{
    byte[] marker = [0x73, 0x30, 0x35, 0x73, 0x72, 0x63];
    using var observerTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
    await observer.SendAsync(marker, peerAddress, observerTimeout.Token);
    var got = await upstream.ReceiveAsync(observerTimeout.Token);
    if (!got.Buffer.AsSpan().SequenceEqual(marker) ||
        !got.RemoteEndPoint.Equals(observer.Client.LocalEndPoint))
        throw new InvalidDataException("Source-settings peer observer control failed");
}

string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
Environment.SetEnvironmentVariable("DNS_SERVER_ADMIN_PASSWORD", password);
Environment.SetEnvironmentVariable("DNS_SERVER_WEB_SERVICE_HTTP_PORT", web.Port.ToString(CultureInfo.InvariantCulture));
await using var server = new DnsWebService(true, args[4], new Uri("http://127.0.0.1:9/no-update"));
await server.StartAsync(true);
using var http = new HttpClient(new HttpClientHandler { UseProxy = false })
{
    BaseAddress = new Uri($"http://{web}/"), Timeout = TimeSpan.FromSeconds(8)
};
using var loginForm = new FormUrlEncodedContent(new Dictionary<string, string>
{
    ["user"] = "admin", ["pass"] = password
});
using var loginReply = await http.PostAsync("api/user/login", loginForm);
using var login = JsonDocument.Parse(await loginReply.Content.ReadAsStringAsync());
if (loginReply.StatusCode != HttpStatusCode.OK ||
    login.RootElement.GetProperty("status").GetString() != "ok")
    throw new InvalidDataException("Synthetic source-settings login failed");
string token = login.RootElement.GetProperty("response").GetProperty("token").GetString()!;
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

Console.WriteLine(JsonSerializer.Serialize(new
{
    process = Environment.ProcessId,
    runtime = RuntimeInformation.FrameworkDescription,
    culture = CultureInfo.CurrentCulture.Name,
    assemblies,
    case_id = spec.GetProperty("case").GetString(),
    peer_observer_control = true,
    web = web.ToString(), dns = dns.ToString(), peer = peerAddress.ToString(),
    initial_login_status = "ok"
}));

using var runTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
var pendingPeer = upstream.ReceiveAsync(runTimeout.Token).AsTask();
int index = 0;
foreach (var scenario in spec.GetProperty("scenarios").EnumerateArray())
{
    string id = scenario.GetProperty("id").GetString()!;
    string value = scenario.GetProperty("value").GetString()!;
    int family = scenario.GetProperty("family").GetInt32();
    bool query = scenario.GetProperty("query").GetBoolean();
    if (id == "removed")
        Ip("address", "del", $"{selected}/24", "dev", "lo");
    if (id == "restored")
        Ip("address", "add", $"{selected}/24", "dev", "lo");

    object setting;
    if (id == "removed")
    {
        setting = new { status = "unchanged_after_address_removal", error = (string?)null };
    }
    else
    {
        var fields = new Dictionary<string, string>
        {
            [family == 4 ? "dnsServerIPv4SourceAddresses" : "dnsServerIPv6SourceAddresses"] = value
        };
        if (id == "selected")
        {
            fields["forwarders"] = peerAddress.ToString();
            fields["forwarderProtocol"] = "Udp";
            fields["recursion"] = "Allow";
            fields["enableUdpSocketPool"] = "false";
            fields["enableBlocking"] = "false";
            fields["dnssecValidation"] = "false";
            fields["enableCachePrefetch"] = "false";
            fields["clientTimeout"] = "1500";
            fields["forwarderTimeout"] = "1000";
            fields["forwarderRetries"] = "1";
        }
        using var form = new FormUrlEncodedContent(fields);
        using var reply = await http.PostAsync("api/settings/set", form);
        using var body = JsonDocument.Parse(await reply.Content.ReadAsStringAsync());
        setting = new
        {
            status = body.RootElement.GetProperty("status").GetString(),
            error = body.RootElement.TryGetProperty("errorMessage", out var error)
                ? error.GetString() : null,
            http_status = (int)reply.StatusCode
        };
    }

    using var readbackReply = await http.GetAsync("api/settings/get");
    using var readback = JsonDocument.Parse(await readbackReply.Content.ReadAsStringAsync());
    if (readbackReply.StatusCode != HttpStatusCode.OK ||
        readback.RootElement.GetProperty("status").GetString() != "ok")
        throw new InvalidDataException("Source-settings authenticated readback failed");
    var sourceField = family == 4 ? "dnsServerIPv4SourceAddresses" : "dnsServerIPv6SourceAddresses";
    string[] effective = readback.RootElement.GetProperty("response").GetProperty(sourceField)
        .EnumerateArray().Select(item => item.GetString()!).ToArray();

    object? dnsResult = null;
    if (query)
    {
        string name = $"{spec.GetProperty("query_prefix").GetString()}-{id}.example.org";
        ushort ident = checked((ushort)(8800 + index));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        client.Connect(dns);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        byte[] wire = Wire(new DnsDatagram(ident, false, DnsOpcode.StandardQuery,
            false, false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: 1232));
        await client.SendAsync(wire, runTimeout.Token);
        using var queryTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var clientTask = client.ReceiveAsync(queryTimeout.Token).AsTask();
        var peers = new List<(string Source, int Port, ushort QueryId)>();
        while (!clientTask.IsCompleted)
        {
            var winner = await Task.WhenAny(clientTask, pendingPeer);
            if (winner == clientTask && !pendingPeer.IsCompleted)
                break;
            var held = await pendingPeer;
            var peerQuery = Read(held.Buffer);
            if (peers.Count >= 3 || peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                !peerQuery.Question[0].Equals(question) ||
                !held.RemoteEndPoint.Address.Equals(IPAddress.Parse("192.0.2.10")) &&
                !held.RemoteEndPoint.Address.Equals(selected) &&
                !held.RemoteEndPoint.Address.Equals(peerAddress.Address))
                throw new InvalidDataException($"Unexpected source-settings peer query for {id}");
            var answer = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                false, false, true, true, false, false, DnsResponseCode.NoError,
                peerQuery.Question,
                [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 60,
                    new DnsARecordData(answerAddress))], udpPayloadSize: 1232);
            await upstream.SendAsync(Wire(answer), held.RemoteEndPoint, runTimeout.Token);
            peers.Add((held.RemoteEndPoint.Address.ToString(),
                held.RemoteEndPoint.Port, peerQuery.Identifier));
            pendingPeer = upstream.ReceiveAsync(runTimeout.Token).AsTask();
        }
        try
        {
            var received = await clientTask;
            var response = Read(received.Buffer);
            if (!received.RemoteEndPoint.Equals(dns) || response.Identifier != ident ||
                !response.IsResponse || !response.Question.Single().Equals(question))
                throw new InvalidDataException($"Uncorrelated source-settings DNS reply for {id}");
            bool latePeer = await ObserveLatePeerAsync();
            dnsResult = new
            {
                timed_out = false, rcode = (int)response.RCODE,
                answer = response.Answer.Count == 1 && response.Answer[0].RDATA is DnsARecordData a
                    ? a.Address.ToString() : null,
                edns_present = response.EDNS is not null,
                ede = response.EDNS?.Options.Select(option => option.Data)
                    .OfType<EDnsExtendedDnsErrorOptionData>()
                    .Select(error => new { code = (int)error.InfoCode, text = error.ExtraText }).ToArray() ?? [],
                peer_requests = peers.Count,
                peer_sources = peers.Select(item => item.Source).ToArray(),
                late_peer_request = latePeer
            };
        }
        catch (OperationCanceledException)
        {
            bool latePeer = await ObserveLatePeerAsync();
            dnsResult = new { timed_out = true, peer_requests = peers.Count,
                peer_sources = peers.Select(item => item.Source).ToArray(),
                late_peer_request = latePeer };
        }
    }
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        scenario = id, family, value, setting, readback = effective,
        dns = dnsResult
    }));
    index++;
}

await server.StopAsync();
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");

async Task<bool> ObserveLatePeerAsync()
{
    await Task.Delay(observationMs, runTimeout.Token);
    if (!pendingPeer.IsCompleted)
        return false;
    _ = await pendingPeer;
    pendingPeer = upstream.ReceiveAsync(runTimeout.Token).AsTask();
    return true;
}

static void Ip(params string[] args)
{
    var start = new ProcessStartInfo("ip") { UseShellExecute = false };
    foreach (string part in args)
        start.ArgumentList.Add(part);
    using var process = Process.Start(start) ?? throw new InvalidOperationException("Cannot start iproute2");
    if (!process.WaitForExit(3000) || process.ExitCode != 0)
        throw new InvalidOperationException($"Isolated source address change failed: {string.Join(' ', args)}");
}

static byte[] Wire(DnsDatagram packet)
{
    using var output = new MemoryStream();
    packet.WriteTo(output);
    return output.ToArray();
}

static DnsDatagram Read(byte[] data)
{
    using var input = new MemoryStream(data);
    var packet = DnsDatagram.ReadFrom(input);
    if (input.Position != input.Length)
        throw new InvalidDataException("Unconsumed source-settings DNS packet bytes");
    return packet;
}
