using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using DnsServerCore.Dns.ZoneManagers;
using DnsServerCore.Dns.Zones;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5 || !OperatingSystem.IsLinux() ||
    new FileInfo("/proc/self/ns/net").LinkTarget == args[1] ||
    !File.ReadLines("/proc/net/dev").Skip(2)
        .Select(line => line.Split(':')[0].Trim()).SequenceEqual(["lo"]) ||
    Directory.EnumerateFileSystemEntries(args[0]).Any())
    throw new ArgumentException("Use an empty directory in a fresh loopback-only network namespace");

CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from UPDATE capture") : null;
using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
using var commonReference = JsonDocument.Parse(File.ReadAllText(args[3]));
using var inputDocument = JsonDocument.Parse(File.ReadAllText(args[4]));
var input = inputDocument.RootElement;
var hashes = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies")
    .EnumerateArray().Single(row => row.GetProperty("identity").GetString()!
        .StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var assemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
        Assembly.Load("DnsServerCore.ApplicationCommon") }
    .Select(assembly => {
        string identity = assembly.GetName().Name!;
        string sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
        string? expected = identity == "DnsServerCore.ApplicationCommon"
            ? common.GetProperty("sha256").GetString() : hashes.GetProperty(identity).GetString();
        if (sha256 != expected)
            throw new InvalidDataException($"UPDATE reference assembly digest mismatch: {identity}");
        return new { identity = assembly.FullName, sha256 };
    }).ToArray();

string zoneName = input.GetProperty("zone").GetString()!;
string existingName = input.GetProperty("existing").GetString()!;
string addedName = input.GetProperty("added").GetString()!;
string unlistedName = input.GetProperty("unlisted").GetString()!;
string missingName = input.GetProperty("missing").GetString()!;
var serverEndpoint = IPEndPoint.Parse(input.GetProperty("server").GetString()!);
var clientEndpoint = IPEndPoint.Parse(input.GetProperty("client").GetString()!);
ushort firstId = input.GetProperty("first_id").GetUInt16();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
using var client = new UdpClient(clientEndpoint);
client.Connect(serverEndpoint);
var observations = new List<object>();
object before;

{
    await using var log = new LogManager(true, args[0]);
    await using var server = new DnsServer(args[0], args[0], serverEndpoint, log, "ns." + zoneName);
    server.Recursion = DnsServerRecursion.Deny;
    server.DnssecValidation = server.EnableCachePrefetch = server.ServeStale = false;
    server.AuthZoneManager.LoadAllZoneFiles();
    await server.StartAsync(true);
    string keyName = "fixture-key." + zoneName;
    string otherKeyName = "other-key." + zoneName;
    server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) {
        [keyName] = new TsigKey(keyName, Convert.ToBase64String(new byte[32]),
            TsigAlgorithm.HMAC_SHA256),
        [otherKeyName] = new TsigKey(otherKeyName,
            Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray()),
            TsigAlgorithm.HMAC_SHA256),
    };
    var manager = server.AuthZoneManager;
    var zone = manager.CreatePrimaryZone(zoneName, false) ??
        throw new InvalidDataException("UPDATE capture primary already exists");
    zone.Notify = AuthZoneNotify.None;
    zone.Update = AuthZoneUpdate.Deny;
    manager.SetRecord(zoneName, new DnsResourceRecord(existingName, DnsResourceRecordType.A,
        DnsClass.IN, 60, new DnsARecordData(IPAddress.Parse(input.GetProperty("existing_address").GetString()!))));
    manager.SetRecord(zoneName, new DnsResourceRecord(zoneName, DnsResourceRecordType.SOA,
        DnsClass.IN, 300, new DnsSOARecordData("ns." + zoneName, "hostmaster." + zoneName,
            100, 14400, 3600, 604800, 300)));
    manager.SaveZoneFile(zoneName);
    before = Snapshot(manager);

    int index = 0;
    foreach (var step in input.GetProperty("steps").EnumerateArray())
    {
        zone.Update = Enum.Parse<AuthZoneUpdate>(step.GetProperty("policy").GetString()!, false);
        string security = step.TryGetProperty("security", out var securityValue)
            ? securityValue.GetString()! : "none";
        if (security == "require-tsig")
            zone.UpdateSecurityPolicies = new Dictionary<string,
                IReadOnlyDictionary<string, IReadOnlyList<DnsResourceRecordType>>>(StringComparer.OrdinalIgnoreCase) {
                [keyName] = new Dictionary<string,
                    IReadOnlyList<DnsResourceRecordType>>(StringComparer.OrdinalIgnoreCase) {
                    [addedName] = new[] { DnsResourceRecordType.A },
                },
            };
        else if (security != "none")
            throw new ArgumentException("Unknown UPDATE capture security policy");
        ushort id = checked((ushort)(firstId + index));
        var prerequisite = step.GetProperty("prerequisite").GetString()! == "missing-name"
            ? new[] { new DnsResourceRecord(missingName, DnsResourceRecordType.ANY,
                DnsClass.ANY, 0, new DnsUnknownRecordData([])) }
            : [];
        string operation = step.TryGetProperty("operation", out var operationValue)
            ? operationValue.GetString()! : "add";
        string signature = step.TryGetProperty("signature", out var signatureValue)
            ? signatureValue.GetString()! : "none";
        uint ttl = step.TryGetProperty("ttl", out var ttlValue) ? ttlValue.GetUInt32() : 60;
        var address = new DnsARecordData(IPAddress.Parse(input.GetProperty("added_address").GetString()!));
        DnsResourceRecord[] changes = operation switch {
            "add" => [new DnsResourceRecord(addedName, DnsResourceRecordType.A, DnsClass.IN,
                ttl, address)],
            "add-unlisted-owner" => [new DnsResourceRecord(unlistedName,
                DnsResourceRecordType.A, DnsClass.IN, ttl,
                new DnsARecordData(IPAddress.Parse(input.GetProperty("unlisted_address").GetString()!)))],
            "add-aaaa" => [new DnsResourceRecord(addedName, DnsResourceRecordType.AAAA,
                DnsClass.IN, ttl,
                new DnsAAAARecordData(IPAddress.Parse(input.GetProperty("added_v6_address").GetString()!)))],
            "replace-ttl" => [
                new DnsResourceRecord(addedName, DnsResourceRecordType.A, DnsClass.NONE,
                    0, address),
                new DnsResourceRecord(addedName, DnsResourceRecordType.A, DnsClass.IN,
                    ttl, address),
            ],
            _ => throw new ArgumentException("Unknown UPDATE capture operation"),
        };
        DnsResourceRecord[] authentication = signature switch {
            "none" => [],
            "unknown-key" => [InvalidTsig("unknown-key." + zoneName, id)],
            "bad-mac" => [InvalidTsig(keyName, id)],
            "valid" => [],
            "other-key" => [],
            _ => throw new ArgumentException("Unknown UPDATE capture signature"),
        };
        var unsignedUpdate = new DnsDatagram(id, false, DnsOpcode.Update, false, false, false,
            false, false, false, DnsResponseCode.NoError,
            [new DnsQuestionRecord(zoneName, DnsResourceRecordType.SOA, DnsClass.IN)],
            prerequisite, changes, authentication);
        string? signingKey = signature switch {
            "valid" => keyName,
            "other-key" => otherKeyName,
            _ => null,
        };
        var update = signingKey is not null
            ? unsignedUpdate.SignRequest(server.TsigKeys[signingKey], 300) : unsignedUpdate;
        var exchange = await ExchangeUpdate(update,
            signingKey is not null ? server.TsigKeys[signingKey] : null, id);
        var probe = await Probe(checked((ushort)(firstId + 100 + index)), client, addedName, timeout.Token);
        observations.Add(new {
            id = step.GetProperty("id").GetString(), policy = step.GetProperty("policy").GetString(),
            prerequisite = step.GetProperty("prerequisite").GetString(), operation, security,
            signature,
            update_query_hex = Convert.ToHexStringLower(exchange.Query),
            update_reply_hex = Convert.ToHexStringLower(exchange.Reply),
            update_rcode = exchange.Response.RCODE.ToString(),
            tsig_error = exchange.Response.TsigError.ToString(),
            state = Snapshot(manager), probe,
        });
        index++;
    }
    manager.SaveZoneFile(zoneName);
    await server.StopAsync();
}

object afterRestart;
object restartProbe;
object postRestartUpdate;
object afterSecondRestart;
object secondRestartProbe;
{
    await using var log = new LogManager(true, args[0]);
    await using var server = new DnsServer(args[0], args[0], serverEndpoint, log, "ns." + zoneName);
    server.Recursion = DnsServerRecursion.Deny;
    server.DnssecValidation = server.EnableCachePrefetch = server.ServeStale = false;
    server.AuthZoneManager.LoadAllZoneFiles();
    await server.StartAsync(true);
    afterRestart = Snapshot(server.AuthZoneManager);
    restartProbe = await Probe(checked((ushort)(firstId + 100 + observations.Count)),
        client, addedName, timeout.Token);
    var step = input.GetProperty("after_restart_step");
    string keyName = "fixture-key." + zoneName;
    server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) {
        [keyName] = new TsigKey(keyName, Convert.ToBase64String(new byte[32]),
            TsigAlgorithm.HMAC_SHA256),
    };
    ushort id = checked((ushort)(firstId + observations.Count));
    uint ttl = step.GetProperty("ttl").GetUInt32();
    var address = new DnsARecordData(IPAddress.Parse(input.GetProperty("added_address").GetString()!));
    var unsignedUpdate = new DnsDatagram(id, false, DnsOpcode.Update, false, false, false,
        false, false, false, DnsResponseCode.NoError,
        [new DnsQuestionRecord(zoneName, DnsResourceRecordType.SOA, DnsClass.IN)], [],
        [new DnsResourceRecord(addedName, DnsResourceRecordType.A, DnsClass.NONE, 0, address),
         new DnsResourceRecord(addedName, DnsResourceRecordType.A, DnsClass.IN, ttl, address)], []);
    var update = unsignedUpdate.SignRequest(server.TsigKeys[keyName], 300);
    var exchange = await ExchangeUpdate(update, server.TsigKeys[keyName], id);
    var probe = await Probe(checked((ushort)(firstId + 101 + observations.Count)),
        client, addedName, timeout.Token);
    postRestartUpdate = new {
        id = step.GetProperty("id").GetString(),
        update_query_hex = Convert.ToHexStringLower(exchange.Query),
        update_reply_hex = Convert.ToHexStringLower(exchange.Reply),
        update_rcode = exchange.Response.RCODE.ToString(),
        tsig_error = exchange.Response.TsigError.ToString(),
        state = Snapshot(server.AuthZoneManager), probe,
    };
    server.AuthZoneManager.SaveZoneFile(zoneName);
    await server.StopAsync();
}
{
    await using var log = new LogManager(true, args[0]);
    await using var server = new DnsServer(args[0], args[0], serverEndpoint, log, "ns." + zoneName);
    server.Recursion = DnsServerRecursion.Deny;
    server.DnssecValidation = server.EnableCachePrefetch = server.ServeStale = false;
    server.AuthZoneManager.LoadAllZoneFiles();
    await server.StartAsync(true);
    afterSecondRestart = Snapshot(server.AuthZoneManager);
    secondRestartProbe = await Probe(checked((ushort)(firstId + 102 + observations.Count)),
        client, addedName, timeout.Token);
    await server.StopAsync();
}

if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
        assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name, assemblies,
    case_id = input.GetProperty("case").GetString(), before, observations,
    after_restart = afterRestart, restart_probe = restartProbe,
    post_restart_update = postRestartUpdate, after_second_restart = afterSecondRestart,
    second_restart_probe = secondRestartProbe,
}));

object Snapshot(AuthZoneManager manager)
{
    var zone = manager.GetAuthZoneInfo(zoneName) ?? throw new InvalidDataException("UPDATE zone disappeared");
    var soa = manager.GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA).Single();
    var history = zone.ZoneHistory.Select(record => new {
        name = record.Name, type = record.Type.ToString(), ttl = record.TTL,
        data = record.RDATA.ToString(),
    }).ToArray();
    return new {
        serial = ((DnsSOARecordData)soa.RDATA).Serial,
        policy = zone.Update.ToString(),
        security_keys = zone.UpdateSecurityPolicies?.Keys.Order(StringComparer.Ordinal).ToArray() ?? [],
        security_bindings = zone.UpdateSecurityPolicies?.SelectMany(key => key.Value.Select(rule => new {
            key = key.Key, owner = rule.Key,
            types = rule.Value.Select(type => type.ToString()).Order(StringComparer.Ordinal).ToArray(),
        })).OrderBy(binding => binding.key, StringComparer.Ordinal)
            .ThenBy(binding => binding.owner, StringComparer.Ordinal).ToArray() ?? [],
        existing = manager.GetRecords(zoneName, existingName, DnsResourceRecordType.A)
            .Select(record => new { ttl = record.TTL, address = ((DnsARecordData)record.RDATA).Address.ToString() }).ToArray(),
        added = manager.GetRecords(zoneName, addedName, DnsResourceRecordType.A)
            .Select(record => new { ttl = record.TTL, address = ((DnsARecordData)record.RDATA).Address.ToString() }).ToArray(),
        unlisted_a_count = manager.GetRecords(zoneName, unlistedName, DnsResourceRecordType.A).Count(),
        added_aaaa_count = manager.GetRecords(zoneName, addedName, DnsResourceRecordType.AAAA).Count(),
        history,
    };
}

async Task<object> Probe(ushort id, UdpClient socket, string name, CancellationToken token)
{
    var query = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, false,
        false, false, false, DnsResponseCode.NoError,
        [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)]);
    await socket.SendAsync(Wire(query), token);
    var packet = await socket.ReceiveAsync(token);
    var response = Read(packet.Buffer);
    if (!packet.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != id || !response.IsResponse)
        throw new InvalidDataException("UPDATE state probe is not correlated");
    return new { query_id = id, response_hex = Convert.ToHexStringLower(packet.Buffer),
        rcode = response.RCODE.ToString(),
        addresses = response.Answer.Where(record => record.Type == DnsResourceRecordType.A)
            .Select(record => ((DnsARecordData)record.RDATA).Address.ToString()).ToArray(),
        ttls = response.Answer.Where(record => record.Type == DnsResourceRecordType.A)
            .Select(record => record.TTL).ToArray() };
}

async Task<(byte[] Query, byte[] Reply, DnsDatagram Response)> ExchangeUpdate(
    DnsDatagram update, TsigKey? signingKey, ushort id)
{
    byte[] requestWire = Wire(update);
    await client.SendAsync(requestWire, timeout.Token);
    var packet = await client.ReceiveAsync(timeout.Token);
    var response = Read(packet.Buffer);
    if (!packet.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != id ||
        !response.IsResponse || response.OPCODE != DnsOpcode.Update)
        throw new InvalidDataException("UPDATE reply is not correlated");
    if (signingKey is not null &&
        (!response.VerifySignedResponse(update, signingKey, out _,
            out bool requestFailed, out DnsResponseCode signedRcode,
            out DnsTsigError signedError, out _) || requestFailed ||
         signedRcode != DnsResponseCode.NoError || signedError != DnsTsigError.NoError))
        throw new InvalidDataException("UPDATE signed response failed verification");
    return (requestWire, packet.Buffer, response);
}

static byte[] Wire(DnsDatagram datagram)
{
    using var stream = new MemoryStream();
    datagram.WriteTo(stream);
    return stream.ToArray();
}

static DnsResourceRecord InvalidTsig(string keyName, ushort id) =>
    new(keyName, DnsResourceRecordType.TSIG, DnsClass.ANY, 0,
        new DnsTSIGRecordData(DnsTSIGRecordData.ALGORITHM_NAME_HMAC_SHA256,
            1_700_000_000UL, 300, new byte[32], id, DnsTsigError.NoError, []));

static DnsDatagram Read(byte[] data)
{
    using var stream = new MemoryStream(data);
    var datagram = DnsDatagram.ReadFrom(stream);
    if (stream.Position != stream.Length)
        throw new InvalidDataException("UPDATE packet has trailing bytes");
    return datagram;
}
