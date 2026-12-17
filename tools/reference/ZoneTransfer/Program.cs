using System.Buffers.Binary;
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
using TechnitiumLibrary.Net;

if (args.Length != 4 || !OperatingSystem.IsLinux() ||
    new FileInfo("/proc/self/ns/net").LinkTarget == args[1] ||
    !File.ReadLines("/proc/net/dev").Skip(2)
        .Select(line => line.Split(':')[0].Trim()).SequenceEqual(["lo"]) ||
    Directory.EnumerateFileSystemEntries(args[0]).Any())
    throw new ArgumentException("Use an empty directory in a fresh loopback-only network namespace");

CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from transfer capture") : null;
using var manifest = JsonDocument.Parse(File.ReadAllText(args[2]));
using var inputDocument = JsonDocument.Parse(File.ReadAllText(args[3]));
var input = inputDocument.RootElement;
var hashes = manifest.RootElement.GetProperty("build_sha256");
using var commonDocument = JsonDocument.Parse(File.ReadAllText("evidence/s04/core-wire-reference.json"));
var common = commonDocument.RootElement.GetProperty("provenance").GetProperty("assemblies")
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
            throw new InvalidDataException($"transfer reference assembly digest mismatch: {identity}");
        return new { identity = assembly.FullName, sha256 };
    }).ToArray();

string zoneName = input.GetProperty("zone").GetString()!;
string existingName = input.GetProperty("existing").GetString()!;
string addedName = input.GetProperty("added").GetString()!;
var endpoint = IPEndPoint.Parse(input.GetProperty("server").GetString()!);
ushort firstId = input.GetProperty("first_id").GetUInt16();
uint initialSerial = input.GetProperty("initial_serial").GetUInt32();
var observations = new List<object>();
var authObservations = new List<object>();
object before;
object afterChange;
object afterRestart;
object afterAuth;
object authPolicy;

{
    await using var log = new LogManager(true, args[0]);
    await using var server = NewServer(log);
    server.AuthZoneManager.LoadAllZoneFiles();
    await server.StartAsync(true);
    var manager = server.AuthZoneManager;
    var zone = manager.CreatePrimaryZone(zoneName, false) ??
        throw new InvalidDataException("transfer capture primary already exists");
    zone.Notify = AuthZoneNotify.None;
    zone.ZoneTransfer = AuthZoneTransfer.Deny;
    manager.SetRecord(zoneName, Address(existingName, input.GetProperty("initial_address").GetString()!));
    manager.SetRecord(zoneName, Soa(initialSerial));
    manager.SaveZoneFile(zoneName);
    before = Snapshot(manager);
    observations.Add(await Exchange("denied-axfr", DnsResourceRecordType.AXFR));
    zone.ZoneTransfer = AuthZoneTransfer.Allow;
    observations.Add(await Exchange("allowed-axfr", DnsResourceRecordType.AXFR));
    observations.Add(await Exchange("equal-ixfr", DnsResourceRecordType.IXFR, initialSerial));
    observations.Add(await Exchange("missing-history-ixfr", DnsResourceRecordType.IXFR,
        input.GetProperty("missing_history_serial").GetUInt32()));
    observations.Add(await Exchange("malformed-ixfr", DnsResourceRecordType.IXFR));
    manager.SetRecord(zoneName, Address(addedName, input.GetProperty("added_address").GetString()!));
    afterChange = Snapshot(manager);
    observations.Add(await Exchange("journal-ixfr", DnsResourceRecordType.IXFR, initialSerial));
    manager.SaveZoneFile(zoneName);
    await server.StopAsync();
}
{
    await using var log = new LogManager(true, args[0]);
    await using var server = NewServer(log);
    server.AuthZoneManager.LoadAllZoneFiles();
    await server.StartAsync(true);
    afterRestart = Snapshot(server.AuthZoneManager);
    observations.Add(await Exchange("restart-ixfr", DnsResourceRecordType.IXFR, initialSerial));
    var listedKeyName = input.GetProperty("listed_key").GetString()!;
    var otherKeyName = input.GetProperty("other_key").GetString()!;
    var listedKey = new TsigKey(listedKeyName,
        Convert.ToBase64String(Convert.FromHexString(input.GetProperty("listed_key_material_hex").GetString()!)),
        TsigAlgorithm.HMAC_SHA256);
    var otherKey = new TsigKey(otherKeyName,
        Convert.ToBase64String(Convert.FromHexString(input.GetProperty("other_key_material_hex").GetString()!)),
        TsigAlgorithm.HMAC_SHA256);
    server.TsigKeys = new Dictionary<string, TsigKey>(StringComparer.OrdinalIgnoreCase) {
        [listedKeyName] = listedKey,
        [otherKeyName] = otherKey,
    };
    var zone = server.AuthZoneManager.GetAuthZoneInfo(zoneName) ??
        throw new InvalidDataException("restarted transfer zone disappeared");
    zone.ZoneTransferTsigKeyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { listedKeyName };
    authObservations.Add(await Exchange("unsigned-tsig-required", DnsResourceRecordType.AXFR));
    authObservations.Add(await Exchange("unlisted-signed-key", DnsResourceRecordType.AXFR,
        signingKey: otherKey));
    authObservations.Add(await Exchange("listed-signed-key", DnsResourceRecordType.AXFR,
        signingKey: listedKey));
    zone.ZoneTransfer = AuthZoneTransfer.Deny;
    authObservations.Add(await Exchange("zone-deny-with-tsig", DnsResourceRecordType.AXFR));
    server.ZoneTransferAllowedNetworks = [NetworkAddress.Parse(
        input.GetProperty("global_allow_network").GetString()!)];
    authObservations.Add(await Exchange("global-allowlist-bypass", DnsResourceRecordType.AXFR));
    afterAuth = Snapshot(server.AuthZoneManager);
    authPolicy = new {
        allowed_keys = zone.ZoneTransferTsigKeyNames.Order(StringComparer.Ordinal).ToArray(),
        global_networks = server.ZoneTransferAllowedNetworks.Select(network => network.ToString()).ToArray(),
    };
    await server.StopAsync();
}

if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
        assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");
Console.WriteLine(JsonSerializer.Serialize(new {
    process = Environment.ProcessId, runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name,
    network_namespace = new FileInfo("/proc/self/ns/net").LinkTarget, assemblies,
    case_id = input.GetProperty("case").GetString(), before, after_change = afterChange,
    after_restart = afterRestart, observations, auth_observations = authObservations,
    after_auth = afterAuth, auth_policy = authPolicy,
}));

DnsServer NewServer(LogManager log)
{
    var server = new DnsServer(args[0], args[0], endpoint, log, "ns." + zoneName);
    server.Recursion = DnsServerRecursion.Deny;
    server.DnssecValidation = server.EnableCachePrefetch = server.ServeStale = false;
    return server;
}

DnsResourceRecord Address(string name, string address) => new(name,
    DnsResourceRecordType.A, DnsClass.IN, 60,
    new DnsARecordData(IPAddress.Parse(address)));

DnsResourceRecord Soa(uint serial) => new(zoneName,
    DnsResourceRecordType.SOA, DnsClass.IN, 300,
    new DnsSOARecordData("ns." + zoneName, "hostmaster." + zoneName,
        serial, 14400, 3600, 604800, 300));

object Snapshot(AuthZoneManager manager)
{
    var zone = manager.GetAuthZoneInfo(zoneName) ?? throw new InvalidDataException("transfer zone disappeared");
    var soa = manager.GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA).Single();
    return new {
        serial = ((DnsSOARecordData)soa.RDATA).Serial,
        policy = zone.ZoneTransfer.ToString(),
        existing = manager.GetRecords(zoneName, existingName, DnsResourceRecordType.A)
            .Select(record => ((DnsARecordData)record.RDATA).Address.ToString()).ToArray(),
        added = manager.GetRecords(zoneName, addedName, DnsResourceRecordType.A)
            .Select(record => ((DnsARecordData)record.RDATA).Address.ToString()).ToArray(),
        history = zone.ZoneHistory.Select(record => new {
            name = record.Name, type = record.Type.ToString(), ttl = record.TTL,
            data = record.RDATA.ToString(),
        }).ToArray(),
    };
}

async Task<object> Exchange(string label, DnsResourceRecordType type, uint? serial = null,
    TsigKey? signingKey = null)
{
    ushort id = checked((ushort)(firstId + observations.Count + authObservations.Count));
    DnsResourceRecord[] authority = serial.HasValue ? [Soa(serial.Value)] : [];
    var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, false,
        false, false, false, DnsResponseCode.NoError,
        [new DnsQuestionRecord(zoneName, type, DnsClass.IN)], [], authority, []);
    var sent = signingKey is null ? request : request.SignRequest(signingKey, 300);
    using var payload = new MemoryStream();
    sent.WriteTo(payload);
    byte[] query = payload.ToArray();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    using var tcp = new TcpClient();
    await tcp.ConnectAsync(endpoint, deadline.Token);
    using var stream = tcp.GetStream();
    byte[] length = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)query.Length));
    await stream.WriteAsync(length, deadline.Token);
    await stream.WriteAsync(query, deadline.Token);
    await stream.ReadExactlyAsync(length, deadline.Token);
    byte[] reply = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
    await stream.ReadExactlyAsync(reply, deadline.Token);
    using var received = new MemoryStream(reply);
    var answer = DnsDatagram.ReadFrom(received);
    if (received.Position != received.Length || answer.Identifier != id ||
        !answer.IsResponse || answer.Question.Count != 1 ||
        answer.Question[0].Type != type)
        throw new InvalidDataException("transfer reply is not correlated");
    if (signingKey is not null)
    {
        bool verified = answer.VerifySignedResponse(sent, signingKey, out _, out bool requestFailed,
            out DnsResponseCode signedRcode, out DnsTsigError signedError, out string errorMessage);
        if (!verified || requestFailed || signedRcode != DnsResponseCode.NoError ||
            signedError != DnsTsigError.NoError)
            throw new InvalidDataException($"signed transfer {label} failed verification: " +
                $"verified={verified}, signed={answer.IsSigned}, requestFailed={requestFailed}, " +
                $"rcode={answer.RCODE}, signedRcode={signedRcode}, tsig={signedError}, reason={errorMessage}");
    }
    return new {
        id = label, query_hex = Convert.ToHexStringLower(query),
        reply_hex = Convert.ToHexStringLower(reply),
        rcode = answer.RCODE.ToString(),
        answers = answer.Answer.Select(record => new {
            name = record.Name, type = record.Type.ToString(), ttl = record.TTL,
            data = record.RDATA.ToString(),
        }).ToArray(),
    };
}
