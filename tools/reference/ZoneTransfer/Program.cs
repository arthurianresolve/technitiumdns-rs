using System.Buffers.Binary;
using System.Collections.Concurrent;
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
var secondaryEndpoint = IPEndPoint.Parse(input.GetProperty("secondary_server").GetString()!);
var proxyEndpoint = IPEndPoint.Parse(input.GetProperty("secondary_upstream_observer").GetString()!);
ushort firstId = input.GetProperty("first_id").GetUInt16();
uint initialSerial = input.GetProperty("initial_serial").GetUInt32();
var observations = new List<object>();
var authObservations = new List<object>();
var soaObservations = new List<object>();
object before;
object afterChange;
object afterRestart;
object afterAuth;
object authPolicy;
object customBefore;
object customAfterRestart;
object customFieldsBefore;
object customFieldsAfterRestart;
object multiFrame;
object secondaryBefore;
object secondaryAfterRestart;
object secondaryAfterRefresh;
object secondaryAfterUpdateRestart;
object primaryDelta;
object downstreamDelta;
object restartDownstreamDelta;
var secondaryObservations = new List<object>();
var upstreamQueries = new ConcurrentQueue<string>();
string secondaryDirectory = Path.Combine(args[0], "secondary");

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
    zone.ZoneTransfer = AuthZoneTransfer.Allow;
    zone.ZoneTransferTsigKeyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    server.ZoneTransferAllowedNetworks = [];
    server.AuthZoneManager.SetRecord(zoneName, CustomSoa());
    server.AuthZoneManager.SaveZoneFile(zoneName);
    customBefore = Snapshot(server.AuthZoneManager);
    customFieldsBefore = SoaFields(server.AuthZoneManager);
    soaObservations.Add(await Exchange("custom-soa-axfr", DnsResourceRecordType.AXFR));
    await server.StopAsync();
}
{
    await using var log = new LogManager(true, args[0]);
    await using var server = NewServer(log);
    server.AuthZoneManager.LoadAllZoneFiles();
    await server.StartAsync(true);
    customAfterRestart = Snapshot(server.AuthZoneManager);
    customFieldsAfterRestart = SoaFields(server.AuthZoneManager);
    soaObservations.Add(await Exchange("custom-soa-restart-axfr", DnsResourceRecordType.AXFR));
    var bulk = input.GetProperty("multi_frame");
    int count = bulk.GetProperty("records").GetInt32();
    if (count != 400)
        throw new InvalidDataException("unexpected synthetic transfer record count");
    string prefix = bulk.GetProperty("prefix").GetString()!;
    string address = bulk.GetProperty("address").GetString()!;
    for (int index = 0; index < count; index++)
        server.AuthZoneManager.SetRecord(zoneName,
            Address($"{prefix}{index:D4}.{zoneName}", address));
    var serial = ((DnsSOARecordData)server.AuthZoneManager
        .GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA).Single().RDATA).Serial;
    multiFrame = new { added_records = count, serial,
        observation = await ExchangeFrames("multi-frame-axfr", count + 5) };
    Directory.CreateDirectory(secondaryDirectory);
    using var proxyStop = new CancellationTokenSource();
    var proxyListener = new TcpListener(proxyEndpoint);
    proxyListener.Start();
    var proxyTask = ObserveUpstream(proxyListener, proxyStop.Token);
    {
        await using var secondaryLog = new LogManager(true, secondaryDirectory);
        await using var secondary = NewServer(secondaryLog, secondaryDirectory, secondaryEndpoint);
        secondary.AuthZoneManager.LoadAllZoneFiles();
        await secondary.StartAsync(true);
        var secondaryZone = await secondary.AuthZoneManager.CreateSecondaryZoneAsync(
            zoneName, [new NameServerAddress(proxyEndpoint, DnsTransportProtocol.Tcp)]) ??
            throw new InvalidDataException("secondary zone was not created");
        secondaryZone.ZoneTransfer = AuthZoneTransfer.Allow;
        await WaitSecondary(secondary.AuthZoneManager, serial, count + 5);
        secondary.AuthZoneManager.SaveZoneFile(zoneName);
        secondaryBefore = SecondaryState(secondary.AuthZoneManager);
        secondaryObservations.Add(await ExchangeFrames("secondary-axfr", count + 5,
            secondaryEndpoint));
        await secondary.StopAsync();
    }
    {
        await using var secondaryLog = new LogManager(true, secondaryDirectory);
        await using var secondary = NewServer(secondaryLog, secondaryDirectory, secondaryEndpoint);
        secondary.AuthZoneManager.LoadAllZoneFiles();
        secondaryAfterRestart = SecondaryState(secondary.AuthZoneManager);
        await secondary.StartAsync(true);
        secondaryObservations.Add(await ExchangeFrames("secondary-restart-axfr", count + 5,
            secondaryEndpoint));
        var update = input.GetProperty("secondary_update");
        string changedName = update.GetProperty("name").GetString()!;
        server.AuthZoneManager.SetRecord(zoneName,
            Address(changedName, update.GetProperty("address").GetString()!));
        uint changedSerial = ((DnsSOARecordData)server.AuthZoneManager
            .GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA).Single().RDATA).Serial;
        if (changedSerial != serial + 1)
            throw new InvalidDataException("primary update did not advance serial once");
        primaryDelta = await Exchange("primary-updated-ixfr", DnsResourceRecordType.IXFR,
            serial);
        secondary.AuthZoneManager.GetAuthZoneInfo(zoneName)!.TriggerRefresh();
        await WaitSecondary(secondary.AuthZoneManager, changedSerial, count + 5);
        downstreamDelta = await Exchange("secondary-updated-ixfr",
            DnsResourceRecordType.IXFR, serial, target: secondaryEndpoint);
        secondaryAfterRefresh = SecondaryState(secondary.AuthZoneManager);
        await secondary.StopAsync();
    }
    {
        await using var secondaryLog = new LogManager(true, secondaryDirectory);
        await using var secondary = NewServer(secondaryLog, secondaryDirectory, secondaryEndpoint);
        secondary.AuthZoneManager.LoadAllZoneFiles();
        secondaryAfterUpdateRestart = SecondaryState(secondary.AuthZoneManager);
        await secondary.StartAsync(true);
        restartDownstreamDelta = await Exchange("secondary-update-restart-ixfr",
            DnsResourceRecordType.IXFR, serial, target: secondaryEndpoint);
        await secondary.StopAsync();
    }
    proxyStop.Cancel();
    proxyListener.Stop();
    await proxyTask;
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
    custom_soa = new { before = customBefore, after_restart = customAfterRestart,
        fields_before = customFieldsBefore, fields_after_restart = customFieldsAfterRestart,
        observations = soaObservations },
    multi_frame = multiFrame,
    secondary = new { before = secondaryBefore, after_restart = secondaryAfterRestart,
        observations = secondaryObservations,
        upstream_queries = upstreamQueries.ToArray(),
        update = new { after_refresh = secondaryAfterRefresh,
            after_restart = secondaryAfterUpdateRestart,
            primary_delta = primaryDelta, downstream_delta = downstreamDelta,
            restart_downstream_delta = restartDownstreamDelta } },
}));

async Task ObserveUpstream(TcpListener listener, CancellationToken stop)
{
    var connections = new List<Task>();
    try
    {
        while (!stop.IsCancellationRequested)
        {
            var client = await listener.AcceptTcpClientAsync(stop);
            connections.Add(Forward(client, stop));
        }
    }
    catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    finally
    {
        await Task.WhenAll(connections);
    }
}

async Task Forward(TcpClient client, CancellationToken stop)
{
    using (client)
    using (var primary = new TcpClient())
    {
        await primary.ConnectAsync(endpoint, stop);
        using var fromSecondary = client.GetStream();
        using var fromPrimary = primary.GetStream();
        var responses = fromPrimary.CopyToAsync(fromSecondary, stop);
        var requests = Task.Run(async () => {
            byte[] length = new byte[2];
            while (true)
            {
                int received = await fromSecondary.ReadAsync(length, stop);
                if (received == 0)
                    break;
                if (received == 1)
                    await fromSecondary.ReadExactlyAsync(length.AsMemory(1), stop);
                int size = BinaryPrimitives.ReadUInt16BigEndian(length);
                byte[] query = new byte[size];
                await fromSecondary.ReadExactlyAsync(query, stop);
                upstreamQueries.Enqueue(Convert.ToHexStringLower(query));
                await fromPrimary.WriteAsync(length, stop);
                await fromPrimary.WriteAsync(query, stop);
            }
            primary.Client.Shutdown(SocketShutdown.Send);
        }, stop);
        try
        {
            await Task.WhenAll(requests, responses);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }
}

DnsServer NewServer(LogManager log, string? directory = null, IPEndPoint? listener = null)
{
    var server = new DnsServer(directory ?? args[0], directory ?? args[0],
        listener ?? endpoint, log, "ns." + zoneName);
    server.Recursion = DnsServerRecursion.Deny;
    server.DnssecValidation = server.EnableCachePrefetch = server.ServeStale = false;
    return server;
}

async Task WaitSecondary(AuthZoneManager manager, uint serial, int records)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    while (true)
    {
        var zone = manager.GetAuthZoneInfo(zoneName);
        if (zone is not null)
        {
            var soa = manager.GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA);
            if (soa.Count == 1 && ((DnsSOARecordData)soa[0].RDATA).Serial == serial &&
                manager.QueryZoneTransferRecords(zoneName).Count == records)
                return;
        }
        await Task.Delay(50, deadline.Token);
    }
}

object SecondaryState(AuthZoneManager manager)
{
    var zone = manager.GetAuthZoneInfo(zoneName) ??
        throw new InvalidDataException("secondary zone disappeared");
    var soa = manager.GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA).Single();
    return new {
        type = zone.Type.ToString(), policy = zone.ZoneTransfer.ToString(),
        serial = ((DnsSOARecordData)soa.RDATA).Serial,
        records = manager.QueryZoneTransferRecords(zoneName).Count,
        existing = manager.GetRecords(zoneName, existingName, DnsResourceRecordType.A)
            .Select(record => ((DnsARecordData)record.RDATA).Address.ToString()).ToArray(),
        changed = manager.GetRecords(zoneName,
            input.GetProperty("secondary_update").GetProperty("name").GetString()!,
            DnsResourceRecordType.A)
            .Select(record => ((DnsARecordData)record.RDATA).Address.ToString()).ToArray(),
        bulk_last = manager.GetRecords(zoneName, $"bulk-0399.{zoneName}", DnsResourceRecordType.A)
            .Select(record => ((DnsARecordData)record.RDATA).Address.ToString()).ToArray(),
    };
}

DnsResourceRecord Address(string name, string address) => new(name,
    DnsResourceRecordType.A, DnsClass.IN, 60,
    new DnsARecordData(IPAddress.Parse(address)));

DnsResourceRecord Soa(uint serial) => new(zoneName,
    DnsResourceRecordType.SOA, DnsClass.IN, 300,
    new DnsSOARecordData("ns." + zoneName, "hostmaster." + zoneName,
        serial, 14400, 3600, 604800, 300));

DnsResourceRecord CustomSoa()
{
    var fields = input.GetProperty("custom_soa");
    return new DnsResourceRecord(zoneName, DnsResourceRecordType.SOA, DnsClass.IN,
        fields.GetProperty("ttl").GetUInt32(),
        new DnsSOARecordData(fields.GetProperty("primary").GetString()!,
            fields.GetProperty("mailbox").GetString()!,
            fields.GetProperty("serial").GetUInt32(),
            fields.GetProperty("refresh").GetUInt32(),
            fields.GetProperty("retry").GetUInt32(),
            fields.GetProperty("expire").GetUInt32(),
            fields.GetProperty("minimum").GetUInt32()));
}

object SoaFields(AuthZoneManager manager)
{
    var record = manager.GetRecords(zoneName, zoneName, DnsResourceRecordType.SOA).Single();
    var soa = (DnsSOARecordData)record.RDATA;
    return new { primary = soa.PrimaryNameServer, mailbox = soa.ResponsiblePerson,
        serial = soa.Serial, ttl = record.TTL, refresh = soa.Refresh,
        retry = soa.Retry, expire = soa.Expire, minimum = soa.Minimum };
}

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
    TsigKey? signingKey = null, IPEndPoint? target = null)
{
    ushort id = checked((ushort)(firstId + observations.Count + authObservations.Count + soaObservations.Count));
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
    await tcp.ConnectAsync(target ?? endpoint, deadline.Token);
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

async Task<object> ExchangeFrames(string label, int expectedAnswers, IPEndPoint? target = null)
{
    ushort id = checked((ushort)(firstId + observations.Count + authObservations.Count + soaObservations.Count));
    var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, false,
        false, false, false, DnsResponseCode.NoError,
        [new DnsQuestionRecord(zoneName, DnsResourceRecordType.AXFR, DnsClass.IN)], [], [], []);
    using var payload = new MemoryStream();
    request.WriteTo(payload);
    byte[] query = payload.ToArray();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    using var tcp = new TcpClient();
    await tcp.ConnectAsync(target ?? endpoint, deadline.Token);
    using var stream = tcp.GetStream();
    byte[] length = new byte[2];
    BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)query.Length));
    await stream.WriteAsync(length, deadline.Token);
    await stream.WriteAsync(query, deadline.Token);
    var frames = new List<object>();
    int receivedAnswers = 0;
    for (int index = 0; receivedAnswers < expectedAnswers && index < 32; index++)
    {
        await stream.ReadExactlyAsync(length, deadline.Token);
        byte[] wire = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
        await stream.ReadExactlyAsync(wire, deadline.Token);
        using var buffer = new MemoryStream(wire);
        var response = DnsDatagram.ReadFrom(buffer);
        if (buffer.Position != buffer.Length || response.Identifier != id ||
            !response.IsResponse || response.RCODE != DnsResponseCode.NoError ||
            response.Question.Count != (index == 0 ? 1 : 0) ||
            response.Answer.Count == 0)
            throw new InvalidDataException($"invalid transfer frame {index}");
        receivedAnswers += response.Answer.Count;
        if (receivedAnswers > expectedAnswers)
            throw new InvalidDataException("transfer returned extra records");
        frames.Add(new {
            reply_hex = Convert.ToHexStringLower(wire),
            answers = response.Answer.Select(record => new {
                name = record.Name, type = record.Type.ToString(), ttl = record.TTL,
                data = record.RDATA.ToString(),
            }).ToArray(),
        });
    }
    if (frames.Count < 2 || receivedAnswers != expectedAnswers)
        throw new InvalidDataException("large transfer did not complete in multiple frames");
    return new { id = label, query_hex = Convert.ToHexStringLower(query), frames };
}
