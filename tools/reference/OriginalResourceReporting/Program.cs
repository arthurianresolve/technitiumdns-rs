// Development-only original-server resource observation. The runner is source and
// assembly bound, uses synthetic loopback peers, and never reads Rust output.
using System.Collections;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Channels;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

if (args.Length != 5)
    throw new ArgumentException("Expected parent network namespace, manifest, common provenance, input and config directory");
string? parentNetns = new FileInfo("/proc/self/ns/net").LinkTarget;
if (parentNetns is null || parentNetns == args[0])
    throw new InvalidOperationException("Run this observer in a fresh network namespace");

CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
AssemblyLoadContext.Default.Resolving += (_, name) => name.Name == "Microsoft.Bcl.Cryptography"
    ? throw new FileNotFoundException("Excluded advisory dependency from resource capture") : null;

using var manifest = JsonDocument.Parse(await File.ReadAllTextAsync(args[1]));
using var commonReference = JsonDocument.Parse(await File.ReadAllTextAsync(args[2]));
using var inputDocument = JsonDocument.Parse(await File.ReadAllTextAsync(args[3]));
JsonElement input = inputDocument.RootElement;
if (input.GetProperty("case").GetString() != "S01-RESOURCE-001" ||
    input.GetProperty("max_concurrent_resolutions_per_core").GetUInt16() != 1)
    throw new InvalidDataException("Wrong Q046 original resource fixture");
if (Environment.ProcessorCount != 1)
    throw new InvalidDataException("Resource capture requires exactly one affinity-limited processor");

var pins = manifest.RootElement.GetProperty("build_sha256");
var common = commonReference.RootElement.GetProperty("provenance").GetProperty("assemblies")
    .EnumerateArray().Single(row => row.GetProperty("identity").GetString()!
        .StartsWith("DnsServerCore.ApplicationCommon, ", StringComparison.Ordinal));
var loadedAssemblies = new[] { typeof(DnsServer).Assembly, typeof(DnsDatagram).Assembly,
    Assembly.Load("DnsServerCore.ApplicationCommon"), typeof(DnsClientConnection).Assembly,
    typeof(TechnitiumLibrary.TaskPool).Assembly };
var assemblyProof = loadedAssemblies.Distinct().Select(assembly =>
{
    string name = assembly.GetName().Name!;
    string digest = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(assembly.Location)));
    string? expected = name switch
    {
        "DnsServerCore.ApplicationCommon" => common.GetProperty("sha256").GetString(),
        _ => pins.GetProperty(name).GetString(),
    };
    if (digest != expected)
        throw new InvalidDataException($"Reference assembly digest mismatch: {name}");
    return new { identity = assembly.FullName, sha256 = digest };
}).ToArray();

string config = Path.GetFullPath(args[4]);
Directory.CreateDirectory(config);
var endpoints = new
{
    listener = IPEndPoint.Parse(input.GetProperty("listener").GetString()!),
    tls_listener = IPEndPoint.Parse(input.GetProperty("tls_listener").GetString()!),
    native_peer = IPEndPoint.Parse(input.GetProperty("native_peer").GetString()!),
    tls_peer = IPEndPoint.Parse(input.GetProperty("tls_peer").GetString()!),
};
string tlsHost = input.GetProperty("tls_host").GetString()!;
string nativeName = input.GetProperty("native_name").GetString()!;
string nativeDeadlineName = input.GetProperty("native_deadline_name").GetString()!;
string tlsName = input.GetProperty("tls_name").GetString()!;
IPAddress answerAddress = IPAddress.Parse(input.GetProperty("answer").GetString()!);
ushort udpLimit = input.GetProperty("udp_limit").GetUInt16();
int cancelObservationMs = input.GetProperty("cancel_observation_ms").GetInt32();
int resolverDeadlineMs = input.GetProperty("resolver_deadline_ms").GetInt32();
int deadlineSurvivorStartDelayMs = input.GetProperty("deadline_survivor_start_delay_ms").GetInt32();
ushort firstId = input.GetProperty("first_id").GetUInt16();
int cacheMaximum = input.GetProperty("cache_maximum_entries").GetInt32();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));

// The capture script supplies a disposable trusted certificate and ephemeral PFX.
using var serverCertificate = X509CertificateLoader.LoadPkcs12FromFile(
    Path.Combine(config, "server.pfx"), "disposable", X509KeyStorageFlags.EphemeralKeySet);

File.WriteAllText(Path.Combine(Path.GetDirectoryName(typeof(DnsDatagram).Assembly.Location)!, "named.root"),
    $". 3600 IN NS a.root.fixture.\na.root.fixture. 3600 IN A {endpoints.native_peer.Address}\n");
await DnsClient.ReloadRootHintsAsync();

using var nativePeer = new UdpClient(endpoints.native_peer);
using var tlsListener = new TcpListener(endpoints.tls_peer);
tlsListener.Start();
using var peerStop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
var tlsPeer = new TlsPeer(tlsListener, serverCertificate, peerStop.Token);
Task tlsPeerTask = tlsPeer.RunAsync();

string nativeConfig = Path.Combine(config, "native");
string tlsConfig = Path.Combine(config, "explicit-dot");
Directory.CreateDirectory(nativeConfig);
Directory.CreateDirectory(tlsConfig);
await using var nativeLog = new LogManager(true, nativeConfig);
await using var tlsLog = new LogManager(true, tlsConfig);
await using var nativeServer = NewServer(nativeConfig, nativeLog, endpoints.listener);
await using var tlsServer = NewServer(tlsConfig, tlsLog, endpoints.tls_listener);
nativeServer.Forwarders = [];
nativeServer.QnameMinimization = false;
tlsServer.Forwarders = [new NameServerAddress(tlsHost, endpoints.tls_peer, DnsTransportProtocol.Tls)];
await nativeServer.StartAsync(true);
await tlsServer.StartAsync(true);

Write(new
{
    record = "metadata",
    case_id = input.GetProperty("case").GetString(),
    original = "Technitium DNS Server",
    dns_server = "9c16176002f17d88a255180d2668169411dc39e7",
    technitium_library = "e977ca5c56e0eda080b17fcd6eb4291c108be7db",
    runtime = Environment.Version.ToString(),
    culture = CultureInfo.CurrentCulture.Name,
    parent_netns = args[0],
    netns = new FileInfo("/proc/self/ns/net").LinkTarget,
    processor_count = Environment.ProcessorCount,
    assemblies = assemblyProof,
    configured = new
    {
        max_concurrent_resolutions_per_core = nativeServer.MaxConcurrentResolutionsPerCore,
        effective_workers = PoolProperty(nativeServer, "MaximumConcurrencyLevel"),
        resolver_queue_capacity = PoolProperty(nativeServer, "QueueSize"),
        resolver_flight_limit = new { value = (int?)null, state = "unconfigured" },
        cache_maximum_entries = nativeServer.CacheZoneManager.MaximumEntries,
        client_admission = new
        {
            mechanism = "query-per-minute subnet limiting",
            qpm_sample_available = false,
            note = "The synthetic loopback clients are bypassed by the pinned server's QPM limiter."
        }
    }
});

Write(Snapshot("native", "idle", nativeServer));
var pressure = await ExerciseQueueAdmissionAsync(nativeServer, timeout.Token);
Write(new
{
    record = "queue_pressure",
    @case = "native_resolver_task_pool",
    worker_held = pressure.WorkerHeld,
    queue_capacity = pressure.QueueCapacity,
    accepted_while_held = pressure.Accepted,
    rejected_after_full = pressure.Rejected,
    sampled_queue_occupancy = pressure.Occupancy,
    completed_after_release = pressure.Completed,
    sampled_queue_after_release = pressure.QueueAfterRelease,
    client_admission_measured_separately = true,
    client_qpm_exercised = false
});
Write(Snapshot("native", "idle_after_queue_drain", nativeServer));
Write(Snapshot("explicit_dot", "idle_before_connection", tlsServer));

var nativeResult = await RunNativeScenarioAsync(nativeServer, nativePeer, endpoints.listener,
    endpoints.native_peer.Address, nativeName, firstId, answerAddress, udpLimit, cancelObservationMs,
    input.GetProperty("join_observation_ms").GetInt32(), timeout.Token);
Write(new
{
    record = "lifecycle",
    server = "native",
    tcp_callers_disconnected = nativeResult.CallersDisconnected,
    established_callers_while_held = nativeResult.EstablishedCallersWhileHeld,
    established_callers_after_first_disconnect = nativeResult.EstablishedCallersAfterFirstDisconnect,
    established_callers_after_all_disconnects = nativeResult.EstablishedCallersAfterAllDisconnects,
    client_request_messages_sent = 3,
    client_query_count_delta = nativeResult.ClientQueryCountDelta,
    flight_key_after_first_disconnect = nativeResult.FlightsAfterFirstDisconnect,
    flight_key_after_all_disconnects = nativeResult.FlightsAfterAllDisconnects,
    flight_key_after_peer_release = nativeResult.FlightsAfterRelease,
    peer_queries = nativeResult.PeerQueries,
    extra_peer_queries_after_release = nativeResult.ExtraPeerQueries,
    surviving_udp_reply = nativeResult.SurvivingUdpReply,
    cache_records_after_reply = nativeServer.CacheZoneManager.TotalEntries
});
Write(nativeResult.AfterFirstDisconnectSnapshot);
Write(nativeResult.HeldSnapshot);
Write(Snapshot("native", "after_peer_release", nativeServer));

var deadlineResult = await RunNativeDeadlineScenarioAsync(nativeServer, nativePeer,
    endpoints.listener, nativeDeadlineName, checked((ushort)(firstId + 20)), answerAddress,
    udpLimit, resolverDeadlineMs, deadlineSurvivorStartDelayMs,
    input.GetProperty("join_observation_ms").GetInt32(),
    timeout.Token);
Write(new
{
    record = "deadline_lifecycle",
    server = "native",
    client_timeout_ms = resolverDeadlineMs,
    survivor_start_delay_ms = deadlineSurvivorStartDelayMs,
    tcp_timeout_response_rcode = deadlineResult.TcpTimeoutRcode,
    tcp_timeout_ede_codes = deadlineResult.TcpTimeoutEdeCodes,
    client_request_messages_sent = 3,
    client_query_count_delta = deadlineResult.ClientQueryCountDelta,
    resolver_flights_while_survivor_waited = deadlineResult.FlightsWithSurvivor,
    resolver_flights_after_rejoin = deadlineResult.FlightsAfterRejoin,
    flight_key_after_peer_release = deadlineResult.FlightsAfterRelease,
    peer_queries = deadlineResult.PeerQueries,
    extra_peer_queries_after_release = deadlineResult.ExtraPeerQueries,
    survivor_replies = deadlineResult.SurvivorReplies,
    rejoin_replies = deadlineResult.RejoinReplies
});
Write(deadlineResult.SurvivorSnapshot);
Write(deadlineResult.RejoinSnapshot);
Write(Snapshot("native", "after_deadline_release", nativeServer));

var tlsResult = await RunTlsScenarioAsync(tlsServer, tlsPeer, endpoints.tls_listener,
    tlsName, checked((ushort)(firstId + 2)), answerAddress, udpLimit, cancelObservationMs,
    input.GetProperty("join_observation_ms").GetInt32(), timeout.Token);
Write(new
{
    record = "lifecycle",
    server = "explicit_dot",
    tcp_callers_disconnected = tlsResult.CallersDisconnected,
    established_callers_while_held = tlsResult.EstablishedCallersWhileHeld,
    established_callers_after_first_disconnect = tlsResult.EstablishedCallersAfterFirstDisconnect,
    established_callers_after_all_disconnects = tlsResult.EstablishedCallersAfterAllDisconnects,
    client_request_messages_sent = 3,
    client_query_count_delta = tlsResult.ClientQueryCountDelta,
    flight_key_after_first_disconnect = tlsResult.FlightsAfterFirstDisconnect,
    flight_key_after_all_disconnects = tlsResult.FlightsAfterAllDisconnects,
    flight_key_after_peer_release = tlsResult.FlightsAfterRelease,
    peer_queries = tlsResult.PeerQueries,
    extra_peer_queries_after_release = tlsResult.ExtraPeerQueries,
    tls_accepts = tlsPeer.AcceptedConnections,
    surviving_udp_reply = tlsResult.SurvivingUdpReply
});
Write(tlsResult.AfterFirstDisconnectSnapshot);
Write(tlsResult.HeldSnapshot);
Write(Snapshot("explicit_dot", "idle_after_reply", tlsServer));

var reused = await QueryUniqueTlsNameAsync(tlsServer, tlsPeer,
    endpoints.tls_listener,
    tlsName.Replace("held.", "reuse.", StringComparison.Ordinal), answerAddress,
    checked((ushort)(firstId + 10)), udpLimit, timeout.Token);
Write(new
{
    record = "tls_reuse",
    second_unique_query_completed = reused,
    accepted_connections = tlsPeer.AcceptedConnections,
    accepted_queries = tlsPeer.AcceptedQueries,
    reuse_verified = tlsPeer.AcceptedConnections == 1 && tlsPeer.AcceptedQueries == 2
});
await WaitUntilAsync(() => tlsServer.StatsManager.TotalQueries >= 2, timeout.Token)
    .WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
Write(Snapshot("explicit_dot", "idle_after_sampling_and_reuse", tlsServer));

var retirement = await ExpireTlsPoolEntryAsync(tlsServer, timeout.Token);
Write(retirement.ExpiredSample);
Write(new
{
    record = "tls_retirement",
    last_queried_age_ms_imposed = retirement.LastQueriedAgeMs,
    expired_entry_observed_before_maintenance = retirement.EntryBeforeMaintenance,
    entries_after_maintenance = retirement.EntriesAfterMaintenance,
    retirement_verified = retirement.EntriesAfterMaintenance == 0
});
Write(Snapshot("explicit_dot", "after_tls_retirement", tlsServer));

await nativeServer.StopAsync();
await tlsServer.StopAsync();
Write(Snapshot("native", "after_shutdown", nativeServer));
Write(Snapshot("explicit_dot", "after_shutdown", tlsServer));

peerStop.Cancel();
tlsListener.Stop();
try { await tlsPeerTask; } catch (Exception error) when (error is IOException or OperationCanceledException or SocketException) { }
if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly => assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
    throw new InvalidOperationException("Excluded advisory dependency loaded");

DnsServer NewServer(string configPath, LogManager log, IPEndPoint listen)
{
    var server = new DnsServer(configPath, configPath, listen, log, "fixture.example");
    server.Recursion = DnsServerRecursion.Allow;
    server.EnableBlocking = false;
    server.EnableCachePrefetch = false;
    server.ServeStale = false;
    server.DnssecValidation = false;
    server.EDnsClientSubnet = false;
    server.IPv6Mode = IPv6Mode.Disabled;
    server.ClientTimeout = input.GetProperty("client_timeout_ms").GetInt32();
    server.ForwarderTimeout = input.GetProperty("forwarder_timeout_ms").GetInt32();
    server.ForwarderRetries = 1;
    server.UdpPayloadSize = udpLimit;
    server.CacheZoneManager.MaximumEntries = cacheMaximum;
    server.MaxConcurrentResolutionsPerCore = input.GetProperty("max_concurrent_resolutions_per_core").GetUInt16();
    return server;
}

static async Task<(bool WorkerHeld, int QueueCapacity, int Accepted, bool Rejected,
    int Occupancy, int Completed, int QueueAfterRelease)> ExerciseQueueAdmissionAsync(
        DnsServer server, CancellationToken token)
{
    var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    int completed = 0;
    bool first = Queue(server, _ => { started.TrySetResult(); return release.Task; });
    if (!first)
        throw new InvalidOperationException("Original server did not admit its first synthetic task");
    await started.Task.WaitAsync(token);
    int capacity = PoolProperty(server, "QueueSize");
    int accepted = 0;
    for (; accepted < capacity; accepted++)
    {
        bool queued = Queue(server, _ => { Interlocked.Increment(ref completed); return Task.CompletedTask; });
        if (!queued)
            break;
    }
    bool rejected = !Queue(server, _ => Task.CompletedTask);
    int occupancy = QueueOccupancy(server);
    if (accepted != capacity || !rejected || occupancy != capacity)
        throw new InvalidDataException("Pinned resolver queue did not reach its declared bounded capacity");
    release.TrySetResult();
    var watch = Stopwatch.StartNew();
    while (QueueOccupancy(server) != 0 && watch.Elapsed < TimeSpan.FromSeconds(5))
        await Task.Delay(10, token);
    while (Volatile.Read(ref completed) != capacity && watch.Elapsed < TimeSpan.FromSeconds(5))
        await Task.Delay(10, token);
    return (true, capacity, accepted, rejected, occupancy, Volatile.Read(ref completed), QueueOccupancy(server));
}

static async Task<ScenarioResult> RunNativeScenarioAsync(DnsServer server, UdpClient peer,
    IPEndPoint listen, IPAddress rootAddress, string name, ushort firstId, IPAddress answer,
    ushort udpLimit, int cancelDelay,
    int joinObservationMs, CancellationToken token)
{
    using var first = new TcpClient();
    using var second = new TcpClient();
    long queriesBefore = server.StatsManager.TotalQueries;
    await first.ConnectAsync(listen.Address, listen.Port, token);
    await SendTcpQueryAsync(first.GetStream(), Query(firstId, name, udpLimit), token);
    var request = await peer.ReceiveAsync(token);
    DnsDatagram upstream = ReadPacket(request.Buffer);
    int bootstrapQueries = 0;
    if (upstream.Question.Count == 1 && upstream.Question[0].Name.Length == 0 &&
        upstream.Question[0].Type == DnsResourceRecordType.NS)
    {
        bootstrapQueries++;
        var rootAnswer = new DnsDatagram(upstream.Identifier, true, DnsOpcode.StandardQuery,
            true, false, upstream.RecursionDesired, true, false, false, DnsResponseCode.NoError,
            upstream.Question,
            [new DnsResourceRecord("", DnsResourceRecordType.NS, DnsClass.IN, 3600,
                new DnsNSRecordData("a.root.fixture"))],
            additional: [new DnsResourceRecord("a.root.fixture", DnsResourceRecordType.A,
                DnsClass.IN, 3600, new DnsARecordData(rootAddress))]);
        await peer.SendAsync(Wire(rootAnswer), request.RemoteEndPoint, token);
        request = await peer.ReceiveAsync(token);
        upstream = ReadPacket(request.Buffer);
    }
    ValidateQuestion(upstream, name);
    await second.ConnectAsync(listen.Address, listen.Port, token);
    ushort secondId = checked((ushort)(firstId + 1));
    await SendTcpQueryAsync(second.GetStream(), Query(secondId, name, udpLimit), token);
    await WaitUntilAsync(() => EstablishedTcpConnectionsAtPort(listen.Port) == 2, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    int callersWhileHeld = EstablishedTcpConnectionsAtPort(listen.Port);
    if (callersWhileHeld != 2)
        throw new InvalidDataException("Native shared-work observation did not retain both TCP callers");
    await Task.Delay(joinObservationMs, token);
    first.Client.Shutdown(SocketShutdown.Both);
    first.Close();
    await Task.Delay(joinObservationMs, token);
    int callersAfterFirstDisconnect = EstablishedTcpConnectionsAtPort(listen.Port);
    if (callersAfterFirstDisconnect != 1)
        throw new InvalidDataException("Native first caller disconnect did not leave exactly one established caller");
    var afterFirstDisconnect = Snapshot("native", "held_after_first_caller_disconnect", server);
    if (FlightCount(server) != 1)
        throw new InvalidDataException("Native shared work ended after the first caller disconnected");
    second.Client.Shutdown(SocketShutdown.Both);
    second.Close();
    await Task.Delay(cancelDelay, token);
    int callersAfterAllDisconnect = EstablishedTcpConnectionsAtPort(listen.Port);
    if (callersAfterAllDisconnect != 0)
        throw new InvalidDataException("Native callers remained established after both disconnects");
    var heldAfterCancel = Snapshot("native", "held_after_caller_disconnect", server);
    if (FlightCount(server) != 1 || QueueOccupancy(server) != 0)
        throw new InvalidDataException("Native held work did not remain owned after all callers disconnected");
    using var survivor = NewUdpClient(listen);
    ushort survivorId = checked((ushort)(firstId + 2));
    await survivor.SendAsync(Wire(Query(survivorId, name, udpLimit)), token);
    await Task.Delay(joinObservationMs, token);
    var response = Answer(upstream, answer, udpLimit);
    await peer.SendAsync(Wire(response), request.RemoteEndPoint, token);
    var reply = await survivor.ReceiveAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token);
    DnsDatagram parsed = ReadPacket(reply.Buffer);
    ValidateReply(parsed, survivorId, name);
    int extraPeerQueries = await DrainNativePeerQueriesAsync(peer, name, answer, udpLimit, token);
    await WaitUntilAsync(() => FlightCount(server) == 0, token).WaitAsync(TimeSpan.FromSeconds(5), token);
    await WaitUntilAsync(() => server.StatsManager.TotalQueries >= queriesBefore + 1, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    long clientQueryCountDelta = server.StatsManager.TotalQueries - queriesBefore;
    if (clientQueryCountDelta < 1)
        throw new InvalidDataException("Native successful reply was not reflected in original server statistics");
    return new ScenarioResult(true, 1, 1, FlightCount(server), bootstrapQueries + 1 + extraPeerQueries,
        extraPeerQueries,
        callersWhileHeld, callersAfterFirstDisconnect, callersAfterAllDisconnect,
        clientQueryCountDelta,
        Hex(reply.Buffer), afterFirstDisconnect, heldAfterCancel);
}

static async Task<ScenarioResult> RunTlsScenarioAsync(DnsServer server, TlsPeer peer,
    IPEndPoint listener, string name, ushort firstId, IPAddress answer, ushort udpLimit, int cancelDelay,
    int joinObservationMs, CancellationToken token)
{
    using var first = new TcpClient();
    using var second = new TcpClient();
    long queriesBefore = server.StatsManager.TotalQueries;
    await first.ConnectAsync(listener.Address, listener.Port, token);
    await SendTcpQueryAsync(first.GetStream(), Query(firstId, name, udpLimit), token);
    Task<DnsDatagram> firstReply = ReadTcpReplyAsync(first.GetStream(), token);
    TlsPeer.PeerQuery request;
    try
    {
        request = await peer.ReadQueryAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token);
    }
    catch (TimeoutException error)
    {
        string clientReply = firstReply.IsCompletedSuccessfully
            ? $"id={firstReply.Result.Identifier} rcode={firstReply.Result.RCODE} answers={firstReply.Result.Answer.Count}"
            : firstReply.IsFaulted ? firstReply.Exception?.GetType().Name ?? "failed" : "pending";
        var pool = TlsPoolSnapshot();
        throw new InvalidDataException($"No DoT request reached the peer: accepts={peer.AcceptedConnections} queries={peer.AcceptedQueries} peer_error={peer.Failure ?? "none"} flight_keys={FlightCount(server)} pool_entries={pool.entries} pool_transactions={pool.transactions} stats={server.StatsManager.TotalQueries} client_reply={clientReply}", error);
    }
    ValidateQuestion(request.Query, name);
    await second.ConnectAsync(listener.Address, listener.Port, token);
    ushort secondId = checked((ushort)(firstId + 1));
    await SendTcpQueryAsync(second.GetStream(), Query(secondId, name, udpLimit), token);
    await WaitUntilAsync(() => EstablishedTcpConnectionsAtPort(listener.Port) == 2, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    int callersWhileHeld = EstablishedTcpConnectionsAtPort(listener.Port);
    if (callersWhileHeld != 2)
        throw new InvalidDataException("Explicit DoT shared-work observation did not retain both TCP callers");
    await Task.Delay(joinObservationMs, token);
    first.Client.Shutdown(SocketShutdown.Both);
    first.Close();
    await Task.Delay(joinObservationMs, token);
    int callersAfterFirstDisconnect = EstablishedTcpConnectionsAtPort(listener.Port);
    if (callersAfterFirstDisconnect != 1)
        throw new InvalidDataException("Explicit DoT first caller disconnect did not leave exactly one established caller");
    var afterFirstDisconnect = Snapshot("explicit_dot", "held_after_first_caller_disconnect", server);
    if (FlightCount(server) != 1 || TlsPoolSnapshot().transactions != 1)
        throw new InvalidDataException("Explicit DoT work ended after the first caller disconnected");
    second.Client.Shutdown(SocketShutdown.Both);
    second.Close();
    await Task.Delay(cancelDelay, token);
    int callersAfterAllDisconnect = EstablishedTcpConnectionsAtPort(listener.Port);
    if (callersAfterAllDisconnect != 0)
        throw new InvalidDataException("Explicit DoT callers remained established after both disconnects");
    var heldAfterCancel = Snapshot("explicit_dot", "held_after_caller_disconnect", server);
    if (FlightCount(server) != 1 || TlsPoolSnapshot().transactions != 1)
        throw new InvalidDataException("Explicit DoT work did not remain owned after all callers disconnected");
    using var survivor = NewUdpClient(listener);
    ushort survivorId = checked((ushort)(firstId + 2));
    await survivor.SendAsync(Wire(Query(survivorId, name, udpLimit)), token);
    await Task.Delay(joinObservationMs, token);
    await peer.SendAnswerAsync(request, Answer(request.Query, answer, udpLimit), token);
    var reply = await survivor.ReceiveAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token);
    ValidateReply(ReadPacket(reply.Buffer), survivorId, name);
    int extraPeerQueries = await DrainTlsPeerQueriesAsync(peer, name, answer, udpLimit, token);
    await WaitUntilAsync(() => FlightCount(server) == 0 && TlsPoolSnapshot().transactions == 0, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    await WaitUntilAsync(() => server.StatsManager.TotalQueries >= queriesBefore + 1, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    long clientQueryCountDelta = server.StatsManager.TotalQueries - queriesBefore;
    if (clientQueryCountDelta < 1)
        throw new InvalidDataException("Explicit DoT successful reply was not reflected in original server statistics");
    return new ScenarioResult(true, 1, 1, FlightCount(server), 1 + extraPeerQueries,
        extraPeerQueries,
        callersWhileHeld, callersAfterFirstDisconnect, callersAfterAllDisconnect,
        clientQueryCountDelta,
        Hex(reply.Buffer), afterFirstDisconnect, heldAfterCancel);
}

static async Task<DeadlineResult> RunNativeDeadlineScenarioAsync(DnsServer server, UdpClient peer,
    IPEndPoint listen, string name, ushort firstId, IPAddress answer, ushort udpLimit,
    int clientTimeoutMs, int survivorStartDelayMs, int joinObservationMs, CancellationToken token)
{
    server.ClientTimeout = clientTimeoutMs;
    long queriesBefore = server.StatsManager.TotalQueries;
    using var tcp = new TcpClient();
    using var survivor = NewUdpClient(listen);
    using var rejoin = NewUdpClient(listen);

    await tcp.ConnectAsync(listen.Address, listen.Port, token);
    await SendTcpQueryAsync(tcp.GetStream(), Query(firstId, name, udpLimit), token);
    Task<DnsDatagram> tcpReplyTask = ReadTcpReplyAsync(tcp.GetStream(), token);
    var upstream = await peer.ReceiveAsync(token);
    DnsDatagram upstreamQuery = ReadPacket(upstream.Buffer);
    ValidateQuestion(upstreamQuery, name);

    ushort survivorId = checked((ushort)(firstId + 1));
    await Task.Delay(survivorStartDelayMs, token);
    await survivor.SendAsync(Wire(Query(survivorId, name, udpLimit)), token);
    await Task.Delay(joinObservationMs, token);
    if (FlightCount(server) != 1)
        throw new InvalidDataException("Native survivor did not join the held resolver flight");

    DnsDatagram timeoutReply = await tcpReplyTask.WaitAsync(
        TimeSpan.FromMilliseconds(clientTimeoutMs + 3000), token);
    if (!timeoutReply.IsResponse || timeoutReply.Question.Count != 1 ||
        !timeoutReply.Question[0].Name.Equals(name, StringComparison.OrdinalIgnoreCase) ||
        timeoutReply.Question[0].Type != DnsResourceRecordType.A)
        throw new InvalidDataException("Native resolver deadline reply did not match its client question");
    int[] edeCodes = timeoutReply.EDNS?.Options.Select(option => option.Data)
        .OfType<EDnsExtendedDnsErrorOptionData>().Select(error => (int)error.InfoCode).ToArray() ?? [];
    if (!timeoutReply.IsResponse || timeoutReply.Identifier != firstId ||
        timeoutReply.RCODE != DnsResponseCode.ServerFailure || !edeCodes.SequenceEqual([0]))
        throw new InvalidDataException($"Native resolver deadline reply differed: id={timeoutReply.Identifier} rcode={timeoutReply.RCODE} ede={string.Join(',', edeCodes)}");
    await WaitUntilAsync(() => server.StatsManager.TotalQueries >= queriesBefore + 1, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    var survivorSnapshot = Snapshot("native", "deadline_survivor_waiting", server);
    int flightsWithSurvivor = FlightCount(server);
    if (flightsWithSurvivor != 1)
        throw new InvalidDataException("Native shared flight ended when the first client reached its resolver deadline");

    ushort rejoinId = checked((ushort)(firstId + 2));
    await rejoin.SendAsync(Wire(Query(rejoinId, name, udpLimit)), token);
    await Task.Delay(joinObservationMs, token);
    var rejoinSnapshot = Snapshot("native", "deadline_after_rejoin", server);
    int flightsAfterRejoin = FlightCount(server);
    if (flightsAfterRejoin != 1)
        throw new InvalidDataException("Native rejoining client did not share the existing resolver flight");

    await peer.SendAsync(Wire(Answer(upstreamQuery, answer, udpLimit)), upstream.RemoteEndPoint, token);
    var survivorPacket = await survivor.ReceiveAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token);
    var rejoinPacket = await rejoin.ReceiveAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), token);
    ValidateReply(ReadPacket(survivorPacket.Buffer), survivorId, name);
    ValidateReply(ReadPacket(rejoinPacket.Buffer), rejoinId, name);
    int extraPeerQueries = await DrainNativePeerQueriesAsync(peer, name, answer, udpLimit, token);
    await WaitUntilAsync(() => FlightCount(server) == 0, token).WaitAsync(TimeSpan.FromSeconds(5), token);
    await WaitUntilAsync(() => server.StatsManager.TotalQueries >= queriesBefore + 3, token)
        .WaitAsync(TimeSpan.FromSeconds(5), token);
    long queryDelta = server.StatsManager.TotalQueries - queriesBefore;
    if (queryDelta != 3)
        throw new InvalidDataException($"Native deadline scenario recorded {queryDelta} client queries instead of three");

    return new DeadlineResult((int)timeoutReply.RCODE, edeCodes, flightsWithSurvivor,
        flightsAfterRejoin, FlightCount(server), 1 + extraPeerQueries, extraPeerQueries,
        queryDelta, 1, 1, survivorSnapshot, rejoinSnapshot);
}

static async Task<bool> QueryUniqueTlsNameAsync(DnsServer server, TlsPeer peer,
    IPEndPoint listen, string name, IPAddress answer, ushort id, ushort udpLimit, CancellationToken token)
{
    using var client = NewUdpClient(listen);
    await client.SendAsync(Wire(Query(id, name, udpLimit)), token);
    var request = await peer.ReadQueryAsync(token);
    ValidateQuestion(request.Query, name);
    await peer.SendAnswerAsync(request, Answer(request.Query, answer, udpLimit), token);
    var reply = await client.ReceiveAsync(token);
    ValidateReply(ReadPacket(reply.Buffer), id, name);
    await WaitUntilAsync(() => FlightCount(server) == 0 && TlsPoolSnapshot().transactions == 0, token);
    return true;
}

static async Task<(int LastQueriedAgeMs, int EntryBeforeMaintenance, int EntriesAfterMaintenance,
    object ExpiredSample)> ExpireTlsPoolEntryAsync(DnsServer server, CancellationToken token)
{
    var snapshot = TlsPoolSnapshot();
    if (snapshot.entries != 1 || snapshot.transactions != 0)
        throw new InvalidDataException("Expected one idle pooled TLS connection before expiry");
    object connection = TlsPoolConnections().Single();
    var lastQueried = typeof(TcpClientConnection).GetField("_lastQueried",
        BindingFlags.Instance | BindingFlags.NonPublic) ?? throw new MissingFieldException("_lastQueried");
    lastQueried.SetValue(connection, DateTime.UtcNow.AddMinutes(-16));
    int before = TlsPoolSnapshot().entries;
    object expiredSample = Snapshot("explicit_dot", "expired_idle_before_maintenance", server);
    var timer = typeof(DnsClientConnection).GetField("_maintenanceTimer",
        BindingFlags.Static | BindingFlags.NonPublic)?.GetValue(null) as Timer
        ?? throw new MissingFieldException("_maintenanceTimer");
    timer.Change(0, Timeout.Infinite);
    var watch = Stopwatch.StartNew();
    while (TlsPoolSnapshot().entries != 0 && watch.Elapsed < TimeSpan.FromSeconds(5))
        await Task.Delay(10, token);
    return (16 * 60 * 1000, before, TlsPoolSnapshot().entries, expiredSample);
}

static object Snapshot(string serverName, string phase, DnsServer server)
{
    int rssBytes = ReadRssBytes();
    var tlsPool = TlsPoolSnapshot();
    var qpmSamples = typeof(DnsServer).GetField("_qpmLimitClientSubnetStats",
        BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(server);
    return new
    {
        record = "sample",
        server = serverName,
        phase,
        sample_utc = DateTimeOffset.UtcNow,
        resolver_pool = new
        {
            configured_workers = PoolProperty(server, "MaximumConcurrencyLevel"),
            configured_queue_allowance = PoolProperty(server, "QueueSize"),
            sampled_queue_occupancy = QueueOccupancy(server),
            sampled_flight_keys = FlightCount(server),
            worker_acquisition_waiters = new
            {
                value = (int?)null,
                state = "unavailable",
                reason = "The original TaskPool exposes worker and queue limits but no acquisition-waiter counter."
            },
            flight_limit = new
            {
                value = (int?)null,
                state = "unconfigured",
                reason = "The original resolver flight dictionary has no separate configured ceiling."
            }
        },
        cache = new
        {
            configured_maximum_entries = server.CacheZoneManager.MaximumEntries,
            sampled_total_records = server.CacheZoneManager.TotalEntries,
            byte_charges = new
            {
                value = (long?)null,
                state = "unavailable",
                reason = "The pinned cache reports record totals and an entry maximum, not charged bytes."
            },
            failure_entries = new
            {
                value = (long?)null,
                state = "unavailable",
                reason = "The public cache totals do not separate failure-cache entries."
            },
            expiry_records = new
            {
                value = (long?)null,
                state = "unavailable",
                reason = "The pinned server does not expose a count of expiry index records."
            }
        },
        stats = new
        {
            total_queries = server.StatsManager.TotalQueries,
            total_recursive = server.StatsManager.TotalRecursive,
            total_cached = server.StatsManager.TotalCached,
            total_dropped = server.StatsManager.TotalDropped,
            unique_clients = server.StatsManager.TotalClients
        },
        client_admission = new
        {
            mechanism = "query-per-minute subnet limiting",
            qpm_sample_present = qpmSamples is not null,
            qpm_sample_entries = qpmSamples is null ? (int?)null : Count(qpmSamples),
            request_slots = new
            {
                value = (int?)null,
                state = "unavailable",
                reason = "Pinned client QPM limiting is not a request-slot reservation registry."
            }
        },
        encrypted_connections = new
        {
            tls_pool_entries = tlsPool.entries,
            tls_busy_entries = tlsPool.busy,
            tls_idle_entries = tlsPool.idle,
            tls_connected_entries = tlsPool.connected,
            tls_transactions = tlsPool.transactions,
            https_pool_entries = PoolEntryCount("_existingHttpsConnections"),
            quic_pool_entries = PoolEntryCount("_existingQuicConnections"),
            retirement_state = "source timer removes entries after 15 minutes idle; no explicit retiring counter"
        },
        process = new
        {
            rss_bytes = rssBytes,
            rss_budget_bytes = new
            {
                value = (long?)null,
                state = "unconfigured",
                reason = "The original process has no configured RSS hard budget."
            },
            open_file_descriptors = CountFileDescriptors(),
            socket_file_descriptors = CountSocketDescriptors(),
            upstream_socket_ownership = new
            {
                value = (int?)null,
                state = "unavailable",
                reason = "Process socket descriptors include listeners and clients; upstream ownership is not exposed as a total."
            }
        }
    };
}

static int PoolProperty(DnsServer server, string name)
{
    object pool = typeof(DnsServer).GetField("_resolverTaskPool",
        BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(server)
        ?? throw new MissingFieldException("_resolverTaskPool");
    return (int)(pool.GetType().GetProperty(name)?.GetValue(pool)
        ?? throw new MissingMemberException(pool.GetType().FullName, name));
}

static int QueueOccupancy(DnsServer server)
{
    object pool = typeof(DnsServer).GetField("_resolverTaskPool",
        BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(server)
        ?? throw new MissingFieldException("_resolverTaskPool");
    object channel = pool.GetType().GetField("_channel", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(pool)
        ?? throw new MissingFieldException("TaskPool._channel");
    object reader = channel.GetType().GetProperty("Reader")?.GetValue(channel)
        ?? throw new MissingMemberException("Channel.Reader");
    return (int)(reader.GetType().GetProperty("Count")?.GetValue(reader)
        ?? throw new MissingMemberException("ChannelReader.Count"));
}

static int FlightCount(DnsServer server)
{
    object flights = typeof(DnsServer).GetField("_resolverTasks",
        BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(server)
        ?? throw new MissingFieldException("_resolverTasks");
    return Count(flights);
}

static bool Queue(DnsServer server, Func<object, Task> work)
{
    var method = typeof(DnsServer).GetMethod("TryQueueResolverTask",
        BindingFlags.Instance | BindingFlags.NonPublic) ?? throw new MissingMethodException("TryQueueResolverTask");
    return (bool)(method.Invoke(server, [work, null]) ?? false);
}

static (int entries, int busy, int idle, int connected, int transactions) TlsPoolSnapshot()
{
    var connections = TlsPoolConnections().ToArray();
    int transactions = connections.Sum(connection => Count(
        typeof(TcpClientConnection).GetField("_transactions", BindingFlags.Instance | BindingFlags.NonPublic)
            ?.GetValue(connection) ?? throw new MissingFieldException("_transactions")));
    int busy = connections.Count(connection => Count(
        typeof(TcpClientConnection).GetField("_transactions", BindingFlags.Instance | BindingFlags.NonPublic)
            ?.GetValue(connection) ?? throw new MissingFieldException("_transactions")) > 0);
    int connected = connections.Count(connection =>
        (typeof(TcpClientConnection).GetField("_socket", BindingFlags.Instance | BindingFlags.NonPublic)
            ?.GetValue(connection) as Socket)?.Connected == true);
    return (connections.Length, busy, connections.Length - busy, connected, transactions);
}

static IEnumerable<object> TlsPoolConnections()
{
    const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
    object map = typeof(DnsClientConnection).GetField("_existingTlsConnections", flags)?.GetValue(null)
        ?? throw new MissingFieldException("_existingTlsConnections");
    foreach (object inner in Values(map))
        foreach (object connection in Values(inner))
            yield return connection;
}

static int PoolEntryCount(string fieldName)
{
    object map = typeof(DnsClientConnection).GetField(fieldName,
        BindingFlags.Static | BindingFlags.NonPublic)?.GetValue(null)
        ?? throw new MissingFieldException(fieldName);
    return Values(map).Sum(inner => Count(inner));
}

static IEnumerable<object> Values(object collection)
{
    foreach (object item in (IEnumerable)collection)
        if (item.GetType().GetProperty("Value")?.GetValue(item) is object value)
            yield return value;
}

static int Count(object collection) => (int)(collection.GetType().GetProperty("Count")?.GetValue(collection)
    ?? throw new MissingMemberException(collection.GetType().FullName, "Count"));

static int ReadRssBytes()
{
    foreach (string line in File.ReadLines("/proc/self/status"))
    {
        string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length >= 2 && fields[0] == "VmRSS:" && long.TryParse(fields[1], out long kib))
            return checked((int)(kib * 1024));
    }
    return checked((int)Process.GetCurrentProcess().WorkingSet64);
}

static int CountFileDescriptors() => Directory.EnumerateFiles("/proc/self/fd").Count();

static int CountSocketDescriptors()
{
    int count = 0;
    foreach (string path in Directory.EnumerateFiles("/proc/self/fd"))
    {
        try
        {
            if (new FileInfo(path).LinkTarget?.StartsWith("socket:[", StringComparison.Ordinal) == true)
                count++;
        }
        catch (IOException) { }
    }
    return count;
}

static UdpClient NewUdpClient(IPEndPoint listener)
{
    var client = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
    client.Connect(listener);
    return client;
}

static DnsDatagram Query(ushort id, string name, ushort udpLimit) => new(id, false,
    DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError,
    [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)], udpPayloadSize: udpLimit);

static DnsDatagram Answer(DnsDatagram query, IPAddress address, ushort udpLimit) => new(query.Identifier,
    true, DnsOpcode.StandardQuery, true, false, query.RecursionDesired, true, false,
    query.CheckingDisabled, DnsResponseCode.NoError, query.Question,
    [new DnsResourceRecord(query.Question[0].Name, DnsResourceRecordType.A, DnsClass.IN, 60,
        new DnsARecordData(address))], udpPayloadSize: udpLimit);

static void ValidateQuestion(DnsDatagram query, string name)
{
    if (query.IsResponse || query.Question.Count != 1 ||
        !query.Question[0].Name.Equals(name, StringComparison.OrdinalIgnoreCase) ||
        query.Question[0].Type != DnsResourceRecordType.A)
        throw new InvalidDataException($"Unexpected synthetic upstream question: response={query.IsResponse} questions={string.Join(',', query.Question.Select(item => item.Name + '/' + item.Type))} expected={name}/A");
}

static void ValidateReply(DnsDatagram reply, ushort id, string name)
{
    if (!reply.IsResponse || reply.Identifier != id || reply.Question.Count != 1 ||
        !reply.Question[0].Name.Equals(name, StringComparison.OrdinalIgnoreCase) ||
        reply.RCODE != DnsResponseCode.NoError || reply.Answer.Count != 1)
        throw new InvalidDataException($"Unexpected or uncorrelated synthetic DNS reply: response={reply.IsResponse} id={reply.Identifier} expected_id={id} questions={string.Join(',', reply.Question.Select(item => item.Name + '/' + item.Type))} rcode={reply.RCODE} answers={reply.Answer.Count}");
}

static byte[] Wire(DnsDatagram packet)
{
    using var output = new MemoryStream();
    packet.WriteTo(output);
    return output.ToArray();
}

static DnsDatagram ReadPacket(byte[] wire)
{
    using var input = new MemoryStream(wire);
    var packet = DnsDatagram.ReadFrom(input);
    if (input.Position != input.Length)
        throw new InvalidDataException("DNS packet has unconsumed bytes");
    return packet;
}

static async Task SendTcpQueryAsync(Stream stream, DnsDatagram query, CancellationToken token)
{
    byte[] wire = Wire(query);
    byte[] frame = new byte[wire.Length + 2];
    frame[0] = checked((byte)(wire.Length >> 8));
    frame[1] = checked((byte)wire.Length);
    wire.CopyTo(frame, 2);
    await stream.WriteAsync(frame, token);
}

static async Task<DnsDatagram> ReadTcpReplyAsync(Stream stream, CancellationToken token)
{
    byte[] prefix = new byte[2];
    await ReadExactlyAsync(stream, prefix, token);
    int length = (prefix[0] << 8) | prefix[1];
    if (length < 12)
        throw new InvalidDataException("Invalid DNS-over-TCP reply length");
    byte[] wire = new byte[length];
    await ReadExactlyAsync(stream, wire, token);
    return ReadPacket(wire);
}

static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
{
    int offset = 0;
    while (offset < buffer.Length)
    {
        int read = await stream.ReadAsync(buffer[offset..], token);
        if (read == 0)
            throw new EndOfStreamException("DNS-over-TCP reply ended early");
        offset += read;
    }
}

static async Task WaitUntilAsync(Func<bool> ready, CancellationToken token)
{
    while (!ready())
        await Task.Delay(10, token);
}

static int EstablishedTcpConnectionsAtPort(int port)
{
    int count = 0;
    foreach (string line in File.ReadLines("/proc/net/tcp").Skip(1))
    {
        string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 4 || fields[3] != "01")
            continue;

        int separator = fields[1].LastIndexOf(':');
        if (separator >= 0 && int.TryParse(fields[1].AsSpan(separator + 1),
                NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int localPort) &&
            localPort == port)
            count++;
    }

    return count;
}

static async Task<int> DrainNativePeerQueriesAsync(UdpClient peer, string name, IPAddress answer,
    ushort udpLimit, CancellationToken token)
{
    int answered = 0;
    while (true)
    {
        using var quiet = CancellationTokenSource.CreateLinkedTokenSource(token);
        quiet.CancelAfter(500);
        UdpReceiveResult request;
        try
        {
            request = await peer.ReceiveAsync(quiet.Token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && quiet.IsCancellationRequested)
        {
            return answered;
        }

        DnsDatagram query = ReadPacket(request.Buffer);
        ValidateQuestion(query, name);
        await peer.SendAsync(Wire(Answer(query, answer, udpLimit)), request.RemoteEndPoint, token);
        answered++;
    }
}

static async Task<int> DrainTlsPeerQueriesAsync(TlsPeer peer, string name, IPAddress answer,
    ushort udpLimit, CancellationToken token)
{
    int answered = 0;
    while (true)
    {
        using var quiet = CancellationTokenSource.CreateLinkedTokenSource(token);
        quiet.CancelAfter(500);
        try
        {
            TlsPeer.PeerQuery request = await peer.ReadQueryAsync(quiet.Token);
            ValidateQuestion(request.Query, name);
            await peer.SendAnswerAsync(request, Answer(request.Query, answer, udpLimit), token);
            answered++;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && quiet.IsCancellationRequested)
        {
            return answered;
        }
    }
}

static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);

static void Write(object value) => Console.WriteLine(JsonSerializer.Serialize(value));

record ScenarioResult(bool CallersDisconnected, int FlightsAfterFirstDisconnect,
    int FlightsAfterAllDisconnects, int FlightsAfterRelease, int PeerQueries,
    int ExtraPeerQueries,
    int EstablishedCallersWhileHeld, int EstablishedCallersAfterFirstDisconnect,
    int EstablishedCallersAfterAllDisconnects, long ClientQueryCountDelta,
    string SurvivingUdpReply, object AfterFirstDisconnectSnapshot, object HeldSnapshot);

record DeadlineResult(int TcpTimeoutRcode, int[] TcpTimeoutEdeCodes, int FlightsWithSurvivor,
    int FlightsAfterRejoin, int FlightsAfterRelease, int PeerQueries, int ExtraPeerQueries,
    long ClientQueryCountDelta, int SurvivorReplies, int RejoinReplies,
    object SurvivorSnapshot, object RejoinSnapshot);

sealed class TlsPeer(TcpListener listener, X509Certificate2 certificate, CancellationToken token)
{
    readonly Channel<PeerQuery> _queries = Channel.CreateUnbounded<PeerQuery>();
    readonly Channel<PeerAnswer> _answers = Channel.CreateUnbounded<PeerAnswer>();
    public int AcceptedConnections { get; private set; }
    public int AcceptedQueries { get; private set; }
    public string? Failure { get; private set; }

    public async Task RunAsync()
    {
        try
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(token);
            AcceptedConnections++;
            await using var stream = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            await stream.AuthenticateAsServerAsync(certificate, clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.None, checkCertificateRevocation: false);
            while (!token.IsCancellationRequested)
            {
                byte[]? frame = await ReadFrameAsync(stream, token);
                if (frame is null)
                    return;
                var request = new PeerQuery(ParsePacket(frame), stream);
                AcceptedQueries++;
                await _queries.Writer.WriteAsync(request, token);
                PeerAnswer answer = await _answers.Reader.ReadAsync(token);
                if (!ReferenceEquals(answer.Request, request))
                    throw new InvalidDataException("DoT response did not match the held upstream query");
                byte[] wire = SerializePacket(answer.Response);
                byte[] framed = new byte[wire.Length + 2];
                framed[0] = checked((byte)(wire.Length >> 8));
                framed[1] = checked((byte)wire.Length);
                wire.CopyTo(framed, 2);
                await stream.WriteAsync(framed, token);
            }
        }
        catch (Exception error)
        {
            Failure = error.GetType().Name + ": " + error.Message;
            throw;
        }
    }

    public ValueTask<PeerQuery> ReadQueryAsync(CancellationToken token) => _queries.Reader.ReadAsync(token);

    public ValueTask SendAnswerAsync(PeerQuery request, DnsDatagram response, CancellationToken token) =>
        _answers.Writer.WriteAsync(new PeerAnswer(request, response), token);

    static async Task<byte[]?> ReadFrameAsync(Stream stream, CancellationToken token)
    {
        byte[] prefix = new byte[2];
        int first = await stream.ReadAsync(prefix.AsMemory(0, 1), token);
        if (first == 0)
            return null;
        await ReadExactlyAsync(stream, prefix.AsMemory(1, 1), token);
        int length = (prefix[0] << 8) | prefix[1];
        if (length < 12)
            throw new InvalidDataException("Invalid DNS-over-TLS frame length");
        byte[] payload = new byte[length];
        await ReadExactlyAsync(stream, payload, token);
        return payload;
    }

    static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken token)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], token);
            if (read == 0)
                throw new EndOfStreamException("DNS-over-TLS frame ended early");
            offset += read;
        }
    }

    static DnsDatagram ParsePacket(byte[] wire)
    {
        using var input = new MemoryStream(wire);
        var packet = DnsDatagram.ReadFrom(input);
        if (input.Position != input.Length)
            throw new InvalidDataException("DNS-over-TLS message has unconsumed bytes");
        return packet;
    }

    static byte[] SerializePacket(DnsDatagram packet)
    {
        using var output = new MemoryStream();
        packet.WriteTo(output);
        return output.ToArray();
    }

    public sealed record PeerQuery(DnsDatagram Query, SslStream Stream);
    sealed record PeerAnswer(PeerQuery Request, DnsDatagram Response);
}
