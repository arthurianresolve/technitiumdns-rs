using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverMultiCap
{
    public static async Task CaptureAsync(JsonElement spec, int index, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[index];
        int targets = trial.GetProperty("targets").GetInt32();
        if (targets is not (64 or 65))
            throw new InvalidDataException("Invalid multi-target boundary fixture");
        string name = spec.GetProperty("name").GetString()!;
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoint = IPEndPoint.Parse(spec.GetProperty("client").GetString()!);
        var peerAddress = IPAddress.Parse(spec.GetProperty("peer_address").GetString()!);
        int firstPort = spec.GetProperty("first_peer_port").GetInt32();
        ushort id = spec.GetProperty("query_id").GetUInt16();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var client = new UdpClient(clientEndpoint);
        client.Connect(serverEndpoint);
        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 3000;
        server.ClientTimeout = 6000;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "multi-cap-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        var endpoints = Enumerable.Range(0, targets)
            .Select(i => new IPEndPoint(peerAddress, firstPort + i)).ToArray();
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { [$"{clientEndpoint.Address}/32"] = "one" },
            forwarders = new[] { new {
                name = "boundary", forwarderProtocol = "Udp",
                forwarderAddresses = endpoints.Select(peer => peer.ToString()).ToArray(),
                dnssecValidation = false,
            } },
            groups = new[] { new {
                name = "one",
                forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { "boundary" } } },
            } },
        });
        try
        {
            await app.InitializeAsync(internalServer, appConfig);
        }
        catch (Exception error)
        {
            await server.StopAsync();
            Console.WriteLine(JsonSerializer.Serialize(new {
                process = Environment.ProcessId, runtime = Environment.Version.ToString(),
                culture = CultureInfo.CurrentCulture.Name, assemblies,
                case_id = spec.GetProperty("case_id").GetString(),
                trial = trial.GetProperty("id").GetString(), targets,
                config_accepted = false, exception_category = error.GetType().FullName,
            }));
            return;
        }

        var routeObserver = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });
        if (server.DnsApplicationManager.DnsAuthoritativeRequestHandlers.Count != 1)
            throw new InvalidDataException("Original server did not register the route observer");

        using var peers = new PeerSet(endpoints);
        var pending = peers.Sockets.Select(peer => peer.ReceiveAsync(timeout.Token).AsTask()).ToArray();
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false, true,
            false, false, false, DnsResponseCode.NoError, [question]);
        Task<UdpReceiveResult> clientReply = client.ReceiveAsync(timeout.Token).AsTask();
        await client.SendAsync(Wire(request), timeout.Token);
        await Task.WhenAny(Task.WhenAll(pending), Task.Delay(1000, timeout.Token));
        int[] before = ReceivedIndices(pending);
        if (before.Length == 0)
            throw new InvalidDataException("No peer query at the multi-target boundary");
        var queries = before.Select(i => {
            var packet = pending[i].Result;
            var query = Read(packet.Buffer);
            if (query.IsResponse || !query.Question.Single().Equals(question))
                throw new InvalidDataException($"Wrong boundary peer question at {i}");
            return new { peer = i, source = packet.RemoteEndPoint.ToString(),
                query_id = query.Identifier, query_hex = Convert.ToHexStringLower(packet.Buffer) };
        }).ToArray();
        int winner = before[0];
        var selected = pending[winner].Result;
        var selectedQuery = Read(selected.Buffer);
        var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 60,
            new DnsARecordData(IPAddress.Parse("192.0.2.11")));
        var reply = new DnsDatagram(selectedQuery.Identifier, true, DnsOpcode.StandardQuery,
            false, false, true, true, false, false, DnsResponseCode.NoError,
            selectedQuery.Question, [answer]);
        await peers.Sockets[winner].SendAsync(Wire(reply), selected.RemoteEndPoint, timeout.Token);
        var clientPacket = await clientReply;
        var response = Read(clientPacket.Buffer);
        if (!clientPacket.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != id ||
            !response.Question.Single().Equals(question))
            throw new InvalidDataException("Uncorrelated boundary client response");
        await Task.Delay(100, timeout.Token);
        int[] after = ReceivedIndices(pending);
        await server.StopAsync();
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            case_id = spec.GetProperty("case_id").GetString(),
            trial = trial.GetProperty("id").GetString(), targets,
            config_accepted = true, exception_category = (string?)null,
            route = routeObserver.Traces.Single(),
            peer_queries_before_reply = queries,
            peer_indices_after_reply = after,
            winner,
            client_response = new {
                rcode = (int)response.RCODE,
                address = (response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.RDATA
                    as DnsARecordData)?.Address.ToString(),
                ttl = response.Answer.SingleOrDefault()?.TTL,
                response_hex = Convert.ToHexStringLower(clientPacket.Buffer),
            },
        }));
    }

    private static int[] ReceivedIndices(Task<UdpReceiveResult>[] pending) =>
        Enumerable.Range(0, pending.Length).Where(i => pending[i].IsCompletedSuccessfully).ToArray();

    private static byte[] Wire(DnsDatagram packet)
    {
        using var stream = new MemoryStream();
        packet.WriteTo(stream);
        return stream.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var stream = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(stream);
        if (stream.Position != stream.Length)
            throw new InvalidDataException("Unconsumed boundary DNS packet bytes");
        return packet;
    }

    private sealed class PeerSet : IDisposable
    {
        public UdpClient[] Sockets { get; }

        public PeerSet(IPEndPoint[] endpoints)
        {
            Sockets = endpoints.Select(peer => new UdpClient(peer)).ToArray();
        }

        public void Dispose()
        {
            foreach (var peer in Sockets)
                peer.Dispose();
        }
    }
}
