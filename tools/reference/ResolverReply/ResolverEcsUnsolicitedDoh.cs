using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DnsServerCore;
using DnsServerCore.Dns;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverEcsUnsolicitedDoh
{
    private sealed record PeerRow(string query_hex, string response_hex, string requester, bool scoped);

    public static async Task CaptureAsync(JsonElement spec, string config, object assemblies, bool clientEcs = false)
    {
        string name = spec.GetProperty("name").GetString()!;
        ushort firstId = spec.GetProperty("first_id").GetUInt16();
        ushort limit = spec.GetProperty("udp_limit").GetUInt16();
        uint ttl = spec.GetProperty("ttl").GetUInt32();
        int observationMs = spec.GetProperty("observation_ms").GetInt32();
        var ecsAddress = IPAddress.Parse(spec.GetProperty("ecs_address").GetString()!);
        byte ecsSource = spec.GetProperty("ecs_source").GetByte();
        byte ecsScope = spec.GetProperty("ecs_scope").GetByte();
        var clientAddresses = clientEcs ? spec.GetProperty("client_addresses").EnumerateArray()
            .Select(item => IPAddress.Parse(item.GetString()!)).ToArray() : [];
        var scopedAnswer = IPAddress.Parse(spec.GetProperty("scoped_answer").GetString()!);
        var plainAnswer = IPAddress.Parse(spec.GetProperty("plain_answer").GetString()!);
        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var endpoint = new IPEndPoint(IPAddress.Loopback, 54058);
        var peerEndpoint = new IPEndPoint(IPAddress.Parse("127.0.0.11"), 53011);
        using var certificate = new X509Certificate2(Path.Combine(config, "server.pfx"), "disposable");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var peers = new ConcurrentQueue<PeerRow>();
        var http = new ConcurrentQueue<object>();
        int peerRequests = 0;
        bool observerSeen = false;
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(peerEndpoint.Address, peerEndpoint.Port, listen => {
            listen.UseHttps(certificate);
            listen.Protocols = HttpProtocols.Http2;
        }));
        await using var web = builder.Build();
        web.MapPost("/observer", (HttpContext context) => {
            observerSeen = context.Request.Protocol == "HTTP/2" &&
                context.Request.Host.Host == "localhost";
            return Results.NoContent();
        });
        web.MapPost("/dns-query", async (HttpContext context) => {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body, timeout.Token);
            byte[] data = body.ToArray();
            var peerQuery = Read(data);
            if (peerQuery.IsResponse || peerQuery.Question.Count != 1 ||
                !peerQuery.Question.Single().Equals(question))
                throw new InvalidDataException("DoH unsolicited ECS forwarded question differs");
            bool scoped = Interlocked.Increment(ref peerRequests) == 1;
            if (peerRequests > 8)
                throw new InvalidDataException("Unbounded DoH unsolicited ECS peer retries");
            var reply = new DnsDatagram(peerQuery.Identifier, true, DnsOpcode.StandardQuery,
                false, false, peerQuery.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, peerQuery.Question,
                [new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, ttl,
                    new DnsARecordData(scoped ? scopedAnswer : plainAnswer))],
                udpPayloadSize: limit,
                options: scoped ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(
                    ecsSource, ecsScope, ecsAddress) : null);
            byte[] answer = Wire(reply);
            peers.Enqueue(new PeerRow(Convert.ToHexStringLower(data), Convert.ToHexStringLower(answer),
                $"{context.Connection.RemoteIpAddress}:{context.Connection.RemotePort}", scoped));
            http.Enqueue(new { version = context.Request.Protocol, method = context.Request.Method,
                path = context.Request.Path.ToString(), host = context.Request.Host.Host,
                content_type = context.Request.ContentType,
                accept = context.Request.Headers.Accept.ToString() });
            context.Response.ContentType = "application/dns-message";
            context.Response.ContentLength = answer.Length;
            await context.Response.Body.WriteAsync(answer, timeout.Token);
        });
        await web.StartAsync(timeout.Token);

        using var observerHandler = new HttpClientHandler {
            ServerCertificateCustomValidationCallback = (_, peer, _, _) =>
                peer is not null && peer.RawData.SequenceEqual(certificate.RawData),
        };
        using var observerClient = new HttpClient(observerHandler);
        using var observerRequest = new HttpRequestMessage(HttpMethod.Post,
            $"https://{peerEndpoint}/observer") {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        observerRequest.Headers.Host = $"localhost:{peerEndpoint.Port}";
        using var observerResponse = await observerClient.SendAsync(observerRequest, timeout.Token);
        if (observerResponse.StatusCode != HttpStatusCode.NoContent || !observerSeen)
            throw new InvalidDataException("DoH unsolicited ECS peer observer control failed");

        using var firstClient = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.31"), 0));
        using var secondClient = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.32"), 0));
        firstClient.Connect(endpoint);
        secondClient.Connect(endpoint);
        await using var log = new LogManager(true, config);
        await using var server = new DnsServer(config, config, endpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.EDnsClientSubnet = clientEcs;
        if (clientEcs)
            server.EDnsClientSubnetIPv4PrefixLength = ecsSource;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 1000;
        server.UdpPayloadSize = limit;
        server.Forwarders = [new NameServerAddress(
            new Uri($"https://localhost:{peerEndpoint.Port}/dns-query"), peerEndpoint.Address)];
        await server.StartAsync(true);

        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies,
            path = "DnsServer UDP/DoH Forwarder", case_id = spec.GetProperty("case").GetString(),
            peer_observer_control = observerSeen, ecs_enabled = server.EDnsClientSubnet,
            forwarder_peer = peerEndpoint.ToString(), observation_ms = observationMs,
        }));
        var rows = new List<object>();
        UdpClient[] clients = [firstClient, clientEcs ? firstClient : secondClient];
        for (int index = 0; index < clients.Length; index++)
        {
            ushort id = checked((ushort)(firstId + index));
            var request = new DnsDatagram(id, false, DnsOpcode.StandardQuery, false, false,
                true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: limit, options: clientEcs
                    ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(32, 0, clientAddresses[index])
                    : null);
            byte[] queryBytes = Wire(request);
            await clients[index].SendAsync(queryBytes, timeout.Token);
            var response = await clients[index].ReceiveAsync(timeout.Token);
            var parsed = Read(response.Buffer);
            if (!response.RemoteEndPoint.Equals(endpoint) || !parsed.IsResponse ||
                parsed.Identifier != id || parsed.Question.Count != 1 ||
                !parsed.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated DoH unsolicited ECS client reply");
            var rowPeers = new List<PeerRow>();
            while (peers.TryDequeue(out var peer))
                rowPeers.Add(peer);
            rows.Add(new {
                id, client = clients[index].Client.LocalEndPoint!.ToString(),
                query_hex = Convert.ToHexStringLower(queryBytes),
                response_hex = Convert.ToHexStringLower(response.Buffer),
                peer_requests = rowPeers.Count, peers = rowPeers,
            });
        }
        await Task.Delay(observationMs, timeout.Token);
        if (!peers.IsEmpty)
            throw new InvalidDataException("DoH unsolicited ECS peer request arrived after lookup");
        var cacheQuery = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false,
            false, true, false, false, false, DnsResponseCode.NoError,
            [question], udpPayloadSize: limit, options: clientEcs
                ? EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(32, 0, clientAddresses[^1])
                : null);
        var cached = server.CacheZoneManager.Query(cacheQuery);
        var cachedAnswer = cached?.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A);
        var cachedEcs = cached?.GetEDnsClientSubnetOption();
        await server.StopAsync();
        await web.StopAsync(timeout.Token);
        if (AppDomain.CurrentDomain.GetAssemblies().Any(assembly =>
            assembly.GetName().Name == "Microsoft.Bcl.Cryptography"))
            throw new InvalidOperationException("Excluded advisory dependency loaded");
        Console.WriteLine(JsonSerializer.Serialize(new {
            @case = spec.GetProperty("case").GetString(), rows, peer_requests = peerRequests,
            cache_lookup = new {
                address = (cachedAnswer?.RDATA as DnsARecordData)?.Address.ToString(),
                ttl = cachedAnswer?.TTL,
                ecs_source = cachedEcs?.SourcePrefixLength,
                ecs_scope = cachedEcs?.ScopePrefixLength,
            },
            http = http.ToArray(),
        }));
    }

    private static byte[] Wire(DnsDatagram packet)
    {
        using var output = new MemoryStream();
        packet.WriteTo(output);
        return output.ToArray();
    }

    private static DnsDatagram Read(byte[] data)
    {
        using var input = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(input);
        if (input.Position != input.Length)
            throw new InvalidDataException("Unconsumed DoH unsolicited ECS packet bytes");
        return packet;
    }
}
