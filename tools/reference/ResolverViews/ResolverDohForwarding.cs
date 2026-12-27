using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

internal static class ResolverDohForwarding
{
    public static async Task CaptureAsync(JsonElement spec, int index, string directory, object assemblies)
    {
        var trial = spec.GetProperty("trials")[index];
        string scenario = trial.GetProperty("scenario").GetString()!;
        string protocol = trial.GetProperty("protocol").GetString()!;
        string host = trial.GetProperty("host").GetString()!;
        bool bootstrap = !trial.TryGetProperty("bootstrap", out var bootstrapProperty) || bootstrapProperty.GetBoolean();
        int? age = trial.TryGetProperty("age", out var ageProperty) ? ageProperty.GetInt32() : null;
        string name = spec.GetProperty("name").GetString()!;
        ushort id = trial.GetProperty("query_id").GetUInt16();
        int quietMs = spec.GetProperty("quiet_ms").GetInt32();
        var serverEndpoint = IPEndPoint.Parse(spec.GetProperty("server").GetString()!);
        var clientEndpoint = IPEndPoint.Parse(spec.GetProperty("client").GetString()!);
        var peerEndpoint = IPEndPoint.Parse(spec.GetProperty("peer").GetString()!);
        if (protocol is not ("http1" or "http2") || quietMs is < 50 or > 1000 ||
            !IPAddress.IsLoopback(peerEndpoint.Address) || id == ushort.MaxValue || age is < 0 or > 1000)
            throw new InvalidDataException("Invalid outbound DoH capture fixture");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var certificate = new X509Certificate2(Path.Combine(directory, "server.pfx"), "disposable");
        var seen = new ConcurrentQueue<object>();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options => options.Listen(peerEndpoint.Address, peerEndpoint.Port, listen => {
            listen.UseHttps(certificate);
            listen.Protocols = protocol == "http1" ? HttpProtocols.Http1 : HttpProtocols.Http2;
        }));
        await using var web = builder.Build();
        async Task Reply(HttpContext context)
        {
            using var requestBody = new MemoryStream();
            await context.Request.Body.CopyToAsync(requestBody, timeout.Token);
            byte[] requestWire = requestBody.ToArray();
            var request = Read(requestWire);
            if (request.IsResponse || request.Question.Count != 1 || request.Question[0].Name != name)
                throw new InvalidDataException("Unexpected DoH peer question");
            var answer = new DnsResourceRecord(name, DnsResourceRecordType.A, DnsClass.IN, 60,
                new DnsARecordData(IPAddress.Parse("192.0.2.45")));
            var response = new DnsDatagram(request.Identifier, true, DnsOpcode.StandardQuery,
                false, false, request.RecursionDesired, true, false, false,
                DnsResponseCode.NoError, request.Question, [answer]);
            byte[] responseWire = ResolverPadding.Reply(Wire(response), trial);
            bool redirect = scenario == "redirect" && context.Request.Path == "/dns-query";
            seen.Enqueue(new { http_version = context.Request.Protocol, method = context.Request.Method,
                path = context.Request.Path.ToString(), query = context.Request.QueryString.ToString(),
                host = context.Request.Host.ToString(), content_type = context.Request.ContentType,
                accept = context.Request.Headers.Accept.ToString(), query_hex = Convert.ToHexStringLower(requestWire),
                http_status = redirect ? 307 : 200,
                age_header = age,
                response_content_type = redirect ? null : scenario == "wrong-media" ? "text/plain" : "application/dns-message",
                response_hex = redirect ? null : Convert.ToHexStringLower(responseWire) });
            if (redirect)
            {
                context.Response.StatusCode = 307;
                context.Response.Headers.Location = $"https://{host}:{peerEndpoint.Port}/redirected";
                return;
            }
            context.Response.ContentType = scenario == "wrong-media" ? "text/plain" : "application/dns-message";
            if (age is not null)
                context.Response.Headers.Age = age.Value.ToString(CultureInfo.InvariantCulture);
            context.Response.ContentLength = responseWire.Length;
            await context.Response.Body.WriteAsync(responseWire, timeout.Token);
        }
        web.Map("/dns-query", Reply);
        web.Map("/redirected", Reply);
        await web.StartAsync(timeout.Token);

        using var client = new UdpClient(clientEndpoint);
        client.Connect(serverEndpoint);
        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, serverEndpoint, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = 1500;
        server.ClientTimeout = 4000;
        await server.StartAsync(true);

        var internalServerType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
        var internalServer = (IDnsServer)Activator.CreateInstance(internalServerType,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
            [server, "doh-forwarding-capture", directory], CultureInfo.InvariantCulture)!;
        using var app = new App();
        string endpoint = $"https://{host}:{peerEndpoint.Port}/dns-query";
        if (bootstrap)
            endpoint += $" ({peerEndpoint})";
        string appConfig = JsonSerializer.Serialize(new {
            networkGroupMap = new Dictionary<string, string> { [$"{clientEndpoint.Address}/32"] = "one" },
            forwarders = new[] { new { name = "peer", forwarderProtocol = "Https",
                forwarderAddresses = new[] { endpoint }, dnssecValidation = false } },
            groups = new[] { new { name = "one",
                forwardings = new[] { new { domains = new[] { name }, forwarders = new[] { "peer" } } } } },
        });
        await app.InitializeAsync(internalServer, appConfig);
        var routeObserver = new RouteObserver(app);
        typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
            BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { routeObserver });

        var question = new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN);
        var replies = new List<object>();
        var paddingCache = new List<object>();
        foreach (var (phase, queryId) in new[] { ("cold", id), ("warm", (ushort)(id + 1)) })
        {
            var request = new DnsDatagram(queryId, false, DnsOpcode.StandardQuery,
                false, false, true, false, false, false, DnsResponseCode.NoError, [question],
                udpPayloadSize: 1232);
            await client.SendAsync(Wire(request), timeout.Token);
            var packet = await client.ReceiveAsync(timeout.Token);
            var response = Read(packet.Buffer);
            if (!packet.RemoteEndPoint.Equals(serverEndpoint) || response.Identifier != queryId ||
                response.Question.Count != 1 || !response.Question.Single().Equals(question))
                throw new InvalidDataException("Uncorrelated outbound DoH client reply");
            var address = response.Answer.Select(record => record.RDATA).OfType<DnsARecordData>()
                .Select(data => data.Address.ToString()).SingleOrDefault();
            uint? ttl = response.Answer.SingleOrDefault(record => record.Type == DnsResourceRecordType.A)?.TTL;
            replies.Add(new { phase, id = response.Identifier, rcode = (int)response.RCODE,
                address, ttl, ad = response.AuthenticData, cd = response.CheckingDisabled,
                ra = response.RecursionAvailable,
                ede = response.EDNS?.Options.Select(option => option.Data).OfType<EDnsExtendedDnsErrorOptionData>()
                    .Select(data => new { code = (int)data.InfoCode, text = data.ExtraText }).ToArray(),
                wire_hex = Convert.ToHexStringLower(packet.Buffer) });
            if (ResolverPadding.ObserveCache(spec))
            {
                if (trial.TryGetProperty("reply_options_hex", out _))
                    await Task.Delay(quietMs, timeout.Token);
                paddingCache.Add(ResolverPadding.Snapshot(server, name, phase, seen.Count));
            }
        }
        await Task.Delay(quietMs, timeout.Token);
        await server.StopAsync();
        await web.StopAsync(timeout.Token);
        Console.WriteLine(JsonSerializer.Serialize(new {
            process = Environment.ProcessId, runtime = Environment.Version.ToString(),
            culture = CultureInfo.CurrentCulture.Name, assemblies, case_id = spec.GetProperty("case_id").GetString(),
            scenario, protocol, host, endpoint, quiet_ms = quietMs,
        }));
        Console.WriteLine(JsonSerializer.Serialize(new { routes = routeObserver.Traces.ToArray(),
            peer_requests = seen.ToArray(), peer_request_count = seen.Count, replies }));
        if (ResolverPadding.ObserveCache(spec))
            Console.WriteLine(JsonSerializer.Serialize(new { padding_cache = paddingCache }));
    }

    static byte[] Wire(DnsDatagram packet)
    {
        using var stream = new MemoryStream();
        packet.WriteTo(stream);
        return stream.ToArray();
    }

    static DnsDatagram Read(byte[] data)
    {
        using var stream = new MemoryStream(data);
        var packet = DnsDatagram.ReadFrom(stream);
        if (stream.Position != stream.Length)
            throw new InvalidDataException("Unconsumed outbound DoH DNS wire bytes");
        return packet;
    }
}
