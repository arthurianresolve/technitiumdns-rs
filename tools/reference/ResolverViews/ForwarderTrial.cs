using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text.Json;
using AdvancedForwarding;
using DnsServerCore;
using DnsServerCore.ApplicationCommon;
using DnsServerCore.Dns;
using DnsServerCore.Dns.Applications;
using TechnitiumLibrary.Net.Dns;

// Development-only server. The driver owns every client and upstream socket.
internal static class ForwarderTrial
{
    internal static async Task RunAsync(JsonElement spec, string directory, object assemblies)
    {
        var listener = IPEndPoint.Parse(spec.GetProperty("listener").GetString()!);
        await using var log = new LogManager(true, directory);
        await using var server = new DnsServer(directory, directory, listener, log, "fixture.example");
        server.Recursion = DnsServerRecursion.Allow;
        server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = server.DnssecValidation = false;
        server.CacheZoneManager.MaximumEntries = 64;
        server.CacheZoneManager.MinimumRecordTtl = 0;
        server.ForwarderRetries = 1;
        server.ForwarderTimeout = server.ClientTimeout = 3000;
        using var app = new App();
        if (spec.TryGetProperty("route", out var route))
        {
            var type = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
            var context = (IDnsServer)Activator.CreateInstance(type,
                BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null,
                [server, "forwarder-trial", directory], CultureInfo.InvariantCulture)!;
            await app.InitializeAsync(context, route.GetRawText());
            typeof(DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
                BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(
                    server.DnsApplicationManager, new IDnsAuthoritativeRequestHandler[] { app });
        }
        else
            server.Forwarders = [new NameServerAddress(IPEndPoint.Parse(spec.GetProperty("peer").GetString()!))];

        await server.StartAsync(true);
        Console.WriteLine(JsonSerializer.Serialize(new { listener = listener.ToString(),
            runtime = Environment.Version.ToString(), process = Environment.ProcessId, assemblies }));
        await Console.In.ReadLineAsync();
        Console.WriteLine(JsonSerializer.Serialize(new { retained_entries = server.CacheZoneManager.TotalEntries }));
        await server.StopAsync();
    }
}
