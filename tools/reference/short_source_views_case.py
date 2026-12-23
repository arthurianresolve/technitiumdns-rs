"""Shorter-source lookups across two static client policy views."""

import copy
import hashlib
import itertools
import json

from expired_inside_case import ROOT, load_spec as inside_spec, source_paths as inside_sources
from expired_inside_case import runner_source as inside_runner, workload as inside_workload
from replay_resolver_service import require


INPUT = 'evidence/s05/short-source-views/inputs.json'
SOURCES = (INPUT, 'tools/reference/short_source_views_case.py', 'tools/reference/capture_short_source_views.py',
           'evidence/s05/resolver-views-reference.json')


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    for key in ('parent_inputs', 'app_reference'):
        digest_key = 'parent_sha256' if key == 'parent_inputs' else key + '_sha256'
        require(hashlib.sha256((ROOT / extension[key]).read_bytes()).hexdigest() == extension[digest_key],
                'view transition parent inputs or pinned app reference changed')
    return inside_spec() | extension


def profiles(spec, position):
    if position == 'legacy':
        raise ValueError('view comparison has no frozen legacy schedule')
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def workload(spec, family, kind, legacy=False):
    require(not legacy, 'view comparison has no frozen legacy schedule')
    recipe = inside_workload(spec, family, 'inside')
    first, short = copy.deepcopy(recipe['steps'][:2])
    first.update(id='prime-left', peer_ttl=1 if kind == 'expired' else 120, peer_answer='192.0.2.25')
    second_client = first['client_bind'].rsplit('.', 1)[0] + '.9' if family == 4 else first['client_bind'].rsplit(':', 1)[0] + ':9'
    right = dict(short, id='prime-right', client_bind=second_client, peer_ttl=120,
                 peer_answer='192.0.2.24', peer_scope=0)
    right.pop('peer_delay_ms', None)
    lookup = dict(short, id='read-left-short', peer_ttl=90, peer_answer='192.0.2.99', peer_scope=0)
    if kind == 'live':
        lookup.pop('peer_delay_ms', None)
    warm_right = dict(right, id='warm-right')
    warm_left = dict(lookup, id='warm-left')
    warm_left.pop('peer_delay_ms', None)
    return recipe | dict(kind=kind, steps=[first, right, lookup, warm_right, warm_left],
                         view_clients=[first['client_bind'], second_client])


def source_paths(commit):
    return list(dict.fromkeys((*inside_sources(commit), *SOURCES)))


def app_identity():
    spec = load_spec()
    record = json.loads((ROOT / spec['app_reference']).read_bytes())
    return next(row for row in record['provenance']['assemblies'] if row['identity'].startswith('AdvancedForwardingApp, '))


def runner_source(source, position):
    source = inside_runner(source, position)
    def replace(before, after):
        nonlocal source
        require(source.count(before) == 1, 'view transition runner anchor changed')
        source = source.replace(before, after)
    replace('var assemblies = types.Select(assembly =>', '''var appAssembly = Assembly.LoadFrom(Path.Combine(AppContext.BaseDirectory, "AdvancedForwardingApp.dll"));
types = [.. types, appAssembly];
var assemblies = types.Select(assembly =>''')
    replace('"BouncyCastle.Cryptography" => spec.GetProperty("bouncy_castle_sha256").GetString(),',
            '''"BouncyCastle.Cryptography" => spec.GetProperty("bouncy_castle_sha256").GetString(),
        "AdvancedForwardingApp" => spec.GetProperty("app_sha256").GetString(),''')
    start = ('server.Forwarders = [NameServerAddress.Parse(spec.GetProperty("peer").GetString()!, protocol)];'
             if position == 'default' else '''if (server.AuthZoneManager.CreateForwarderZone(spec.GetProperty("zone").GetString()!, protocol,
        spec.GetProperty("peer").GetString()!, validation, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!) is null)
    throw new InvalidOperationException("Unable to create the isolated encrypted forwarder zone");''')
    replace(start, '''var internalType = typeof(DnsServer).Assembly.GetType("DnsServerCore.Dns.Applications.InternalDnsServer", true)!;
var context = (DnsServerCore.ApplicationCommon.IDnsServer)Activator.CreateInstance(internalType,
    BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic, null,
    [server, "view-transition-capture", config], CultureInfo.InvariantCulture)!;
using var app = (DnsServerCore.ApplicationCommon.IDnsApplication)Activator.CreateInstance(appAssembly.GetType("AdvancedForwarding.App", true)!)!;
var clients = spec.GetProperty("view_clients").EnumerateArray().Select(value => value.GetString()!).ToArray();
string appConfig = JsonSerializer.Serialize(new {
    networkGroupMap = clients.Select((client, index) => (client, index)).ToDictionary(
        item => item.client + (IPAddress.Parse(item.client).AddressFamily == AddressFamily.InterNetwork ? "/32" : "/128"),
        item => $"view{item.index}"),
    forwarders = new[] { new { name = "selected", forwarderProtocol = protocol.ToString(),
        forwarderAddresses = new[] { spec.GetProperty("peer").GetString()! }, dnssecValidation = validation } },
    groups = new[] { 0, 1 }.Select(index => new { name = $"view{index}",
        forwardings = new[] { new { domains = new[] { spec.GetProperty("name").GetString()! }, forwarders = new[] { "selected" } } } }),
});
await app.InitializeAsync(context, appConfig);
typeof(DnsServerCore.Dns.Applications.DnsApplicationManager).GetField("_dnsAuthoritativeRequestHandlers",
    BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(server.DnsApplicationManager,
        new DnsServerCore.ApplicationCommon.IDnsAuthoritativeRequestHandler[] { (DnsServerCore.ApplicationCommon.IDnsAuthoritativeRequestHandler)app });''')
    return source
