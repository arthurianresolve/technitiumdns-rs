"""Source identity and disposable runner settings for the original zero-cap trial."""

import subprocess

from zero_coexist_case import ROOT, SOURCES as NATIVE_SOURCES
from replay_resolver_service import require


SOURCES = (*NATIVE_SOURCES,
           'tools/reference/zero_coexist_original.py',
           'tools/reference/capture_original_zero_coexistence.py',
           'evidence/s05/resolver-validation-ecs-reference.json',
           'evidence/s00/review-2026-12-15/reproduction.json',
           'evidence/s04/core-wire-reference.json')
RUNNER = 'tools/reference/ResolverValidation'


def source_paths(commit):
    runner = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--',
                                     RUNNER], cwd=ROOT, text=True).splitlines()
    return [*SOURCES, *runner]


def materialize_runner(commit, destination, root=ROOT):
    paths = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--', RUNNER],
                                    cwd=root, text=True).splitlines()
    prefix = RUNNER + '/'
    require(paths and all(path.startswith(prefix) for path in paths), 'original runner source tree is missing')
    destination.mkdir()
    for path in paths:
        target = destination / path.removeprefix(prefix)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(subprocess.check_output(['git', 'show', commit + ':' + path], cwd=root))


def runner_overlay(source):
    """Use the shared capture runner without modifying it or the pinned server."""
    def replace(before, after):
        nonlocal source
        require(source.count(before) == 1, 'original zero-cap runner settings anchor differs')
        source = source.replace(before, after)

    before = '''var endpoint = new IPEndPoint(scopeView switch {
    0 => IPAddress.Parse("127.0.0.51"),
    1 => IPAddress.Parse("127.0.0.52"),
    null => IPAddress.Loopback,
    _ => throw new InvalidDataException("Unknown signed-scope fixture view"),
}, 54058);'''
    replace(before, 'var endpoint = new IPEndPoint(IPAddress.Loopback, 15354);')
    replace('server.DnssecValidation = !iterative || validation;', 'server.DnssecValidation = validation;')
    replace('if (!ecsTrial || !validation || iterative)', 'if (!ecsTrial || iterative)')
    before = '''if (!iterative && server.AuthZoneManager.CreateForwarderZone(spec.GetProperty("zone").GetString()!, protocol,
        spec.GetProperty("peer").GetString()!, validation, DnsForwarderRecordProxyType.NoProxy, null!, 0, null!, null!, null!) is null)
    throw new InvalidOperationException("Unable to create the isolated conditional forwarder");'''
    replace(before, '''server.Forwarders = [NameServerAddress.Parse(spec.GetProperty("peer").GetString()!, protocol)];
if (server.AuthZoneManager.CreatePrimaryZone("control.test", false) is null)
    throw new InvalidOperationException("Unable to create the isolated authority control");
server.AuthZoneManager.SetRecord("control.test", new DnsResourceRecord("probe.control.test",
    DnsResourceRecordType.A, DnsClass.IN, 60,
    new DnsARecordData(IPAddress.Parse("192.0.2.77"))));''')
    return source
