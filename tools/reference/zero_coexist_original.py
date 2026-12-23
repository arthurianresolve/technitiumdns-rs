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


def source_paths(commit):
    runner = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--',
                                     'tools/reference/ResolverValidation'], cwd=ROOT, text=True).splitlines()
    return [*SOURCES, *runner]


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
