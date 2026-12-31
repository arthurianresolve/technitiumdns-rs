"""Common source, build and archive checks for the three signed Q040 schedules."""

import gzip
import json

from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_corpus_cases import BUILD_SHA, CANDIDATE, FOLDER, ROOT, sha
from native_stock_build import validate as validate_stock
from runtime_source import same_runtime_source

PRIOR_BUILD_SHA = '3a9f52718c44c56f0a71c4aada98833dd7f184feb434c6bd4b40808f293e6d8a'
CAPTURE = 'bc39de29586cf8c406f455963725f5260c8aaeb6'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/denial-corpus-b142287c'
PRE_REPORT_TEST = ROOT / 'evidence/s05/denial-corpus-6dff0228'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/denial-corpus-83de0832'
PRE_PERSISTENCE = ROOT / 'evidence/s05/denial-corpus-97b09ef5'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/denial-corpus-6e772bdb'
PRE_DOH_BODY = ROOT / 'evidence/s05/denial-corpus-bc8be5d9'
PRE_ACCOUNTING = ROOT / 'evidence/s05/denial-corpus-c1ee97d7'
POOL_DOCS = ROOT / 'evidence/s05/denial-corpus-a286832d'
ADMISSION_DOCS = ROOT / 'evidence/s05/denial-corpus-e0250dfb'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/denial-corpus-7212323b'
PRE_RELOAD = ROOT / 'evidence/s05/denial-corpus-0ffdc971'
PRE_RELOAD_BUILD = (PRE_RELOAD / 'build.json', '9491cc0af430d41d441f2ebdcb53c95bc8bc8035a877aafeab7c3dacd01cd229')
PRE_RELOAD_CORPUS = '2a8d8bb182911181df12d7da728e62c053fbf895'
PRE_RELOAD_BOUNDS = '36937aa4548ad0e8e6b3cd6756ebd5b4a85b1942'
PRE_Q046_CORPUS = 'a7330b6f5d464a352272f6fbd762f3308f0cf8ea'
PRIOR_CORPUS = '830ca55dab211cce26deb3f6f8f6c2d6b1599f25'
PRIOR_BOUNDS = 'aaa6cdc3c66dbbe1ce011c0be2989c7ab3713140'
ARCHIVED_CAPTURES = {
    'adc2d99c52068e5661b5e960378c16a742100614': (
        PRE_INDEXED_CACHE / 'build.json', '29651e6fdcc45a74b55c77b4ff990afae8f08d2069c9c9df211677578ac025cb'),
    '52a73aa9062746ed93b24b0be5ca12dd95b93ed5': (
        PRE_REPORT_TEST / 'build.json', '6c153a21e0a040cb83586c199004320a856f75508e3905a41e56336a38fc5a00'),
    '3b02f5da6cfd88cb0e25c05a4aba3a186618d4cf': (
        PRE_NATIVE_QUIC / 'build.json', '9482f7d3b78890cd83b4f623c77b87b7e076e271793aa5b7049acc3c60ed3e0e'),
    '474888c85123182db036f118b660dff6e99c93fc': (
        PRE_PERSISTENCE / 'build.json', '4ee67bc97d63981aedafe940b88e59c26ab773b73b5c45f36194489072e3c692'),
    'a270ccb18d41ae61cf79cd26b25d8a5736e419cb': (
        PRE_DNSCRYPT_OWNERSHIP / 'build.json', '703ec55556edd40ce5ed716ebc9c13aeba938bf9ad8fd52d4d95b94190bac516'),
    'ff1933d3bfde5d0b6c70cdd92ff1a6fdbfe2b33c': (
        PRE_DOH_BODY / 'build.json', '6d9bc10e838f213cd4a5f9c45081ba7564d9c08b048bb827309eeaa7c128e040'),
    'e2446ad6a15ee5d70c4a9eddf4fafefde901a3fc': (
        PRE_ACCOUNTING / 'build.json', '426bb50482e409c466e25cea8ed4fde2fd1a872eaa055ff7e9e97b46d775e6c5'),
    '1618ca97119c959e620a15f0b0f9c437fa0e0a25': (
        POOL_DOCS / 'build.json', 'd808c3aac0e2620460b1dd2e23e92f333e488b3392a750412a62ee2253781700'),
    'ad6263d41cdb154d25613daa16d7ff14de238541': (
        ADMISSION_DOCS / 'build.json', 'cdc0e3ff7cfdd72555d7dbd8b52ee6c4f0990bdf2a48ecba45849799d0609fc0'),
    # The bc39de29 report is retained as an archive after the current corpus moved.
    'bc39de29586cf8c406f455963725f5260c8aaeb6': (
        CANDIDATE / 'build.json', BUILD_SHA),
    '444c2cfe9d8ffc4e7ddbf43df2d42a2a633f1daa': (
        PRE_DESCRIPTORS / 'build.json', '7418b43eb7d5fb6370ad86af6deb48030b4292115000975216bd467a5aeaf9eb'),
    PRE_RELOAD_CORPUS: PRE_RELOAD_BUILD,
    PRE_RELOAD_BOUNDS: PRE_RELOAD_BUILD,
    PRIOR_CORPUS: (FOLDER / 'build.json', PRIOR_BUILD_SHA),
    PRIOR_BOUNDS: (FOLDER / 'build.json', PRIOR_BUILD_SHA),
    PRE_Q046_CORPUS: (
        ROOT / 'evidence/s05/denial-corpus-8564f04e/build.json',
        'fb1dab0615287e0b9a940d5e22037c8e4d0ca1526a815c5935f04ee9028bcc18'),
}
PREVIOUS = ROOT / 'evidence/s05/denial-corpus-647fc959'
PREVIOUS_BUILD = '3e99c69eaa77f48622fb3906d58cabc75aa6c0e9640f6c998367622c3669948c'


def pinned_bytes(path, digest):
    """Check the exact stored bytes, including archives retained only by digest."""
    raw = path.read_bytes()
    require(sha(raw) == digest, f'denial evidence digest differs: {path.name}')
    return raw


def pinned(path, digest):
    """Decode only authenticated reports whose fields the comparison uses."""
    raw = pinned_bytes(path, digest)
    return json.loads(gzip.decompress(raw) if path.suffix == '.gz' else raw)


def check_capture(record, inputs, require_current, *, baseline=None, current_capture=None,
                  current_build=None):
    """Bind the schedule to its producer and the exact daemon used for that run.

    Only historical replay may use an archived build. The lifetime baseline
    remains fixed across candidate refreshes.
    """
    require(type(require_current) is bool, 'denial qualification mode must be boolean')
    # Only explicitly pinned producers can supply historical comparisons.
    archived = (ARCHIVED_CAPTURES.get(record['source_commit'])
                if not require_current and baseline is None else None)
    commit = record['source_commit'] if archived else baseline or current_capture or CAPTURE
    require(record['source_commit'] == commit and same_record(record['schema'], 1) and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1'),
            'denial capture identity differs')
    if baseline:
        build = pinned(PREVIOUS / 'build.json', PREVIOUS_BUILD)
    elif archived:
        build = pinned(*archived)
        validate_stock(build, require_current=False)
    else:
        build_path, build_digest = current_build or (CANDIDATE / 'build.json', BUILD_SHA)
        build = pinned(build_path, build_digest)
        validate_stock(build, require_current=require_current)
    require(same_runtime_source(ROOT, build['source_commit'], commit),
            'denial capture and daemon runtime differ')
    bound = source_digests(ROOT, commit, inputs)
    require(record['sources'] == bound, 'denial capture sources differ')
    if require_current and not baseline:
        require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in bound.items()),
                'denial capture inputs changed')
    return build
