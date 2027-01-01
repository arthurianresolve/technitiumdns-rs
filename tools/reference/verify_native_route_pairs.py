"""Verify S05-ECS-001 and S05-NEG-MINIMIZED-001 against one pinned runtime."""

import json
from pathlib import Path
import sys

import check_iterative_ecs_candidate as ecs
import check_iterative_nxdomain as negative
from compare_policy_lists import require
import replay_native_ecs_cap_zero as cap
from reviewed_evidence import verify_group
from runtime_source import same_runtime_source


ROOT = Path(__file__).resolve().parents[2]
# Append one complete capture at a time. Only the last one can supply current evidence.
COHORTS = (
    ('7212323b4e05c1e5013dd3c360d8ef0a9288646c', 'a21404b87cb7db47159998e920461038f62c62642db73e346d3a8a4cf48a0b79'),
    ('2cb17e64e096a7cadcf64464a522f754b55de076', '591f1fbbbd4018dfa62092139efb22d30de09bac1e748b82eb4dd7f56e9c453d'),
    ('c1ee97d7c64fa59f0283b5e81ceeb27aa713f012', '9f8af110416b374d4dd0757085bf80419a368df4ecba8999091b724e6f23d691'),
    ('87a084981175dc786c3670bed4ebb129d4f6bbb6', '9b44b0797c79e25b3be127c4bca25f3c625782c61a6dbc82552c8674207980e9'),
    ('873d46f8963bde185a4f634c87e667042a9a4c90', 'a5b716e4fd78de59d5d479afa72590e861fcef92ce206fae69e1fd5aefa522f6'),
    ('458cdc94be43c69fc0582b19a936b4576ee874b3', 'f7a7abddf5c312592a156e6539fe309ce17bfde4e63de8f20d6c6b1c1c6bd07a'),
    ('90c79f6e18fc9646427b1a1280fc01d82e73cb95', 'd69e05ff348202553801e3f0d38f81d53d59c47ceb7e97af2393e45f8f286c00'),
    ('532ac03a69cd552277bfc6e9e292673819627f7e', 'e3dcb6866819eca436292b442e9c726a26e3762eeccce8833f9c2cb9f37f0f2e'),
    ('c2b04fd5b5ac7d75ec6f8b7456abe7e28bab9c2f', '3e2a49f149ee54b75e32ba08f27f016f0d9c82c3a59d87e70803b7ea5a35a198'),
    ('444142c356ba9d85442a23d64db9125877499481', '7dcb67835560a3d2438214a7b835e431370aff2b4df4d3b2639e9bacb3d548b7'),
    ('09b11c124a9214cbd4d9a7f3a3409b6573185ef2', '3f65a48d447f25ea9e823b0e672ff63ae62ef0b08cfc3311937b9c93a637e85b'),
    ('beb8f437fa94974645b58a199c8e9c553c54f94d', '3f94b1dd1791243cd902689eef7e54a4aebe3aa1d018e873f3beb9290f4edc46'),
    ('bf58869fa2c46b5e9db5c4754aa408e362c40453', '92fddd46a6fe9c5e0339bbf010d7007bd402417105ce7205782b44526a4c194d'),
    ('c354f47fd8d15c5e4a6cec4147ae7144d3c6a229', '013c6c48843ed11af5b46eb17443fdada53cb5d961a5dfc364df515e10728925'),
    ('df0cf46baece0839bcb7d24a8cc23f7acf71dbd3', 'f269ac22ed9fe2b16147196dd522e439975f79c96a869e282b4997805221130d'),
    ('4d5426ecb4cabd4c28a70470ee38b7e26ce3c095', '89b761bae9174917cca328a061442ddab0dff70434b539b92b2b400b5d381f42'),
    ('bc8be5d9ee6c48f39754e20d1dfcfbe21bce0408', '17397d6e9fc75d86d7117a1c6360c8ae6f13b74c4c3e20a7c9a8e850e0d1d970'),
    ('21955374cb715a4e73711c1945fb35704ab6e04b', '31e154140ed3740954e33e9144cd8dfda70e7c7f0677ef091e5792126c8dfa60'),
    ('95a8583cbc24d472bb3f3d774537013c417079d3', '1c1071dd72a34f384f6ba64893e72537994e18d980f0b1be4221e2aa881996fd'),
    ('f7ae5a153110f7bca3b45a4b7500df47b0d9a7d0', '3a99d03d7d7e204db251e5ebf6c8c2fdc8eaed9a6cb13209fb7ceb5bb4061513'),
    ('2f95645acbcd955f76c4a10d19eb3ae2e1f87b37', '0dffc84a8d1fc37f90d7fe5ac323f1570aa53c3e860f95b62295ac5760cb1e94'),
    ('5957fe79cb748011bf24bf53f9d773652684fae8', 'bbc4533c0615abe2fcc623673b509a4b303659ed4305a02fbb79ba57f18bc456'),
    ('83de0832491a1887a10777fe2516382bd3a1c1bc', '0d9c91daf74acae52073c6f52fc95dbaef4ac19bf54535884e8cdaf21d9182c8'),
    ('6dff02287a1cb17bca24b2d6ef64b098608d9f74', '072c16539e738999b70b121505b852b23babbd49df1502e7e83bd951dd6b94f4'),
    ('b142287c1796e412e798a9d43461815f23a2f7a1', '4f3792a428c26f3155fc32f7a817846be2f560dc89bac19e67d222ee02f52b55'),
    ('d8bcf33829fd3b5b3b27526a07a62fa59c6da715', '3bb998837031d8efdcc6fc4d2d237edcfc1d414110d33478f1de3bfa2b4a75d3'),
    ('9a2530b827f6bbdf1ec7ceddc45d728fc22bbdf8', 'e938851d5dceb63e57c2ec45207e8ad2a0bc7c483f973e45a12f4e8271fce202'),
    ('299a8fc34a884943aabfd43ec9ebae48ad55aa14', 'd83e96d1e10c0ac3189fff96946608e9910bf4270fbeb1bda547612733c86504'),
)
PAIRS = ('cap-zero', 'iterative-ecs', 'iterative-nxdomain')


def check_builds(commit, zero, iterative, denial):
    """Reject individually valid pairs from different builds or reused processes."""
    require(zero['source_commit'] == iterative['source_commit'] == denial[0]['source_commit'] == commit,
            'route pair revisions differ')
    require(iterative['daemon_executable_sha256'] == denial[0]['daemon_sha256']
            and iterative['peer_executable_sha256'] == denial[0]['peer_sha256']
            and zero['daemon_executable_sha256'] != denial[0]['daemon_sha256'],
            'ordinary or fixture-root executable differs')
    ids = zero['process_ids'] + iterative['process_ids']
    for run in denial:
        ids.append(run['runner_pid'])
        ids.extend(pid for case in run['cases'] for pid in (case['daemon_pid'], case['peer_pid']))
    require(len(ids) == len(set(ids)) and all(type(pid) is int and pid > 0 for pid in ids),
            'process reused across route pairs')


def compare(folder, commit, *, current=True):
    """Recompute pair summaries from the six normalized observations."""
    def pair(name):
        return [folder / f'{name}-{part}.json' for part in 'ab']

    zero = cap.compare_independent(*pair('cap-zero'), require_current=current, expected_do=True)
    iterative = ecs.compare_independent(*pair('iterative-ecs'), ROOT, require_current=current)
    denial = [json.loads(path.read_bytes()) for path in pair('iterative-nxdomain')]
    negative.verify_pair(*denial, require_current=current)
    negative.controls(*denial)
    check_builds(commit, zero, iterative, denial)


def verify():
    """Replay every cohort and return current-source qualification.

    Historical cohorts are always validated against their recorded source.
    The latest cohort receives current-source qualification only when its
    daemon inputs still match the checked-out runtime.
    """
    latest_source_current = same_runtime_source(ROOT, COHORTS[-1][0], 'HEAD')
    for index, (commit, digest) in enumerate(COHORTS):
        folder = ROOT / 'evidence/s05' / f'native-route-pairs-{commit[:8]}'
        paths = [folder / f'{name}-{part}.json' for name in PAIRS for part in 'ab']
        verify_group(ROOT, paths, digest, f'S05 native route pairs at {commit[:8]}')
        is_latest = index == len(COHORTS) - 1
        compare(folder, commit, current=is_latest and latest_source_current)
    return latest_source_current


def main():
    current = verify()
    print('S05 native route source current:', current)
    return 0 if current else 3


if __name__ == '__main__':
    sys.exit(main())
