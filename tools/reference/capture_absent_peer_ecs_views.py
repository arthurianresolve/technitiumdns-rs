"""Capture public scope zero and private view isolation when the peer omits ECS."""

from pathlib import Path

from absent_peer_ecs_views_case import load_spec, profiles, runner_source, source_paths, workload
from capture_short_source_views import Views
from capture_short_source_ecs import main


class AbsentPeerEcs(Views):
    load_spec = staticmethod(load_spec)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    source_paths = staticmethod(source_paths)
    workload = staticmethod(workload)
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    main(AbsentPeerEcs)
