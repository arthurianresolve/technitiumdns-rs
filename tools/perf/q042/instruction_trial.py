"""Measure Callgrind instructions for the six MI-074 daemon builds.

This opt-in Q042 diagnostic counts daemon-side instructions for verified warm
positive, negative, and mixed cache-hit traffic. It is not a wall-clock
benchmark and provides no deployment qualification credit.
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import select
import re
import shutil
import socket
import subprocess
import sys
from statistics import median
import time

PERF = Path(__file__).resolve().parents[1]
Q042 = PERF / "q042"
for path in (Q042, PERF):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import allocator_trial as allocator
from check_warm_cache import LOCAL, NEGATIVE, POSITIVE, Peer, exchange, peer_snapshot
from check_warm_cache_transports import question

PAIRS = 6
QUERIES = 512
PROFILES = ("positive", "negative", "mixed")
EVENT = "Ir"


def require(condition, message):
    """Fail closed when the run or report differs from the declared design."""
    if not condition:
        raise ValueError(message)


def sha256(path):
    """Hash a retained raw profiler artifact without loading it into memory."""
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_private_output(output):
    """Keep raw profiling artifacts below the repository's ignored directory."""
    private_root = (Path(allocator.builds.ROOT) / ".reference").resolve()
    require(Path(output).resolve().is_relative_to(private_root),
            "raw Callgrind outputs must stay under the ignored .reference directory")


def order(pair):
    """Rotate every build through every block position once."""
    actors = allocator.ACTORS
    return tuple(actors[(pair + index) % len(actors)] for index in range(len(actors)))


def schedule():
    """Return the complete six-block, six-build measurement schedule."""
    return tuple((pair, position, actor)
                 for pair in range(PAIRS)
                 for position, actor in enumerate(order(pair)))


def profile_order(pair):
    """Rotate profile order to reduce systematic cache-age ordering effects."""
    return PROFILES[pair % len(PROFILES):] + PROFILES[:pair % len(PROFILES)]


def drivers():
    """Bind the collector and the shared DNS answer oracle used by the run."""
    return {
        "instruction_trial.py": allocator.sha(Path(__file__)),
        "allocator_trial.py": allocator.sha(Path(allocator.__file__)),
        "check_warm_cache.py": allocator.sha(PERF / "check_warm_cache.py"),
        "check_warm_cache_transports.py": allocator.sha(PERF / "check_warm_cache_transports.py"),
    }


def profiling_command():
    """Return the exact daemon and Callgrind options, omitting host paths."""
    return ["taskset", "-c", "3", "valgrind", "--tool=callgrind",
            "--instr-atstart=no", "--cache-sim=no", "--branch-sim=no",
            "--error-exitcode=97", "--callgrind-out-file=<private-run-dir>/callgrind.out",
            "<absolute-daemon-binary>", "--admin-listen", "127.0.0.1:0",
            "--dns-listen", "127.0.0.1:0", "--upstream-udp", "127.0.0.1:<peer-port>",
            "--forwarder-cache-entries", "1000"]


def control(args, pid):
    """Run one bounded Callgrind control command against the daemon PID."""
    result = subprocess.run(["callgrind_control", *args, str(pid)],
                            capture_output=True, text=True, timeout=15)
    require(result.returncode == 0,
            f"Callgrind control failed ({args}): {result.stdout} {result.stderr}")
    require("No information available" not in result.stdout,
            f"Callgrind instrumentation is unavailable ({args}): {result.stdout}")
    return result.stdout


def instruction_count(output):
    """Parse all per-thread Ir counters from `callgrind_control --stat`."""
    require(re.search(r"^\s*Totals:\s+Ir\s*$", output, re.MULTILINE) is not None,
            f"Callgrind did not report the Ir event: {output!r}")
    counts = [int(value.replace(",", ""))
              for value in re.findall(r"^\s*Th\s+\d+\s+([0-9,]+)\s*$", output, re.MULTILINE)]
    require(bool(counts), "Callgrind reported no per-thread instruction counters")
    return sum(counts)


def callgrind_total(path, profile):
    """Read and validate one dumped raw Callgrind profile part."""
    contents = Path(path).read_text()
    events = re.findall(r"^events:\s*(.*?)\s*$", contents, re.MULTILINE)
    totals = re.findall(r"^totals:\s*([0-9,]+)\s*$", contents, re.MULTILINE)
    require(events == [EVENT] and len(totals) == 1
            and f"desc: Trigger: dump q042-{profile}" in contents,
            f"Callgrind raw profile is incomplete for {profile}")
    result = int(totals[0].replace(",", ""))
    require(result > 0, f"Callgrind raw profile is empty for {profile}")
    return result


def measured_names(profile, index):
    """Choose the exact cached answer name for a query in one profile."""
    if profile == "positive":
        return POSITIVE
    if profile == "negative":
        return NEGATIVE
    require(profile == "mixed", f"unknown instruction profile: {profile}")
    return POSITIVE if index % 2 == 0 else NEGATIVE


def warm_cache(client, listener, peer):
    """Prime both synthetic cache entries and verify one upstream fill each."""
    for index, name in enumerate((POSITIVE, NEGATIVE), start=1):
        exchange(client, listener, name, index)
    expected = {POSITIVE: 1, NEGATIVE: 1}
    require(peer_snapshot({"peer": peer})["peer"] == expected,
            "warm-cache setup did not make exactly one controlled upstream request per name")
    return {"peer": expected}


def read_daemon_ready(process):
    """Wait for DNS readiness without imposing the ordinary five-second budget."""
    deadline = time.monotonic() + 30
    pending = b""
    descriptor = process.stdout.fileno()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Callgrind daemon readiness timed out after 30 seconds")
        ready, _, _ = select.select([descriptor], [], [], remaining)
        if not ready:
            raise TimeoutError("Callgrind daemon readiness timed out after 30 seconds")
        chunk = os.read(descriptor, 4096)
        if not chunk:
            raise RuntimeError(f"Callgrind daemon exited before readiness: {process.poll()}")
        pending += chunk
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            if line.startswith(b"DNS listening on "):
                host, port = line.rsplit(b":", 1)
                require(host.endswith(b"127.0.0.1"), "daemon did not bind loopback")
                return "127.0.0.1", int(port)


def query_profile(client, listener, peer, profile, expected_peers, first_id):
    """Verify every measured answer and require the cache to remain peer-silent."""
    for index in range(QUERIES):
        name = measured_names(profile, index)
        exchange(client, listener, name, first_id + index)
        if peer_snapshot({"peer": peer}) != expected_peers:
            raise ValueError(f"{profile} sample {index} caused unexpected upstream work")


def process_sample(binary, actor, binary_hash, pair, output):
    """Start one isolated daemon and count its three verified warm profiles."""
    peer = Peer(binary_hash, LOCAL)
    output.mkdir(mode=0o700)
    daemon_cwd = output / "daemon-cwd"
    daemon_cwd.mkdir(mode=0o700)
    profile_file = output / "callgrind.out"
    log_path = output / "valgrind.log"
    command = [
        "taskset", "-c", "3", "valgrind", "--tool=callgrind",
        "--instr-atstart=no", "--cache-sim=no", "--branch-sim=no", "--error-exitcode=97",
        f"--callgrind-out-file={profile_file}",
        str(binary),
        "--admin-listen", LOCAL + ":0", "--dns-listen", LOCAL + ":0",
        "--upstream-udp", f"{LOCAL}:{peer.socket.getsockname()[1]}",
        "--forwarder-cache-entries", "1000",
    ]
    # Valgrind's startup diagnostics are retained in a private per-process log.
    with log_path.open("x") as log:
        daemon = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=log,
                                  text=True, bufsize=1, cwd=daemon_cwd)
        try:
            listener = read_daemon_ready(daemon)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((LOCAL, 0))
                client.settimeout(3)
                expected_peers = warm_cache(client, listener, peer)
                rows = {}
                profiles_in_order = profile_order(pair)
                next_id = 10
                control(["--zero"], daemon.pid)
                control(["--instr=on"], daemon.pid)
                control_stat_instructions = instruction_count(
                    control(["--stat", "-e", EVENT], daemon.pid))
                control(["--instr=off"], daemon.pid)
                control(["--dump=q042-control"], daemon.pid)
                control_profile_file = "callgrind.out.1"
                control_profile_path = output / control_profile_file
                control_instructions = callgrind_total(control_profile_path, "control")
                control_dump_delta = control_instructions - control_stat_instructions
                require(abs(control_dump_delta) <= max(10000, control_instructions // 1000),
                        f"Callgrind control stats and raw profile differ for {actor}")
                for profile in profiles_in_order:
                    # The paired empty profile removes idle control-path work
                    # while preserving the exact same Callgrind process setup.
                    control(["--zero"], daemon.pid)
                    control(["--instr=on"], daemon.pid)
                    query_profile(client, listener, peer, profile, expected_peers, next_id)
                    next_id += QUERIES
                    stat_instructions = instruction_count(
                        control(["--stat", "-e", EVENT], daemon.pid))
                    control(["--instr=off"], daemon.pid)
                    control([f"--dump=q042-{profile}"], daemon.pid)
                    profile_path = Path(f"{profile_file}.{len(rows) + 2}")
                    profiled_instructions = callgrind_total(profile_path, profile)
                    profile_dump_delta = profiled_instructions - stat_instructions
                    require(abs(profile_dump_delta) <= max(10000, profiled_instructions // 1000),
                            f"Callgrind stats and raw profile differ for {actor}/{profile}")
                    instructions = profiled_instructions - control_instructions
                    require(instructions > 0,
                            f"{actor}/{profile} instruction total is not above control overhead")
                    rows[profile] = dict(
                        queries=QUERIES,
                        verified_replies=QUERIES,
                        stat_instructions=stat_instructions,
                        profile_dump_delta=profile_dump_delta,
                        control_instructions=control_instructions,
                        control_stat_instructions=control_stat_instructions,
                        control_dump_delta=control_dump_delta,
                        control_profile_file=control_profile_file,
                        control_profile_sha256=sha256(control_profile_path),
                        profiled_instructions=profiled_instructions,
                        callgrind_profile_file=profile_path.name,
                        callgrind_profile_sha256=sha256(profile_path),
                        daemon_instructions=instructions,
                        instructions_per_reply=round(instructions / QUERIES, 3),
                        peer_before=expected_peers,
                        peer_after=peer_snapshot({"peer": peer}),
                    )
                require(peer_snapshot({"peer": peer}) == expected_peers,
                        "measured cache traffic reached the controlled peer")
            daemon.terminate()
            try:
                daemon.wait(timeout=15)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
                raise ValueError("Callgrind daemon did not stop after SIGTERM")
            require(daemon.returncode == 0,
                    f"Callgrind daemon exited {daemon.returncode}; inspect {log_path}")
            require(profile_file.is_file() and profile_file.stat().st_size > 0,
                    "Callgrind did not retain a profile")
            return rows, dict(valgrind_log_sha256=sha256(log_path)), profiles_in_order
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)
            if daemon.stdout is not None:
                daemon.stdout.close()
            peer.close()


def validate(record, source, output=None):
    """Validate source, tool, schedule, counts and per-profile summaries."""
    allocator.verify_build(source, record["build"])
    require(record.get("schema") == 1 and record.get("case") == "Q042"
            and record.get("target_credit") == 0 and record.get("event") == EVENT
            and record.get("metric") ==
            "Valgrind Callgrind user-space instruction references (Ir) per verified DNS reply"
            and record.get("queries_per_profile") == QUERIES
            and record.get("pairs") == PAIRS and record.get("drivers") == drivers()
            and record.get("profiling_command") == profiling_command(),
            "Callgrind report identity differs")
    require(isinstance(record.get("valgrind"), str) and record["valgrind"].startswith("valgrind-")
            and isinstance(record.get("callgrind_control"), str)
            and record["callgrind_control"].startswith("callgrind_control-"),
            "Callgrind tool identity is missing")
    require(record["callgrind_control"].removeprefix("callgrind_control-") ==
            record["valgrind"].removeprefix("valgrind-"),
            "Valgrind and callgrind_control versions differ")
    host = record.get("host")
    require(isinstance(host, dict) and host.get("os") == "Linux"
            and host.get("architecture") and host.get("cpu_model")
            and host.get("process_affinity") == [2]
            and host.get("daemon_cpu") == 3 and host.get("generator_cpu") == 2,
            "Callgrind environment identity differs")
    try:
        captured_at, finished_at = (datetime.fromisoformat(record[field])
                                    for field in ("captured_at_utc", "finished_at_utc"))
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Callgrind capture timestamp is missing or malformed") from error
    require(captured_at.utcoffset() == timedelta(0) and finished_at.utcoffset() == timedelta(0)
            and finished_at >= captured_at,
            "Callgrind capture timestamps are not ordered UTC values")
    rows = record.get("rows")
    expected = schedule()
    require(isinstance(rows, list) and len(rows) == len(expected),
            "Callgrind row inventory differs")
    for row, key in zip(rows, expected, strict=True):
        require((row.get("pair"), row.get("position"), row.get("actor")) == key,
                "Callgrind run schedule differs")
        require(row.get("binary_sha256") == record["build"]["builds"][row["actor"]]["sha256"],
                "Callgrind executable identity differs")
        field = "valgrind_log_sha256"
        require(isinstance(row.get(field), str) and re.fullmatch(r"[0-9a-f]{64}", row[field]),
                f"Callgrind artifact identity is missing: {field}")
        if output is not None:
            artifact_dir = output / f"pair-{row['pair'] + 1:02d}-{row['actor']}"
            require(sha256(artifact_dir / "valgrind.log") == row["valgrind_log_sha256"],
                    f"Callgrind raw log changed: {row['actor']}/{row['pair']}")
        profiles = row.get("profiles")
        require(isinstance(profiles, dict) and set(profiles) == set(PROFILES),
                "Callgrind profile inventory differs")
        require(row.get("profile_order") == list(profile_order(row["pair"])),
                "Callgrind profile order differs")
        control_identity = None
        for profile in PROFILES:
            sample = profiles[profile]
            this_control = (sample.get("control_instructions"), sample.get("control_stat_instructions"),
                            sample.get("control_dump_delta"), sample.get("control_profile_file"),
                            sample.get("control_profile_sha256"))
            if control_identity is None:
                control_identity = this_control
            require(sample.get("queries") == QUERIES
                    and sample.get("verified_replies") == QUERIES
                    and type(sample.get("stat_instructions")) is int
                    and type(sample.get("profile_dump_delta")) is int
                    and type(sample.get("control_instructions")) is int
                    and type(sample.get("control_stat_instructions")) is int
                    and type(sample.get("control_dump_delta")) is int
                    and type(sample.get("profiled_instructions")) is int
                    and type(sample.get("daemon_instructions")) is int
                    and sample["daemon_instructions"] == sample["profiled_instructions"] - sample["control_instructions"]
                    and sample["stat_instructions"] > 0
                    and sample["control_stat_instructions"] > 0
                    and sample["profiled_instructions"] > sample["control_instructions"]
                    and sample["profile_dump_delta"] == sample["profiled_instructions"] - sample["stat_instructions"]
                    and sample["control_dump_delta"] == sample["control_instructions"] - sample["control_stat_instructions"]
                    and this_control == control_identity
                    and sample["control_profile_file"] == "callgrind.out.1"
                    and sample.get("callgrind_profile_file") ==
                    f"callgrind.out.{row['profile_order'].index(profile) + 2}"
                    and isinstance(sample.get("callgrind_profile_sha256"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", sample["callgrind_profile_sha256"])
                    and isinstance(sample.get("control_profile_sha256"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", sample["control_profile_sha256"])
                    and abs(sample["profile_dump_delta"]) <= max(10000, sample["profiled_instructions"] // 1000)
                    and abs(sample["control_dump_delta"]) <= max(10000, sample["control_instructions"] // 1000)
                    and sample["daemon_instructions"] > 0
                    and sample.get("instructions_per_reply") == round(
                        sample["daemon_instructions"] / QUERIES, 3)
                    and sample.get("peer_before") == {"peer": {POSITIVE: 1, NEGATIVE: 1}}
                    and sample.get("peer_after") == sample["peer_before"],
                    f"Callgrind sample is incomplete or invalid: {row['actor']}/{profile}")
            if output is not None:
                artifact_dir = output / f"pair-{row['pair'] + 1:02d}-{row['actor']}"
                artifact = artifact_dir / sample["callgrind_profile_file"]
                control_artifact = artifact_dir / sample["control_profile_file"]
                require(sha256(control_artifact) == sample["control_profile_sha256"]
                        and callgrind_total(control_artifact, "control") == sample["control_instructions"]
                        and sha256(artifact) == sample["callgrind_profile_sha256"]
                        and callgrind_total(artifact, profile) == sample["profiled_instructions"],
                        f"Callgrind raw profile changed: {row['actor']}/{profile}")
    return summarize(rows)


def summarize(rows):
    """Report medians and paired instruction ratios without target claims."""
    groups = {profile: {actor: [] for actor in allocator.ACTORS} for profile in PROFILES}
    by_pair = {profile: {} for profile in PROFILES}
    for row in rows:
        for profile in PROFILES:
            sample = row["profiles"][profile]
            groups[profile][row["actor"]].append(sample["instructions_per_reply"])
            by_pair[profile].setdefault(row["pair"], {})[row["actor"]] = sample["instructions_per_reply"]
    result = {}
    for profile, actors in groups.items():
        ratios = {
            actor: [by_pair[profile][pair][actor] / by_pair[profile][pair]["stock"]
                    for pair in range(PAIRS)]
            for actor in allocator.ACTORS
        }
        result[profile] = {
            "instructions_per_reply": {
                actor: dict(min=round(min(values), 3), median=round(median(values), 3),
                            max=round(max(values), 3), pairs=len(values))
                for actor, values in actors.items()
            },
            "paired_ratio_vs_stock": {
                actor: dict(min=round(min(values), 5), median=round(median(values), 5),
                            max=round(max(values), 5), pairs=len(values))
                for actor, values in ratios.items()
            },
        }
    return result


def capture(source, output):
    """Run the serial Callgrind schedule and write its reproducible report."""
    allocator.trial.require_loopback()
    require(os.sched_getaffinity(0) == {2, 3}, "expected CPUs 2 and 3")
    require(not any(key.startswith(("MIMALLOC_", "MALLOC_", "GLIBC_TUNABLES", "LD_PRELOAD",
                                   "VALGRIND_OPTS", "CALLGRIND_", "Q042_"))
                    for key in os.environ), "unexpected allocator or driver setting")
    os.sched_setaffinity(0, {2})
    require_private_output(output)
    require(shutil.which("valgrind") and shutil.which("callgrind_control"),
            "Valgrind Callgrind is required for this optional diagnostic")
    build = json.loads((source / "builds.json").read_bytes())
    allocator.verify_build(source, build)
    output.mkdir(mode=0o700)
    record = dict(
        schema=1,
        case="Q042",
        target_credit=0,
        event=EVENT,
        metric="Valgrind Callgrind user-space instruction references (Ir) per verified DNS reply",
        queries_per_profile=QUERIES,
        pairs=PAIRS,
        captured_at_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        build=build,
        drivers=drivers(),
        profiling_command=profiling_command(),
        valgrind=subprocess.check_output(["valgrind", "--version"], text=True).strip(),
        callgrind_control=subprocess.check_output(["callgrind_control", "--version"], text=True).strip(),
        host=dict(allocator.trial.record_environment.host_environment(),
                  daemon_cpu=3, generator_cpu=2,
                  libc=os.confstr("CS_GNU_LIBC_VERSION"),
                  transparent_hugepage=allocator.policy()),
        rows=[],
    )
    require(record["valgrind"].startswith("valgrind-"), "unexpected Valgrind version")
    require(record["callgrind_control"].removeprefix("callgrind_control-") ==
            record["valgrind"].removeprefix("valgrind-"),
            "Valgrind and callgrind_control versions differ")
    start_record = {key: value for key, value in record.items() if key != "rows"}
    (output / "start.json").write_text(json.dumps(start_record, indent=2) + "\n")
    with (output / "runs.jsonl").open("x") as samples_file:
        for pair, position, actor in schedule():
            binary = source / actor
            run_dir = output / f"pair-{pair + 1:02d}-{actor}"
            samples, artifacts, profiles_in_order = process_sample(
                binary, actor, build["builds"][actor]["sha256"], pair, run_dir)
            row = dict(pair=pair, position=position, actor=actor,
                       binary_sha256=build["builds"][actor]["sha256"],
                       **artifacts, profile_order=list(profiles_in_order), profiles=samples)
            record["rows"].append(row)
            samples_file.write(json.dumps(row, sort_keys=True) + "\n")
            samples_file.flush()
            os.fsync(samples_file.fileno())
            print(f"Finished Callgrind pair {pair + 1}, build {actor}", flush=True)
    record["finished_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    summary = validate(record, source, output)
    (output / "capture.json").write_text(json.dumps(record, indent=2) + "\n")
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="directory containing builds.json and all six daemon binaries")
    parser.add_argument("output", type=Path, help="private output directory for the raw instruction counters")
    parser.add_argument("--check", action="store_true", help="revalidate an existing capture without profiling")
    args = parser.parse_args()
    source = args.source.resolve()
    output = args.output.resolve()
    if args.check:
        record = json.loads((output / "capture.json").read_bytes())
        summary = validate(record, source, output)
        start = json.loads((output / "start.json").read_bytes())
        expected_start = {key: value for key, value in record.items()
                          if key not in ("rows", "finished_at_utc")}
        require(start == expected_start, "Callgrind start identity differs from final capture")
        runs = [json.loads(line) for line in (output / "runs.jsonl").read_text().splitlines()]
        require(runs == record["rows"], "retained Callgrind samples differ from final capture")
        require(summary == json.loads((output / "summary.json").read_bytes()),
                "Callgrind summary does not match the retained capture")
        print(json.dumps(summary, indent=2))
    else:
        capture(source, output)


if __name__ == "__main__":
    main()
