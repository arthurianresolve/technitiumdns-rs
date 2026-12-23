"""GDB-only observer for one pinned helper; write normalized instruction events."""

import gdb
import hashlib
import json
import os
from pathlib import Path


config = json.loads(Path(os.environ['TDNS_ECS_PATTERN_CONFIG']).read_bytes())
target = Path(os.environ['TDNS_ECS_PATTERN_TRACE'])
script_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
if config['observer_sha256'] != script_sha:
    raise ValueError('hardware observer script differs from the capture identity')
for command in ('set pagination off', 'set confirm off', 'set debuginfod enabled off', 'set auto-load off',
                'set disable-randomization off', 'set startup-with-shell off', 'set print thread-events off',
                'handle SIGTERM nostop noprint pass', 'set language c'):
    gdb.execute(command)
gdb.execute('starti', to_string=True)
inferior = gdb.selected_inferior()
architecture = inferior.architecture().name()
if architecture != 'i386:x86-64':
    raise ValueError('hardware observer requires the pinned x86-64 architecture')
address = int(gdb.parse_and_eval("(void *)&'" + config['symbol'] + "'"))
Path(os.environ['TDNS_ECS_PATTERN_PID']).write_text(str(inferior.pid))
trace = dict(schema='technitiumdns-rs.s03-ecs-hardware-trace.v1', symbol=config['symbol'],
             code_sha256=config['code_sha256'], observer_sha256=script_sha, architecture=architecture,
             points=config['points'], breakpoint_kind='hardware', exit=None, code_checks=0, events=[])
threads, active = {}, {}
next_invocation = 0


def code_check():
    data = inferior.read_memory(address, config['size']).tobytes()
    if hashlib.sha256(data).hexdigest() != config['code_sha256']:
        raise ValueError('hardware observer target helper code bytes changed')
    trace['code_checks'] += 1


def register(name):
    return int(gdb.selected_frame().read_register(name)) & ((1 << 64) - 1)


def word(pointer):
    return int.from_bytes(inferior.read_memory(pointer, 8).tobytes(), 'little')


class Probe(gdb.Breakpoint):
    def __init__(self, label, offset):
        super().__init__('*' + str(address + offset), type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
        if self.type != gdb.BP_HARDWARE_BREAKPOINT:
            raise ValueError('hardware observer probe is not a hardware breakpoint')
        self.label, self.offset = label, offset

    def stop(self):
        global next_invocation
        thread = threads.setdefault(gdb.selected_thread().global_num, len(threads))
        if self.label == 'entry':
            if thread in active:
                raise ValueError('hardware observer helper recursed')
            next_invocation += 1
            active[thread] = dict(invocation=next_invocation)
            code_check()
        if thread not in active:
            raise ValueError('hardware observer event has no active invocation')
        current = active[thread]
        offset = int(gdb.selected_frame().pc()) - address
        if offset != self.offset:
            raise ValueError('hardware observer stopped at a different instruction')
        event = dict(kind=self.label, thread=thread, invocation=current['invocation'], offset=offset)
        if self.label == 'length':
            length = register('rax')
            if 'length' in current or length > 16384:
                raise ValueError('hardware observer length is repeated or out of bounds')
            current['length'] = length
            tag = word(word(register('r14'))) if length else None
            event.update(length=length, first_tag=None if tag is None else f'0x{tag:016x}')
        elif self.label == 'variant':
            if current.get('length') != 1 or current.get('variant'):
                raise ValueError('hardware observer variant is repeated or precedes length admission')
            current['variant'] = True
            event.update(tag=f"0x{word(register('rax')):016x}", constant=f"0x{register('rcx'):016x}")
        elif self.label == 'return':
            if 'length' not in current or bool(current.get('variant')) != (current['length'] == 1):
                raise ValueError('hardware observer return has an incomplete pattern trace')
            code_check()
            del active[thread]
        trace['events'].append(event)
        return False


def exited(event):
    trace['exit'] = getattr(event, 'exit_code', None)


code_check()
probes = [Probe(label, offset) for label, offset in config['points'].items()]
gdb.events.exited.connect(exited)
gdb.execute('continue')
if active or trace['exit'] != 0:
    raise ValueError('hardware observer did not observe all helper returns and a normal process exit')
target.write_text(json.dumps(trace, separators=(',', ':')) + '\n')
