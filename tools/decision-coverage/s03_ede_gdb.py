"""GDB-only hardware observer for the two inlined EDE predicate copies."""

import gdb
import hashlib
import json
import os
from pathlib import Path

config = json.loads(Path(os.environ['TDNS_EDE_CONFIG']).read_bytes())
target = Path(os.environ['TDNS_EDE_TRACE'])
script_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
if config['observer_sha256'] != script_sha:
    raise ValueError('EDE observer source differs')
for command in ('set pagination off', 'set confirm off', 'set debuginfod enabled off', 'set auto-load off',
                'set disable-randomization off', 'set startup-with-shell off', 'set print thread-events off',
                'handle SIGTERM nostop noprint pass', 'set language c'):
    gdb.execute(command)
gdb.execute('starti', to_string=True)
inferior = gdb.selected_inferior()
if inferior.architecture().name() != 'i386:x86-64':
    raise ValueError('EDE observer requires the pinned architecture')
address = int(gdb.parse_and_eval("(void *)&'" + config['symbol'] + "'"))
Path(os.environ['TDNS_EDE_PID']).write_text(str(inferior.pid))
trace = dict(schema='technitiumdns-rs.s03-ede-hardware-trace.v1', symbol=config['symbol'],
             code_sha256=config['code_sha256'], observer_sha256=script_sha, points=config['points'],
             breakpoint_kind='hardware', code_checks=0, exit=None, events=[])
threads, active = {}, {}
next_invocation = 0


def register(name):
    return int(gdb.selected_frame().read_register(name)) & ((1 << 64) - 1)


def word(pointer):
    return int.from_bytes(inferior.read_memory(pointer, 8).tobytes(), 'little')


def option(pointer):
    data = inferior.read_memory(pointer, 40).tobytes()
    key_tag, key_code = int.from_bytes(data[:2], 'little'), int.from_bytes(data[2:4], 'little')
    capacity = int.from_bytes(data[8:16], 'little')
    unknown = capacity < 1 << 63
    result = dict(key_tag=key_tag, key_code=key_code, unknown=unknown,
                  capacity=f'0x{capacity:016x}', option_code=None, payload=None)
    if unknown:
        size = int.from_bytes(data[24:32], 'little')
        if not size <= capacity <= 64:
            raise ValueError('EDE observer payload is outside the synthetic bound')
        payload_pointer = int.from_bytes(data[16:24], 'little')
        payload = inferior.read_memory(payload_pointer, size).tobytes() if size else b''
        result.update(option_code=int.from_bytes(data[32:34], 'little'), payload=payload.hex())
    return result


def vector(pointer):
    count, data = word(pointer + 16), word(pointer + 8)
    if not count <= word(pointer) <= 8:
        raise ValueError('EDE observer vector is outside the synthetic bound')
    return [option(data + 40 * index) for index in range(count)]


def code_check():
    data = inferior.read_memory(address, config['size']).tobytes()
    if hashlib.sha256(data).hexdigest() != config['code_sha256']:
        raise ValueError('EDE observer target code bytes changed')
    trace['code_checks'] += 1


class Probe(gdb.Breakpoint):
    def __init__(self, kind, offset):
        super().__init__('*' + str(address + offset), type=gdb.BP_HARDWARE_BREAKPOINT, internal=True)
        if self.type != gdb.BP_HARDWARE_BREAKPOINT:
            raise ValueError('EDE observer probe is not hardware')
        self.kind, self.offset = kind, offset

    def stop(self):
        global next_invocation
        thread = threads.setdefault(gdb.selected_thread().global_num, len(threads))
        if self.kind == 'entry':
            if thread in active:
                raise ValueError('EDE observer retain invocation nested')
            next_invocation += 1
            active[thread] = dict(invocation=next_invocation, vector=register('rdi'), next_index=0)
            code_check()
        if thread not in active:
            raise ValueError('EDE observer event has no active invocation')
        current = active[thread]
        if int(gdb.selected_frame().pc()) - address != self.offset:
            raise ValueError('EDE observer instruction differs')
        event = dict(kind=self.kind, offset=self.offset, thread=thread, invocation=current['invocation'])
        if self.kind == 'entry':
            event['options'] = vector(current['vector'])
        elif self.kind in ('prefix', 'compact'):
            pointer = register('r15') - (40 if self.kind == 'prefix' else 0)
            event.update(input_index=current['next_index'], option=option(pointer))
            current['next_index'] += 1
        else:
            event['options'] = vector(current['vector'])
            code_check()
            del active[thread]
        trace['events'].append(event)
        return False


def exited(event):
    trace['exit'] = getattr(event, 'exit_code', None)


code_check()
probes = [Probe(kind, offset) for kind, offset in config['points'].items()]
gdb.events.exited.connect(exited)
gdb.execute('continue')
if active or trace['exit'] != 0:
    raise ValueError('EDE observer incomplete invocation or abnormal exit')
target.write_text(json.dumps(trace, separators=(',', ':')) + '\n')
