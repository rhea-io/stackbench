# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
import struct, sys
from collections import Counter, defaultdict
from pathlib import Path
raw, blocks, books, i, failed = Path(sys.argv[1]).read_bytes(), defaultdict(bytearray), {}, 0, False
while i + 8 <= len(raw):
    tag, n = struct.unpack_from('<c3xI', raw, i)
    k, data, i = tag.decode(), raw[i+8:i+8+n], i + 8 + n
    if k == 'W' and n != 16: sys.exit('incomplete W block')
    if k in 'AB':
        path, text = data.split(b'\0', 1)
        books[k, path.decode()] = text.decode().splitlines()
    else:
        blocks[k].extend(data)
if i != len(raw) or not i or k != 'C' or len(blocks['C']) != 32 + 376 + 256*256 or len(blocks['M']) != 13*8:
    sys.exit('incomplete recording')
def check(name, a, b, ok=None):
    global failed
    failed |= (a != b if ok is None else not ok)
    print(name, a, b, f'{a-b:+d}')
def ahead(name, a, b):
    check(name, a, b, 0 <= (a-b)*1000 <= b)
tid, cpu = struct.unpack_from('<II', c := blocks['C'])
head, lost, running, tail = struct.unpack_from('<QQ160xI68xQ', c, 32)
f, dropped, merged, unstamped, read = struct.unpack_from('<QQ40xQ8xQ48xQ', c, 408 + 256*cpu)
_, _, requests, *counts, clocks, pairs, misses, stops = struct.unpack('<13Q', blocks['M'])
last = int(tid != running)
for k, made, emptied, size in zip('SRXFTKPW', counts[:3]+[f,head+last,clocks,pairs,stops], counts[3:]+[read,tail+last,clocks,pairs,stops], (8,8,64,8,24,24,48,16)):
    check(f'{k} emptied={emptied}', made, len(blocks[k])//size, made == emptied and emptied*size == len(blocks[k]))
for name, n in zip(('lost','unstamped','recursion_misses','merged'), (lost+dropped,unstamped,misses,merged)):
    check(name, n, 0)
opened = defaultdict(list)
keys, slots = defaultdict(list), {}
for i, (what, _, _, at, _, addresses, server, version) in enumerate(struct.iter_unpack('<8Q', blocks['X'])):
    if what & 0xffffffff == 5:
        if version != 5: sys.exit('expected Linux recording version 5')
        opened[at].append((what >> 32 & 65535, i))
        keys[addresses, what >> 48 | server << 16].append(i)
connections, ends, served, handshakes = {}, {}, Counter(), 0
for i, (s,) in enumerate(struct.iter_unpack('<Q', blocks['S'])):
    for fd, connection in opened.get(i, ()):
        connections[fd], ends[fd] = connection, 0
    fd = s >> 32 & 16383
    handshakes += ends[fd] == 0
    ends[fd] += (delta := ((s >> 48) - ends[fd]) & 65535)
    served[connections[fd]] += delta
ahead('requests', counts[0]-handshakes, requests)
words, seq, received, prev, backwards = iter(memoryview(blocks['F']).cast('Q')), {}, Counter(), None, 0
for w in words:
    if w == 65535 << 32:
        info, addresses = next(words), next(words)
        slots[info >> 32] = keys[addresses, info & 0xffffffff].pop(0)
        continue
    backwards += prev is not None and not 0 < ((w-prev) & 0xffffffff) < 1 << 31
    prev, slot, n = w, w >> 32 & 65535, w >> 48
    if slot == 65535:
        info, end = next(words), next(words) & 0xffffffff
        slot = info >> 32 & 65535
        n = n if slot not in seq or info & (1 << 48) else 0
    else:
        n = (n-seq[slot]) & 65535
        end = seq[slot] + n
    received[slots[slot]] += n
    seq[slot] = end
for connection in served.keys() | received.keys():
    ahead(f'octets {connection}', received[connection], served[connection])
check('backwards', backwards, 0)
check('pair_ns', width := max((b-a for a,_,b,*_ in struct.iter_unpack('<6Q', blocks['P'])), default=0), 10000, width <= 10000)
def total(k, name):
    header, *rows = books[k, '/proc/'+name]
    col = header.split().index(f'CPU{cpu}') + 1
    return sum(int(r[col]) for r in map(str.split, rows) if r[0][:-1] not in 'RES NMI TLB PMI MCE MCP RTR ERR MIS'.split())
t = [kind for _,_,kind,_ in struct.iter_unpack('<QQII', blocks['T'])]
for name, n in [('interrupts', sum(k & 255 == 1 for k in t)),
                ('softirqs', sum(((k >> 8) & 1023).bit_count() + (k >> 25) for k in t))]:
    count = total('B', name) - total('A', name)
    check(name, n, count, 0 <= (count-n)*1000 <= count)
sys.exit(int(failed))
