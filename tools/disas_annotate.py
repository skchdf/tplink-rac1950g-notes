#!/usr/bin/env python3
"""VxWorks/ARM32 镜像反汇编辅助: rizin 反汇编 + 字面量池字符串自动注释。

用法: python3 disas_annotate.py <firmware_image> <start_hex> [count]
示例: python3 disas_annotate.py main_dec.bin 0x3b885c 90

VxWorks 镜像基址通常为 0x40200000（运行时地址 - 基址 = 文件偏移）。
池条目指向 0x40200000-0x40700000 时自动标注指向的字符串或代码地址。
"""
import struct, subprocess, sys, re

def str_at(data, f, maxlen=70):
    if not (0 <= f < len(data)): return None
    s = data[f:f+maxlen].split(b'\x00')[0]
    try:
        t = s.decode()
    except UnicodeDecodeError:
        return None
    if len(t) >= 3 and all(0x20 <= ord(c) < 0x7f or c in '\r\n\t' for c in t):
        return t
    return None

def annotate(data, base, addr_str):
    m = re.match(r'0x([0-9a-f]+)', addr_str)
    if not m: return None
    off = int(m.group(1), 16)
    if off % 4 or off + 4 > len(data): return None
    v = struct.unpack('<I', data[off:off+4])[0]
    if base <= v < base + 0x500000:
        f = v - base
        s = str_at(data, f)
        if s: return f'  ; STR {s!r}'
        if v < base + 0xc0000: return f'  ; CODE {hex(f)}'
        return f'  ; data@{hex(f)}'
    return None

def main():
    img, start, count = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3]) if len(sys.argv) > 3 else 100
    base = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x40200000
    data = open(img, 'rb').read()
    out = subprocess.run(['rizin', '-q', '-a', 'arm', '-b', '32',
                          '-e', 'asm.bytes=false', '-e', 'asm.comments=false',
                          '-e', 'asm.xrefs=false',
                          '-c', f's 0x{start:x}; pd {count}', img],
                         capture_output=True, text=True).stdout
    out = re.sub(r'\x1b\[[0-9;]*m', '', out)
    for line in out.splitlines():
        m = re.search(r'\[0x([0-9a-f]+)\]', line)
        ann = annotate(data, base, m.group(1)) if m else None
        print(line + (ann or ''))

if __name__ == '__main__':
    main()
