#!/usr/bin/env python3
"""TDP/1905 autoconfig 发现帧 构造器 + 探测
帧头 16B（从固件 0xdfd8c 接收路径逆向还原，并经实弹验证）:
  [0]  version   u8  = 1（必须，否则丢弃）
  [1]  reserved  u8  = 0（必须，否则丢弃）
  [2]  type      u16 BE   （本机仅处理 type=2）
  [4]  length    u16 BE  (payload 长度, 总长 = length+16, 必须 <= 0x400)
  [6]  flags     u8    bit0 必须=1 才处理; 响应 flags = 0x22 | (req & 0xee)
  [7]  reserved  u8
  [8]  serial    u32 (原样回显)
  [12] checksum  u32 BE: 把 [12:16] 换成魔数 5a 6b 7c 8d 后,
                 对整个包按 4B 大端字累加求和, 和值大端写入 [12:16]
"""
import socket, struct, sys, time

MAGIC = 0x5A6B7C8D

def tdp_checksum(pkt: bytes) -> int:
    """pkt: 完整包, checksum 字段已置为魔数大端 5a 6b 7c 8d"""
    total = len(pkt)
    s = 0
    for i in range(0, total - (total % 4), 4):
        s = (s + int.from_bytes(pkt[i:i+4], 'big')) & 0xFFFFFFFF
    return s

def build_frame(typ: int, payload: bytes = b'', flags: int = 0x21,
                serial: int = 1, r6: int = 0) -> bytes:
    length = len(payload)
    assert length + 16 <= 0x400, 'packet too big'
    hdr = struct.pack('>BBHHBBI', 1, 0, typ, length, flags, r6, serial)
    pkt = hdr + struct.pack('>I', MAGIC) + payload
    ck = tdp_checksum(pkt)
    return pkt[:12] + struct.pack('>I', ck) + pkt[16:]

def parse_tlv(payload: bytes):
    """解析通告响应的 TLV 链（0xFF 结束）"""
    out, i = [], 0
    while i + 2 <= len(payload):
        t, ln = payload[i], payload[i+1]
        if t == 0xFF:
            out.append(('END', b'')); break
        out.append((t, payload[i+2:i+2+ln])); i += 2 + ln
    return out

def probe(dst='192.168.0.1', port=20002, timeout=3):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(('', port))
    except OSError:
        sock.bind(('', 0))
    sock.settimeout(timeout)
    for name, pkt in [
        ('type2 flags=0x21 len=0', build_frame(2, b'', 0x21, 0x00000001)),
        ('type2 flags=0x01 len=0', build_frame(2, b'', 0x01, 0x00000002)),
        ('type2 flags=0x21 ser=0', build_frame(2, b'', 0x21, 0x00000000)),
    ]:
        print(f'--- {name} ({len(pkt)}B) ---')
        print('tx:', pkt.hex())
        try:
            sock.sendto(pkt, (dst, port))
        except Exception as e:
            print('send error:', e); continue
        got_reply = False
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                break
            print(f'  rx from {addr}: {data.hex()}')
            try:
                v, r1, typ, ln, fl, rr6, ser = struct.unpack('>BBHHBBI', data[:12])
                print(f'  parsed: ver={v} b1={r1} type=0x{typ:x} len={ln} '
                      f'flags=0x{fl:02x} serial=0x{ser:08x}')
                for t, val in parse_tlv(data[16:16+ln]):
                    print(f'  TLV {t}: {val.hex() if not all(32 <= c < 127 for c in val) else val.decode()}')
            except Exception as e:
                print('  parse error:', e)
            got_reply = True
        if not got_reply:
            print('  (无响应)')

if __name__ == '__main__':
    dst = sys.argv[1] if len(sys.argv) > 1 else '192.168.0.1'
    probe(dst)
