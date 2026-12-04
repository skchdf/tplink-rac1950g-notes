#!/usr/bin/env python3
"""TMP 客户端（TCP 20002 / TLS）—— TP-Link TMP 协议
流程: TLS -> 4B assoc req -> 4B assoc accept -> 4B assoc resp -> 16B 内层帧(HELLO/DATA/BYE)

注意: 设备使用 512 位 RSA 自签证书（CN=SDMP），Python ssl 握不过，
因此经 `openssl s_client` 子进程做传输层。

16B 内层帧头:
  [0] ver=1  [1] res=0  [2] opcode  [3] res
  [4:6]  datalen (u16 BE)
  [6]    flags   (必须 0)
  [7]    errcode
  [8:12] sn (u32 BE)
  [12:16] checksum: [12:16] 置魔数 5a6b7c8d 后按 4B 大端字累加求和
"""
import subprocess, struct, binascii, time, select, os

CRC_DEFAULT = 0x5a6b7c8d

def sum_cksum(data):
    s = 0
    for i in range(0, len(data) - (len(data) % 4), 4):
        s = (s + int.from_bytes(data[i:i+4], 'big')) & 0xFFFFFFFF
    return s

def crc_cksum(data):
    return binascii.crc32(data) & 0xFFFFFFFF

def inner_pkt(opcode, payload=b'', sn=0, flags=0, errcode=0, mode='sum'):
    hdr = bytearray(struct.pack('>BBBbHBB', 1, 0, opcode, 0, len(payload), flags, errcode))
    hdr += struct.pack('>I', sn) + struct.pack('>I', CRC_DEFAULT)
    pkt = bytes(hdr) + payload
    ck = (sum_cksum if mode == 'sum' else crc_cksum)(pkt)
    return pkt[:12] + struct.pack('>I', ck) + pkt[16:]

class TLSChan:
    """openssl s_client 子进程传输层（绕过 512R 证书限制）"""
    def __init__(self, host='192.168.0.1', port=20002):
        self.p = subprocess.Popen(
            ['openssl', 's_client', '-connect', f'{host}:{port}', '-tls1_2',
             '-legacy_renegotiation', '-quiet', '-verify_quiet', '-ign_eof'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        time.sleep(1.8)
        self.dead = False

    def send(self, b):
        if self.dead: raise ConnectionError('dead')
        try:
            self.p.stdin.write(b); self.p.stdin.flush()
        except BrokenPipeError:
            self.dead = True
            raise

    def recv(self, want=1, t=4.0):
        out = b''
        t0 = time.time()
        while time.time() - t0 < t and len(out) < want:
            r, _, _ = select.select([self.p.stdout], [], [], 0.2)
            if r:
                try:
                    c = os.read(self.p.stdout.fileno(), 4096)
                except OSError:
                    self.dead = True; break
                if not c:
                    self.dead = True; break
                out += c
        return out

    def close(self):
        try: self.p.kill()
        except: pass

class TMP:
    def __init__(self, host='192.168.0.1', mode='sum'):
        self.ch = TLSChan(host)
        self.mode = mode
        self.sn = 0

    def assoc(self):
        """ASSOC 握手: 00000100 -> 01000200 -> 回发 01000200（进入数据状态）"""
        self.ch.send(bytes.fromhex('00000100'))
        r = self.ch.recv(want=4, t=5.0)
        if r[:4] != bytes.fromhex('01000200'):
            raise RuntimeError(f'assoc req 失败: {r.hex()}')
        self.ch.send(bytes.fromhex('01000200'))
        return r

    def hello(self):
        self.sn += 1
        self.ch.send(inner_pkt(0x04, sn=self.sn, mode=self.mode))
        return self.ch.recv(want=4, t=4.0)

    def data(self, opcode, payload=b'', t=6.0):
        """DATA 包。注: 在部分固件上服务器会直接断开连接（业务层死代码），属正常现象"""
        self.sn += 1
        self.ch.send(inner_pkt(opcode, payload, sn=self.sn, mode=self.mode))
        return self.ch.recv(want=4, t=t)

    def bye(self):
        self.sn += 1
        self.ch.send(inner_pkt(0x06, sn=self.sn, mode=self.mode))
        return self.ch.recv(want=4, t=2.0)

    def close(self): self.ch.close()

if __name__ == '__main__':
    import sys
    host = sys.argv[1] if len(sys.argv) > 1 else '192.168.0.1'
    for mode in ('sum', 'crc'):
        print(f'===== checksum mode: {mode} =====')
        try:
            t = TMP(host=host, mode=mode)
            print('assoc ->', t.assoc().hex())
            print('hello ->', t.hello().hex())
            t.close()
        except Exception as e:
            print('EXC', repr(e))
        time.sleep(3)
