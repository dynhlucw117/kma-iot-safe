# scripts/guest/telnet-client.py — client telnet tối thiểu, chạy TRONG container EMUX
# (scripts/guest.sh truyền nội dung file này qua `python3 -c`). Không chạy trên WSL2
# hay trong guest. Chỉ dùng thư viện chuẩn, tương thích Python >= 3.6.
#
#   python3 -c "$(cat telnet-client.py)" <host> <port> <user> '<lệnh guest>'
#
# Thay `ssh host '<lệnh>'`: stdin của client (đọc hết, nhị phân) thành stdin của lệnh,
# stdout của lệnh -> stdout, stderr -> stderr (gửi về sau khi lệnh kết thúc), exit code
# của lệnh -> exit code. Lỗi kênh (không kết nối/đăng nhập được) -> exit 255 như ssh.
#
# Telnet đi qua PTY nên không trong suốt nhị phân. Cách làm:
#   1. đăng nhập (telnetd không mật khẩu: shell ngay, hoặc login: <user> không mật khẩu),
#      `stty -echo -opost`, PS1/PS2 rỗng, thư mục tạm $T;
#   2. stdin -> $T/in, gửi qua tty canonical (dòng ngắn, kết thúc bằng Ctrl-D đầu dòng):
#      - guest có `base64`: dòng base64 76 ký tự vào `base64 -d`;
#      - không có (BusyBox tối giản): mỗi dòng là `printf '<ký tự an toàn | \NNN octal>'`
#        (≤ ~1 KB, xa giới hạn dòng canonical 4095 byte), `cat` vào file rồi `sh` chạy;
#   3. chạy `{ lệnh; } < $T/in 2> $T/err | cat` (stdout là pipe như ssh, không phải tty);
#      với --b64out stdout được mã hóa trong guest: `base64`, không có thì `od` hex, không
#      nữa thì thô (chỉ khi `stty -opost` thành công; client đã gỡ IAC 0xFF nhân đôi);
#   4. output nằm giữa các marker __KIS_<loại>_<nonce>; lệnh in marker tách làm hai đối
#      số printf nên phần echo của dòng lệnh (nếu tắt echo thất bại) không khớp marker.
import base64
import binascii
import os
import re
import select
import socket
import sys
import time

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3


class ChannelError(Exception):
    pass


# Byte giữ nguyên trong chuỗi printf: không phải ký tự điều khiển tty, không phải ' \ %,
# không phải `-` (format mở đầu bằng `-` bị printf của dash/bash hiểu là option)
_SAFE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ._/:=,+#@")
_ENC = [bytes([b]) if b in _SAFE else ("\\%03o" % b).encode() for b in range(256)]


def printf_lines(data, max_line=1024):
    """data -> script shell `printf '...'` tái tạo đúng từng byte (kể cả NUL); set -e để
    một dòng lỗi làm cả script lỗi (rc khác 0) thay vì im lặng mất dữ liệu."""
    out, cur, n = [b"set -e\n"], [], 0
    for b in data:
        e = _ENC[b]
        if n + len(e) > max_line:
            out.append(b"printf '" + b"".join(cur) + b"'\n")
            cur, n = [], 0
        cur.append(e)
        n += len(e)
    if cur:
        out.append(b"printf '" + b"".join(cur) + b"'\n")
    return b"".join(out)


class Telnet:
    def __init__(self, host, port, timeout):
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as e:
            raise ChannelError("không kết nối được %s:%s (%s)" % (host, port, e))
        self.sock.setblocking(False)
        self.buf = bytearray()   # dữ liệu đã bỏ lệnh telnet, chưa tiêu thụ
        self.state = 0           # 0 data, 1 sau IAC, 2 chờ option, 3 trong SB, 4 IAC trong SB
        self.cmd = 0
        self.eof = False

    def _reply(self, cmd, opt):
        if cmd == DO:
            ans = WONT                                      # client không bật option nào
        elif cmd == WILL:
            ans = DO if opt in (OPT_ECHO, OPT_SGA) else DONT
        else:
            return                                          # WONT/DONT: không cần đáp
        self.send(bytes([IAC, ans, opt]))

    def _feed(self, data):
        out = self.buf
        for b in data:
            st = self.state
            if st == 0:
                if b == IAC:
                    self.state = 1
                else:
                    out.append(b)
            elif st == 1:
                if b == IAC:
                    out.append(IAC)
                    self.state = 0
                elif b in (DO, DONT, WILL, WONT):
                    self.cmd, self.state = b, 2
                elif b == SB:
                    self.state = 3
                else:
                    self.state = 0
            elif st == 2:
                self._reply(self.cmd, b)
                self.state = 0
            elif st == 3:
                if b == IAC:
                    self.state = 4
            else:  # st == 4
                self.state = 0 if b == SE else 3

    def pump(self, timeout):
        """Đọc thêm dữ liệu trong tối đa `timeout` giây. Trả False nếu không có gì mới."""
        if self.eof:
            return False
        r, _, _ = select.select([self.sock], [], [], max(0.0, timeout))
        if not r:
            return False
        try:
            data = self.sock.recv(65536)
        except BlockingIOError:
            return False
        except OSError as e:
            raise ChannelError("lỗi đọc socket: %s" % e)
        if not data:
            self.eof = True
            return False
        self._feed(data)
        return True

    def send(self, data):
        view = memoryview(data)
        while view:
            _, w, _ = select.select([], [self.sock], [], 30)
            if not w:
                raise ChannelError("hết thời gian ghi socket")
            try:
                n = self.sock.send(view)
            except BlockingIOError:
                continue
            except OSError as e:
                raise ChannelError("lỗi ghi socket: %s" % e)
            view = view[n:]
            # đọc xen kẽ để telnetd không nghẽn vì chiều ngược lại đầy
            while self.pump(0):
                pass

    def wait_for(self, marker, timeout, what):
        """Chờ `marker`; trả dữ liệu trước nó, bỏ khỏi buffer cả marker."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            i = self.buf.find(marker)
            if i >= 0:
                before = bytes(self.buf[:i])
                del self.buf[:i + len(marker)]
                return before
            if self.eof:
                raise ChannelError("guest đóng kết nối khi chờ %s" % what)
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0:
                raise ChannelError("hết thời gian chờ %s" % what)
            self.pump(1.0 if left is None else min(left, 1.0))

    def read_line(self, timeout, what):
        return self.wait_for(b"\n", timeout, what).strip()

    def stream_until(self, marker, sink):
        """Chuyển dữ liệu ra `sink` tới khi gặp `marker` (giữ lại đuôi có thể là đầu marker)."""
        keep = len(marker) - 1
        while True:
            i = self.buf.find(marker)
            if i >= 0:
                sink(bytes(self.buf[:i]))
                del self.buf[:i + len(marker)]
                return
            if len(self.buf) > keep:
                n = len(self.buf) - keep
                sink(bytes(self.buf[:n]))
                del self.buf[:n]
            if self.eof:
                raise ChannelError("guest đóng kết nối khi lệnh đang chạy")
            self.pump(1.0)


def login(t, user):
    """Đợi shell sẵn sàng; trả lời login:/Password: nếu telnetd hỏi."""
    deadline = time.monotonic() + 20
    answered = set()
    while time.monotonic() < deadline:
        # đợi tới khi im lặng 0.6 s sau dữ liệu cuối (tối đa 3 s nếu chưa nhận gì)
        quiet_until = time.monotonic() + (0.6 if t.buf else 3.0)
        while time.monotonic() < quiet_until and not t.eof:
            if t.pump(0.2):
                quiet_until = time.monotonic() + 0.6
        tail = bytes(t.buf[-200:]).lower()
        if re.search(rb"login:\s*$", tail) and "login" not in answered:
            answered.add("login")
            del t.buf[:]
            t.send(user.encode() + b"\n")
            continue
        if re.search(rb"password:\s*$", tail) and "password" not in answered:
            answered.add("password")
            del t.buf[:]
            t.send(b"\n")
            continue
        if re.search(rb"(login incorrect|password:\s*$|login:\s*$)", tail):
            raise ChannelError("telnetd đòi đăng nhập (user=%s, không mật khẩu) nhưng thất bại" % user)
        return  # shell (hoặc im lặng): gửi lệnh, marker RDY sẽ quyết định


def main():
    args = sys.argv[1:]
    # --b64out: stdout của lệnh được base64 trong guest và giải mã ở đây (cho pull nhị phân;
    # không stream vì base64 của BusyBox đệm theo khối). Mặc định: stream thô qua tty -opost.
    b64out = bool(args) and args[0] == "--b64out"
    if b64out:
        args = args[1:]
    if len(args) != 4:
        sys.stderr.write("dùng: telnet-client.py [--b64out] <host> <port> <user> '<lệnh>'\n")
        return 2
    host, port, user, cmd = args[0], int(args[1]), args[2], args[3]
    if "\n" in cmd:
        sys.stderr.write("telnet-client: lệnh không được chứa xuống dòng (gửi script qua stdin)\n")
        return 2
    data = sys.stdin.buffer.read()
    nonce = "%d_%s" % (os.getpid(), base64.b16encode(os.urandom(6)).decode())

    def mk(kind):        # marker như guest sẽ in ra
        return ("__KIS_%s_%s" % (kind, nonce)).encode()

    def pf(kind, rest=""):  # lệnh printf in marker, tách đôi để echo không khớp
        return "printf '%%s%%s%s\\n' __KIS_ %s_%s%s" % (
            ":%s" if rest else "", kind, nonce, (" " + rest) if rest else "")

    t = Telnet(host, port, 5)
    login(t, user)

    # 1. chuẩn bị phiên
    # cờ: e/o = rc stty -echo/-opost, m = rc mkdir, b = có base64, d = od -tx1 dùng được
    t.send(("stty -echo 2>/dev/null; e=$?; stty -opost 2>/dev/null; o=$?; PS1=; PS2=; "
            "T=${TMPDIR:-/tmp}/kis.$$; rm -rf \"$T\"; mkdir -p \"$T\"; m=$?; "
            "b=0; command -v base64 >/dev/null 2>&1 && b=1; "
            "case \"$(printf 'A\\377' | od -An -v -tx1 2>/dev/null)\" in *41*ff*) d=1;; *) d=0;; esac; "
            + pf("RDY", "\"$e $o $m $b $d\"") + "\n").encode())
    t.wait_for(mk("RDY") + b":", 20, "shell guest (marker RDY)")
    flags = t.read_line(10, "cờ phiên").split()
    if len(flags) != 5:
        raise ChannelError("cờ phiên không hợp lệ: %r" % flags)
    raw_out = flags[1] == b"0"      # -opost thành công -> output không bị \n -> \r\n
    if flags[2] != b"0":
        raise ChannelError("không tạo được thư mục tạm trong guest")
    has_b64, has_od = flags[3] == b"1", flags[4] == b"1"

    # 2. stdin -> $T/in
    if has_b64:
        recv = "base64 -d > \"$T/in\""
        payload = base64.encodebytes(data)   # dòng 76 ký tự
    else:
        recv = "cat > \"$T/in.sh\" && sh \"$T/in.sh\" > \"$T/in\"; x=$?; rm -f \"$T/in.sh\"; (exit $x)"
        payload = printf_lines(data)
    t.send(("%s; %s; %s\n" % (pf("IN"), recv, pf("IND", "$?"))).encode())
    t.wait_for(mk("IN"), 15, "marker IN")
    t.read_line(10, "marker IN")
    if payload:
        t.send(payload)
    t.send(b"\x04")
    t.wait_for(mk("IND") + b":", None, "nhận stdin")
    rc_in = t.read_line(30, "mã nhận stdin")
    if rc_in != b"0":
        raise ChannelError("nhận stdin trong guest lỗi (rc=%s, %s)"
                           % (rc_in.decode(errors="replace"), "base64 -d" if has_b64 else "printf"))

    # chế độ mã hóa stdout cho --b64out
    if not b64out:
        enc = "cat"
    elif has_b64:
        enc = "base64"
    elif has_od:
        enc = "od -An -v -tx1"
    elif raw_out:
        enc, b64out = "cat", False   # tty -opost + gỡ IAC ở client: luồng thô vẫn nguyên vẹn
    else:
        raise ChannelError("guest không có base64/od và tty không tắt được opost: không pull an toàn")
    hex_out = enc.startswith("od")

    # 3. chạy lệnh; stdout qua pipe (| cat hoặc | base64) để chương trình không thấy tty
    t.send(("%s; { { %s ; } < \"$T/in\" 2> \"$T/err\"; echo $? > \"$T/rc\"; } | %s; "
            "%s; cat \"$T/err\" 2>/dev/null; %s; rm -rf \"$T\"\n"
            % (pf("GO"), cmd, enc,
               pf("END", "\"$(cat \"$T/rc\" 2>/dev/null || echo 255)\""),
               pf("FIN"))).encode())
    t.wait_for(mk("GO"), 20, "marker GO")
    t.read_line(10, "marker GO")

    out = sys.stdout.buffer
    pending_cr = [False]
    b64buf = bytearray()

    def sink(chunk):
        if not chunk:
            return
        if b64out:
            b64buf.extend(chunk)
            return
        if not raw_out:      # tty còn ONLCR: \r\n -> \n (an toàn khi \r ở cuối chunk)
            if pending_cr[0]:
                chunk = b"\r" + chunk
                pending_cr[0] = False
            if chunk.endswith(b"\r"):
                chunk, pending_cr[0] = chunk[:-1], True
            chunk = chunk.replace(b"\r\n", b"\n")
        out.write(chunk)
        out.flush()

    t.stream_until(mk("END") + b":", sink)
    if b64out:
        text = bytes(b64buf).translate(None, b" \t\r\n\x00")
        try:
            if hex_out:
                out.write(binascii.unhexlify(text))
            else:
                out.write(base64.b64decode(text, validate=True))
        except (ValueError, TypeError, binascii.Error) as e:
            raise ChannelError("stdout mã hóa (%s) từ guest hỏng: %s" % (enc, e))
    elif pending_cr[0]:
        out.write(b"\r")
    out.flush()
    rc = t.read_line(30, "exit code")
    err = t.wait_for(mk("FIN"), 60, "stderr")
    if not raw_out:
        err = err.replace(b"\r\n", b"\n")
    sys.stderr.buffer.write(err)
    sys.stderr.flush()
    try:
        t.send(b"exit\n")
        t.sock.close()
    except (ChannelError, OSError):
        pass
    try:
        return int(rc)
    except ValueError:
        raise ChannelError("exit code không hợp lệ: %r" % rc)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ChannelError as e:
        sys.stderr.write("telnet: %s\n" % e)
        sys.exit(255)
    except KeyboardInterrupt:
        sys.exit(130)
