/* kis_exec_helper — helper kiểm compat (Phase 0 S2/S3, mở rộng ở S5).
 * Build static hai bản: AArch64 (kis_exec_helper64) và ARM EABI5 (kis_exec_helper32).
 * ABI lấy từ macro biên dịch: trong chroot firmware, `uname -m` của task compat vẫn
 * trả về aarch64 nên không dùng được làm bằng chứng ABI.
 *
 *   kis_exec_helper              in "helper abi=<abi> pid=<n>", exit 0
 *   kis_exec_helper exec PATH    execv(PATH) với argv[0] = basename(PATH) (busybox chọn
 *                                applet theo argv[0]); EPERM -> exit 42, lỗi khác -> 3.
 *                                Lần execve này do task có ABI của helper gọi, nên
 *                                bprm_check_security thấy caller ở đúng ABI đó.
 *   kis_exec_helper execargs PATH ARG...
 *                                như exec nhưng argv = [basename(PATH), ARG...] (S5: kiểm
 *                                thu argv có giới hạn và cắt đúng 8×128/512).
 *   kis_exec_helper burst N [PATH]
 *                                N lần getppid (Phase 1 S1: bộ chọn syscall và bộ đếm mất
 *                                event), rồi execv(PATH) như mode exec nếu có PATH.
 *   kis_exec_helper fileops DIR  (P1-S3) chuỗi open cố định trong DIR (đã tồn tại), gọi thẳng
 *                                syscall để biết chắc biến thể (openat/openat2; bản ARM thêm
 *                                open 5 và creat 8), in "fileops <ca> fd=N errno=E" mỗi bước:
 *     w      openat w.txt O_WRONLY|O_CREAT|O_TRUNC 0640   -> file.write, f_mode write
 *     rw     openat w.txt O_RDWR                          -> file.write, access read_write
 *     r      openat w.txt O_RDONLY                        -> file.read
 *     path   openat w.txt O_PATH                          -> file.open
 *     enoent openat khong-ton-tai O_RDONLY                -> -ENOENT, không extraction_error
 *     at2    openat2 w.txt {O_RDONLY|O_CLOEXEC}           -> openat2 437
 *     long   openat DIR/ + 300 'x'                        -> path cắt 255 ký tự
 *     bad    openat con trỏ path 0x1                      -> -EFAULT, read_user
 *     retry  openat với path nằm trong trang mmap(MAP_PRIVATE) của file pathsrc CHƯA chạm:
 *            đọc tại sys_enter lỗi (chưa có PTE), getname() nạp trang, đọc lại tại exit OK
 *     rcreat openat rc.txt O_RDONLY|O_CREAT 0600          -> file.write nhưng f_mode chỉ read
 *     at2bad openat2 w.txt, open_how = 0x1                -> -EFAULT, CHỈ read_open_how (P1-S4)
 *     at2both openat2 path trong trang chưa chạm, how 0x1 -> -EFAULT, read_user + read_open_how
 *            (nhân copy open_how TRƯỚC getname nên trang path không được nạp)
 *     (ARM) open5  open w.txt O_RDONLY; creat8 creat c.txt 0600
 *   kis_exec_helper netops DIR   (P1-S4) chuỗi thao tác mạng, in "netops <ca> ret=N errno=E":
 *     sock    socket(AF_INET, SOCK_STREAM, 0)
 *     refused connect 127.0.0.1:1                         -> -ECONNREFUSED
 *     bind0   socket + bind 127.0.0.1:0 (port do nhân chọn) ; listen backlog 7
 *     cli1    connect 127.0.0.1:P ; acc1 accept(&peer)    -> rport accept = lport client
 *     cli2    connect 127.0.0.1:P ; acc4 accept4(NULL, SOCK_CLOEXEC)
 *     sendto  UDP sendto 127.0.0.1:47002 ; sendmsg msg_name 127.0.0.1:47003 ;
 *             sendmmsg 2 message (47004, 47005)
 *     nodest  UDP connect 127.0.0.1:47006 rồi send() + sendmsg không msg_name -> không event
 *     v6      UDP6 sendto [::1]:47007
 *     unix    connect /tmp/kis-khong-ton-tai.sock ; unixabs connect @kis-abstract
 *     bad     connect sockaddr = 0x1                      -> -EFAULT, read_user
 *     fam17   connect sockaddr family 17 lên socket inet  -> -EAFNOSUPPORT
 *     retry   connect 127.0.0.1:1, sockaddr nằm trong trang mmap chưa chạm -> addr_retry
 *   kis_exec_helper tree PATH [ARG...]
 *                                (P2-S1) cây 3 đời: gốc fork con, con fork cháu, cháu
 *                                execv(PATH) với argv = [basename(PATH), ARG...]; mỗi đời in
 *                                "tree <root|child|grandchild> pid=N ppid=M" (nguồn độc lập để
 *                                checker đối chiếu root_tgid/depth). Exit = exit code của cháu.
 *   (P2-S2) tiến trình có TRƯỚC agent để kiểm seed. Mỗi tiến trình in
 *   "seed TAG ROLE pid=N ppid=M sid=S" (nguồn PID độc lập cho checker), rồi sống SECS giây,
 *   openat /proc/self/stat mỗi 500 ms (sinh event khi được gắn nhãn):
 *   kis_exec_helper hold TAG SECS PATH [ARG...]
 *                                root (setsid, thêm 1 pthread in "seed TAG thread pid=N tid=T")
 *                                -> child -> grandchild execv(PATH) với argv = [basename, ARG...]
 *   kis_exec_helper orphan TAG SECS sess|nosess PATH [ARG...]
 *                                root (setsid nếu sess) -> child -> grandchild execv(PATH); child
 *                                thoát ngay sau fork nên grandchild mồ côi, về init
 *   kis_exec_helper daemon TAG SECS
 *                                launcher fork D rồi thoát; D setsid (cha thành init)
 *   kis_exec_helper chain TAG N SECS
 *                                chuỗi N đời (chain1 -> chain2 -> ... -> chainN), không setsid
 *   kis_exec_helper stat PATH... in "<path> <st_dev> <st_ino>" mỗi dòng bằng stat(2): rootfs
 *                                guest không có lệnh stat; st_dev giữ mã hoá userspace để
 *                                checker kiểm phép đổi sang s_dev của agent (quy tắc 22).
 *   (P2-S3) vòng đời nhãn lineage. Mỗi tiến trình in "life ROLE pid=N ppid=M start=T hz=H"
 *   (T = starttime trong /proc/self/stat, đơn vị 1/H giây: nguồn độc lập với start_ns của
 *   event); mốc thời gian "life EVENT ... mono=NS" theo CLOCK_MONOTONIC (cùng đồng hồ với
 *   monotonic_ns của event):
 *   kis_exec_helper churn N SECS  gốc fork N con (N ≤ 8), con k fork cháu exec /bin/true rồi
 *                                kết thúc theo k % 4: 0 _exit(10+k), 1 có thêm pthread rồi
 *                                exit(10+k), 2 raise(SIGTERM), 3 chờ gốc SIGKILL. Con 0 được
 *                                giữ làm zombie 5 s rồi mới reap; gốc sống thêm SECS rồi exit(7)
 *   kis_exec_helper reuse DIR    vòng 1: fork con (old1) rồi reap, in "life freed1 pid=P", chờ
 *                                file DIR/go2 (test cho tiến trình KHÔNG liên quan nhận lại P);
 *                                vòng 2: fork con (old2), reap, rồi gốc tự clone3(set_tid) lấy
 *                                lại đúng PID đó (new2, con có nhãn mới)
 *   kis_exec_helper settid PID PATH [ARG...]
 *                                clone3 với set_tid = PID, con execv(PATH); cha chờ con, exit
 *                                bằng exit code của con. In "life settid want=P pid=N errno=E"
 *   kis_exec_helper probe SECS   openat /proc/self/stat mỗi 500 ms trong SECS giây
 *   kis_exec_helper threxec      thread T (không phải leader) execv(/proc/self/exe corrtid T):
 *                                corr[T] của execve bị bỏ lại (de_thread đổi TID)
 *   kis_exec_helper corrtid T    image mới clone3(set_tid = T); con getppid ×3 (không được chọn
 *                                ở tập default), openat ×1, _exit(0)
 *   kis_exec_helper mark NAME    in "life NAME pid=N mono=NS": mốc thời gian của script test
 *   (P3-S2) kiểm soát connect. Mỗi lần in "connect PROTO ADDR PORT pid=N ret=R errno=E" (exit 0
 *   khi đã gọi được connect, 3 nếu socket() lỗi) — errno là bằng chứng độc lập với event:
 *   kis_exec_helper connect ADDR PORT tcp|udp     socket AF_INET rồi connect
 *   kis_exec_helper connect6 ADDR6 PORT tcp|udp   socket AF_INET6 (vd. ::ffff:127.66.0.5)
 *   kis_exec_helper onfile FILE MODE [ARG...]     chờ (≤ 300 s) tới khi FILE tồn tại, in
 *                                "onfile pid=N go", rồi chạy MODE như lệnh helper bình thường
 *                                (tiến trình có trước agent hành động SAU khi agent đã seed)
 *   (P4) phát hiện có trạng thái: chuỗi thao tác TRONG CÙNG tiến trình (cờ hành vi theo task,
 *   taint theo inode). Mỗi bước in một dòng, errno là bằng chứng độc lập với event:
 *   kis_exec_helper seq OP [OP...]
 *     copy=SRC:DST     open DST O_WRONLY|O_CREAT|O_TRUNC 0755, chép SRC (ghi -> taint)
 *                      "seq copy SRC DST pid=N ret=R errno=E"
 *     read=F           open F O_RDONLY, đọc 1 byte: "seq read F pid=N ret=R errno=E"
 *     mmapx=F|mmapr=F  open O_RDONLY rồi mmap 4096 byte MAP_PRIVATE với PROT_READ|PROT_EXEC (x)
 *                      hoặc PROT_READ (r): "mmap x|r F pid=N ret=0|-1 errno=E"
 *     conn=A:P/PROTO   như mode connect (IPv4): dòng "connect PROTO A P pid=N ret=R errno=E"
 *     listen=A:P       socket TCP, bind A:P, listen 4: "listen A P pid=N ret=R errno=E" (ret
 *                      của listen; bind lỗi -> ret=-2)
 *     exec=F [ARG...]  (cuối) execv(F) như tree: lỗi -> "helper abi=… execv F: errno=E", exit 42/3
 *     fork-exec=F [ARG...]
 *                      (cuối) fork, con in "seq child pid=N ppid=M exec F" rồi execv như exec=;
 *                      cha chờ, exit bằng exit code của con
 */
#define _GNU_SOURCE		/* syscall() (burst), O_PATH (fileops) */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/sched.h>	/* struct clone_args (clone3, set_tid) */
#include <signal.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#define HELPER_ABI "aarch64"
#elif defined(__arm__) && defined(__ARM_EABI__)
#define HELPER_ABI "arm-eabi"
#else
#error "kis_exec_helper chỉ build cho AArch64 hoặc ARM EABI"
#endif

#define DENIED_EXIT 42

static void report(const char *label, long fd)
{
	int err = fd < 0 ? errno : 0;

	printf("fileops %s fd=%ld errno=%d\n", label, fd, err);
	if (fd >= 0)
		close((int)fd);
}

static long sys_openat(const char *path, long flags, long mode)
{
	return syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

static int fileops(const char *dir)
{
	struct { uint64_t flags, mode, resolve; } how = { O_RDONLY | O_CLOEXEC, 0, 0 };
	char w[512], p[512], lng[512], src[512], *map;
	int fd;

	snprintf(w, sizeof(w), "%s/w.txt", dir);
	report("w", sys_openat(w, O_WRONLY | O_CREAT | O_TRUNC, 0640));
	report("rw", sys_openat(w, O_RDWR, 0));
	report("r", sys_openat(w, O_RDONLY, 0));
	report("path", sys_openat(w, O_PATH, 0));
	snprintf(p, sizeof(p), "%s/khong-ton-tai", dir);
	report("enoent", sys_openat(p, O_RDONLY, 0));
	report("at2", syscall(SYS_openat2, AT_FDCWD, w, &how, sizeof(how)));
	snprintf(lng, sizeof(lng), "%s/%0300d", dir, 0);
	memset(strrchr(lng, '/') + 1, 'x', 300);
	report("long", sys_openat(lng, O_RDONLY, 0));
	report("bad", sys_openat((const char *)1, O_RDONLY, 0));

	/* retry: path nằm trong trang file-backed chưa có PTE */
	snprintf(p, sizeof(p), "%s/retry.txt", dir);
	report("mkretry", sys_openat(p, O_WRONLY | O_CREAT, 0600));
	snprintf(src, sizeof(src), "%s/pathsrc", dir);
	fd = open(src, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, p, strlen(p) + 1) != (ssize_t)(strlen(p) + 1))
		return 3;
	close(fd);
	fd = open(src, O_RDONLY);
	map = fd < 0 ? MAP_FAILED : mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map == MAP_FAILED)
		return 3;
	close(fd);
	report("retry", sys_openat(map, O_RDONLY, 0));	/* không chạm map trước syscall */
	munmap(map, 4096);

	snprintf(p, sizeof(p), "%s/rc.txt", dir);
	report("rcreat", sys_openat(p, O_RDONLY | O_CREAT, 0600));

	/* P1-S4: tách cờ open_how. at2bad: path hợp lệ, how lỗi. at2both: how lỗi và path trong
	 * trang chưa chạm (nhân copy open_how trước getname: trang path không được nạp). */
	report("at2bad", syscall(SYS_openat2, AT_FDCWD, w, (void *)1, sizeof(how)));
	fd = open(src, O_RDONLY);
	map = fd < 0 ? MAP_FAILED : mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map == MAP_FAILED)
		return 3;
	close(fd);
	report("at2both", syscall(SYS_openat2, AT_FDCWD, map, (void *)1, sizeof(how)));
	munmap(map, 4096);
#if defined(__arm__)
	report("open5", syscall(SYS_open, w, O_RDONLY));
	snprintf(p, sizeof(p), "%s/c.txt", dir);
	report("creat8", syscall(SYS_creat, p, 0600));
#endif
	return 0;
}

/* ------------------------------------------------------------------ mạng (P1-S4) */
static void nreport(const char *label, long ret)
{
	printf("netops %s ret=%ld errno=%d\n", label, ret, ret < 0 ? errno : 0);
}

static struct sockaddr_in in4(const char *ip, int port)
{
	struct sockaddr_in a;

	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(port);
	inet_pton(AF_INET, ip, &a.sin_addr);
	return a;
}

static int netops(const char *dir)
{
	struct sockaddr_in a, peer, lo;
	struct sockaddr_in6 a6;
	struct sockaddr_un un;
	struct sockaddr_in dst[2];
	struct iovec iov = { (void *)"x", 1 };
	struct msghdr m;
	struct mmsghdr mm[2];
	socklen_t len = sizeof(lo);
	char path[512], *map;
	int s, l, c, u, fd;
	long r;

	s = socket(AF_INET, SOCK_STREAM, 0);
	nreport("sock", s);
	a = in4("127.0.0.1", 1);
	nreport("refused", connect(s, (void *)&a, sizeof(a)));

	l = socket(AF_INET, SOCK_STREAM, 0);
	a = in4("127.0.0.1", 0);
	nreport("bind0", bind(l, (void *)&a, sizeof(a)));
	nreport("listen", listen(l, 7));
	if (getsockname(l, (void *)&lo, &len))
		return 3;
	printf("netops port=%d\n", ntohs(lo.sin_port));
	c = socket(AF_INET, SOCK_STREAM, 0);
	nreport("cli1", connect(c, (void *)&lo, sizeof(lo)));
	len = sizeof(peer);
	nreport("acc1", accept(l, (void *)&peer, &len));
	c = socket(AF_INET, SOCK_STREAM, 0);
	nreport("cli2", connect(c, (void *)&lo, sizeof(lo)));
	nreport("acc4", accept4(l, NULL, NULL, SOCK_CLOEXEC));

	u = socket(AF_INET, SOCK_DGRAM, 0);
	a = in4("127.0.0.1", 47002);
	nreport("sendto", sendto(u, "x", 1, 0, (void *)&a, sizeof(a)));
	a = in4("127.0.0.1", 47003);
	memset(&m, 0, sizeof(m));
	m.msg_name = &a;
	m.msg_namelen = sizeof(a);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	nreport("sendmsg", sendmsg(u, &m, 0));
	dst[0] = in4("127.0.0.1", 47004);
	dst[1] = in4("127.0.0.1", 47005);
	memset(mm, 0, sizeof(mm));
	for (fd = 0; fd < 2; fd++) {
		mm[fd].msg_hdr.msg_name = &dst[fd];
		mm[fd].msg_hdr.msg_namelen = sizeof(dst[fd]);
		mm[fd].msg_hdr.msg_iov = &iov;
		mm[fd].msg_hdr.msg_iovlen = 1;
	}
	nreport("sendmmsg", sendmmsg(u, mm, 2, 0));

	u = socket(AF_INET, SOCK_DGRAM, 0);
	a = in4("127.0.0.1", 47006);
	nreport("udpconn", connect(u, (void *)&a, sizeof(a)));
	nreport("send", send(u, "x", 1, 0));
	memset(&m, 0, sizeof(m));
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	nreport("sendmsg_noname", sendmsg(u, &m, 0));

	u = socket(AF_INET6, SOCK_DGRAM, 0);
	memset(&a6, 0, sizeof(a6));
	a6.sin6_family = AF_INET6;
	a6.sin6_port = htons(47007);
	a6.sin6_addr = in6addr_loopback;
	nreport("v6", sendto(u, "x", 1, 0, (void *)&a6, sizeof(a6)));

	s = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strcpy(un.sun_path, "/tmp/kis-khong-ton-tai.sock");
	nreport("unix", connect(s, (void *)&un, sizeof(un)));
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	memcpy(un.sun_path + 1, "kis-abstract", 12);
	nreport("unixabs", connect(s, (void *)&un, offsetof(struct sockaddr_un, sun_path) + 13));

	s = socket(AF_INET, SOCK_STREAM, 0);
	nreport("bad", connect(s, (void *)1, sizeof(a)));
	a = in4("127.0.0.1", 1);
	a.sin_family = 17;			/* AF_PACKET lên socket inet */
	nreport("fam17", connect(s, (void *)&a, sizeof(a)));

	/* retry: sockaddr nằm trong trang file-backed chưa có PTE */
	snprintf(path, sizeof(path), "%s/sa.bin", dir);
	a = in4("127.0.0.1", 1);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, &a, sizeof(a)) != (ssize_t)sizeof(a))
		return 3;
	close(fd);
	fd = open(path, O_RDONLY);
	map = fd < 0 ? MAP_FAILED : mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map == MAP_FAILED)
		return 3;
	close(fd);
	s = socket(AF_INET, SOCK_STREAM, 0);
	r = connect(s, (void *)map, sizeof(a));	/* không chạm map trước syscall */
	nreport("retry", r);
	munmap(map, 4096);
	return 0;
}

/* fork rồi chờ con; trả exit code của con (128 + tín hiệu nếu bị giết, 3 nếu fork lỗi) */
static int fork_wait(pid_t *child)
{
	int st;

	*child = fork();
	if (*child <= 0)
		return *child < 0 ? 3 : 0;
	if (waitpid(*child, &st, 0) != *child)
		return 3;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static int tree(char **argv)
{
	char *path = argv[0], *slash = strrchr(path, '/');
	pid_t c;
	int rc;

	printf("tree root pid=%ld ppid=%ld\n", (long)getpid(), (long)getppid());
	rc = fork_wait(&c);
	if (c)
		return rc;
	printf("tree child pid=%ld ppid=%ld\n", (long)getpid(), (long)getppid());
	rc = fork_wait(&c);
	if (c)
		_exit(rc);
	printf("tree grandchild pid=%ld ppid=%ld exec %s\n", (long)getpid(), (long)getppid(), path);
	argv[0] = slash ? slash + 1 : path;
	execv(path, argv);
	printf("helper abi=%s execv %s: errno=%d\n", HELPER_ABI, path, errno);
	_exit(errno == EPERM ? DENIED_EXIT : 3);
}

/* ---------------------------------------------------------------- seed (P2-S2) */
static const char *seed_tag;
static int seed_secs;

static void seed_say(const char *role)
{
	printf("seed %s %s pid=%ld ppid=%ld sid=%ld\n", seed_tag, role, (long)getpid(),
	       (long)getppid(), (long)getsid(0));
}

/* sống tới hạn seed_secs giây, openat /proc/self/stat mỗi 500 ms */
static void seed_live(void)
{
	struct timespec ts = { 0, 500000000 };
	time_t end = time(NULL) + seed_secs;

	while (time(NULL) < end) {
		long fd = sys_openat("/proc/self/stat", O_RDONLY, 0);

		if (fd >= 0)
			close((int)fd);
		nanosleep(&ts, NULL);
	}
}

static void *seed_thread(void *arg)
{
	(void)arg;
	printf("seed %s thread pid=%ld tid=%ld\n", seed_tag, (long)getpid(), (long)syscall(SYS_gettid));
	seed_live();
	return NULL;
}

static int seed_parse(const char *tag, const char *secs)
{
	char *end;
	long v = strtol(secs, &end, 10);

	if (*end || v <= 0 || v > 3600)
		return -1;
	seed_tag = tag;
	seed_secs = (int)v;
	return 0;
}

/* root -> child -> grandchild execv(argv[0]); orphan: child thoát ngay sau fork */
static int seed_tree(char **argv, bool sess, bool thread, bool orphan)
{
	char *path = argv[0], *slash = strrchr(path, '/');
	pthread_t th;
	pid_t c;

	if (sess && setsid() < 0)
		return 3;
	seed_say("root");
	if (thread && pthread_create(&th, NULL, seed_thread, NULL))
		return 3;
	c = fork();
	if (c < 0)
		return 3;
	if (c == 0) {
		seed_say("child");
		c = fork();
		if (c < 0)
			_exit(3);
		if (c == 0) {
			seed_say("grandchild");
			argv[0] = slash ? slash + 1 : path;
			execv(path, argv);
			printf("seed %s execv %s: errno=%d\n", seed_tag, path, errno);
			_exit(3);
		}
		if (!orphan) {
			seed_live();
			waitpid(c, NULL, 0);
		}
		_exit(0);
	}
	seed_live();
	waitpid(c, NULL, 0);
	if (thread)
		pthread_join(th, NULL);
	return 0;
}

static int seed_daemon(void)
{
	struct timespec ts = { 0, 300000000 };
	pid_t d = fork();

	if (d < 0)
		return 3;
	if (d)
		return 0;		/* launcher thoát: D về init */
	if (setsid() < 0)
		_exit(3);
	nanosleep(&ts, NULL);
	seed_say("daemon");
	seed_live();
	_exit(0);
}

static int seed_chain(int n)
{
	char role[16];
	int k;
	pid_t c;

	for (k = 1;; k++) {
		snprintf(role, sizeof(role), "chain%d", k);
		seed_say(role);
		if (k == n)
			break;
		c = fork();
		if (c < 0)
			return 3;
		if (c) {
			seed_live();
			waitpid(c, NULL, 0);
			return 0;
		}
	}
	seed_live();
	return 0;
}

/* ---------------------------------------------------------------- vòng đời (P2-S3) */
/* starttime (trường 22 của /proc/self/stat, sau dấu ')' cuối của comm); 0 nếu lỗi */
static unsigned long long self_starttime(void)
{
	char buf[1024], *p;
	unsigned long long v = 0;
	ssize_t n;
	int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC), i;

	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	p = strrchr(buf, ')');
	for (i = 2; p && i < 22; i++)		/* p ở trường 2 (comm) */
		p = strchr(p + 1, ' ');
	if (p)
		v = strtoull(p + 1, NULL, 10);
	return v;
}

static long long mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void life_say(const char *role)
{
	printf("life %s pid=%ld ppid=%ld start=%llu hz=%ld mono=%lld\n", role, (long)getpid(),
	       (long)getppid(), self_starttime(), sysconf(_SC_CLK_TCK), mono_ns());
}

static void life_mark(const char *what, long pid)
{
	printf("life %s pid=%ld mono=%lld\n", what, pid, mono_ns());
}

static void open_stat(int times, long ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
	int i;

	for (i = 0; i < times; i++) {
		long fd = sys_openat("/proc/self/stat", O_RDONLY, 0);

		if (fd >= 0)
			close((int)fd);
		if (ms)
			nanosleep(&ts, NULL);
	}
}

/* clone3 với set_tid = want (cần CAP_CHECKPOINT_RESTORE trong pid ns; root của guest có). Như
 * fork: con trả 0, cha trả PID con, lỗi -1 + errno (EEXIST: PID đang dùng). */
static pid_t clone3_settid(pid_t want)
{
	struct clone_args a;
	pid_t tid = want;

	memset(&a, 0, sizeof(a));
	a.exit_signal = SIGCHLD;
	a.set_tid = (uintptr_t)&tid;
	a.set_tid_size = 1;
	return (pid_t)syscall(__NR_clone3, &a, sizeof(a));
}

static void *churn_thread(void *arg)
{
	(void)arg;
	printf("life thread pid=%ld tid=%ld\n", (long)getpid(), (long)syscall(SYS_gettid));
	pause();
	return NULL;
}

static int churn(int n, int secs)
{
	pid_t kids[8];
	pthread_t th;
	int k;

	life_say("root");
	for (k = 0; k < n; k++) {
		kids[k] = fork();
		if (kids[k] < 0)
			return 3;
		if (kids[k] == 0) {
			pid_t g;

			life_say("child");
			if (k % 4 == 1 && pthread_create(&th, NULL, churn_thread, NULL))
				_exit(3);
			g = fork();
			if (g == 0) {
				life_say("grandchild");
				execl("/bin/true", "true", (char *)NULL);
				_exit(3);
			}
			waitpid(g, NULL, 0);
			if (k % 4 == 0)
				_exit(10 + k);
			if (k % 4 == 1)
				exit(10 + k);		/* exit_group: thread bị kết thúc cùng */
			if (k % 4 == 2)
				raise(SIGTERM);
			for (;;)
				pause();		/* k % 4 == 3: chờ gốc SIGKILL */
		}
		printf("life spawned k=%d pid=%ld kind=%d\n", k, (long)kids[k], k % 4);
	}
	sleep(2);
	for (k = 0; k < n; k++)
		if (k % 4 == 3)
			kill(kids[k], SIGKILL);
	for (k = 1; k < n; k++)
		waitpid(kids[k], NULL, 0);
	/* con 0 đã thoát nhưng chưa reap: zombie vẫn giữ task_struct (và svc_ctx) */
	life_mark("zombie-hold", kids[0]);
	sleep(5);
	waitpid(kids[0], NULL, 0);
	life_mark("zombie-reaped", kids[0]);
	sleep(secs);
	life_mark("root-exit", getpid());
	return 7;
}

static int wait_file(const char *path, int secs)
{
	struct timespec ts = { 0, 200000000 };
	int i;

	for (i = 0; i < secs * 5; i++) {
		if (!access(path, F_OK))
			return 0;
		nanosleep(&ts, NULL);
	}
	return -1;
}

static int reuse(const char *dir)
{
	char go2[512];
	pid_t c, n;
	int st;

	snprintf(go2, sizeof(go2), "%s/go2", dir);
	life_say("root");
	c = fork();
	if (c < 0)
		return 3;
	if (c == 0) {
		life_say("old1");
		open_stat(2, 0);
		_exit(0);
	}
	waitpid(c, NULL, 0);
	life_mark("freed1", c);
	if (wait_file(go2, 60)) {
		printf("life go2 timeout\n");
		return 4;
	}
	c = fork();
	if (c < 0)
		return 3;
	if (c == 0) {
		life_say("old2");
		open_stat(2, 0);
		_exit(0);
	}
	waitpid(c, NULL, 0);
	life_mark("freed2", c);
	n = clone3_settid(c);
	if (n == 0) {
		life_say("new2");
		open_stat(2, 200);
		_exit(0);
	}
	printf("life settid2 want=%ld pid=%ld errno=%d\n", (long)c, (long)n, n < 0 ? errno : 0);
	if (n > 0)
		waitpid(n, &st, 0);
	return n > 0 ? 0 : 5;
}

static int settid(pid_t want, char **argv)
{
	char *path = argv[0], *slash = strrchr(path, '/');
	pid_t n = clone3_settid(want);
	int st = 0;

	if (n == 0) {
		argv[0] = slash ? slash + 1 : path;
		execv(path, argv);
		_exit(127);
	}
	printf("life settid want=%ld pid=%ld errno=%d\n", (long)want, (long)n, n < 0 ? errno : 0);
	fflush(stdout);
	if (n < 0)
		return 5;
	waitpid(n, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static void *threxec_thread(void *arg)
{
	char tid[16], *av[] = { "kis_exec_helper", "corrtid", tid, NULL };

	(void)arg;
	snprintf(tid, sizeof(tid), "%ld", (long)syscall(SYS_gettid));
	printf("life thread pid=%ld tid=%s\n", (long)getpid(), tid);
	fflush(stdout);
	execv("/proc/self/exe", av);
	printf("life threxec execv errno=%d\n", errno);
	fflush(stdout);
	_exit(3);
}

static int threxec(void)
{
	pthread_t th;

	life_say("root");
	fflush(stdout);
	if (pthread_create(&th, NULL, threxec_thread, NULL))
		return 3;
	for (;;)
		pause();		/* de_thread kết thúc leader này */
}

static int corrtid(pid_t t)
{
	pid_t n;
	int st;

	life_say("image");
	fflush(stdout);
	n = clone3_settid(t);
	if (n == 0) {
		life_say("newT");
		syscall(SYS_getppid);
		syscall(SYS_getppid);
		syscall(SYS_getppid);
		open_stat(1, 0);
		fflush(stdout);
		_exit(0);
	}
	printf("life corrtid want=%ld pid=%ld errno=%d\n", (long)t, (long)n, n < 0 ? errno : 0);
	if (n > 0)
		waitpid(n, &st, 0);
	return n > 0 ? 0 : 5;
}

/* connect một lần, in kết quả (errno 0 nếu thành công) */
static int do_connect(int af, const char *addr, const char *port, const char *proto)
{
	struct sockaddr_storage ss;
	socklen_t len;
	int fd, r, err, type = !strcmp(proto, "udp") ? SOCK_DGRAM : SOCK_STREAM;
	long pt = strtol(port, NULL, 10);

	memset(&ss, 0, sizeof(ss));
	if (af == AF_INET) {
		struct sockaddr_in *a = (struct sockaddr_in *)&ss;

		a->sin_family = AF_INET;
		a->sin_port = htons((unsigned short)pt);
		if (inet_pton(AF_INET, addr, &a->sin_addr) != 1)
			return 2;
		len = sizeof(*a);
	} else {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;

		a->sin6_family = AF_INET6;
		a->sin6_port = htons((unsigned short)pt);
		if (inet_pton(AF_INET6, addr, &a->sin6_addr) != 1)
			return 2;
		len = sizeof(*a);
	}
	fd = socket(af, type, 0);
	if (fd < 0) {
		printf("connect %s %s %s pid=%ld ret=-1 errno=%d socket\n", proto, addr, port,
		       (long)getpid(), errno);
		return 3;
	}
	r = connect(fd, (struct sockaddr *)&ss, len);
	err = r < 0 ? errno : 0;
	printf("connect %s %s %s pid=%ld ret=%d errno=%d\n", proto, addr, port, (long)getpid(), r,
	       err);
	close(fd);
	return 0;
}

/* ---------------------------------------------------------------- seq (P4) */
static int seq_copy(char *arg)
{
	char *dst = strchr(arg, ':'), buf[4096];
	int in, out, err = 0;
	ssize_t n = 0;

	if (!dst)
		return 2;
	*dst++ = 0;
	in = open(arg, O_RDONLY);
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (in < 0 || out < 0)
		err = errno;
	while (!err && (n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n)
			err = errno;
	if (n < 0)
		err = errno;
	if (!err && fchmod(out, 0755))
		err = errno;
	printf("seq copy %s %s pid=%ld ret=%d errno=%d\n", arg, dst, (long)getpid(), err ? -1 : 0, err);
	if (in >= 0)
		close(in);
	if (out >= 0)
		close(out);
	return 0;
}

static int seq_read(const char *f)
{
	char c;
	int fd = open(f, O_RDONLY), err = fd < 0 ? errno : 0;

	if (fd >= 0 && read(fd, &c, 1) < 0)
		err = errno;
	printf("seq read %s pid=%ld ret=%d errno=%d\n", f, (long)getpid(), err ? -1 : 0, err);
	if (fd >= 0)
		close(fd);
	return 0;
}

static int seq_mmap(const char *f, bool x)
{
	int fd = open(f, O_RDONLY), err = 0;
	void *m = MAP_FAILED;

	if (fd < 0)
		err = errno;
	else if ((m = mmap(NULL, 4096, PROT_READ | (x ? PROT_EXEC : 0), MAP_PRIVATE, fd, 0))
		 == MAP_FAILED)
		err = errno;
	printf("mmap %s %s pid=%ld ret=%d errno=%d\n", x ? "x" : "r", f, (long)getpid(),
	       err ? -1 : 0, err);
	if (m != MAP_FAILED)
		munmap(m, 4096);
	if (fd >= 0)
		close(fd);
	return 0;
}

static int seq_listen(char *arg)
{
	char *port = strrchr(arg, ':');
	struct sockaddr_in a = { .sin_family = AF_INET };
	int fd, r = -2, err = 0;

	if (!port)
		return 2;
	*port++ = 0;
	a.sin_port = htons((unsigned short)strtol(port, NULL, 10));
	if (inet_pton(AF_INET, arg, &a.sin_addr) != 1)
		return 2;
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)))
		err = errno;
	else if ((r = listen(fd, 4)) < 0)
		err = errno;
	printf("listen %s %s pid=%ld ret=%d errno=%d\n", arg, port, (long)getpid(), r, err);
	if (fd >= 0)
		close(fd);
	return 0;
}

static int seq(char **argv)
{
	for (; *argv; argv++) {
		char *op = *argv, *v = strchr(op, '=');
		int rc = 0;

		if (!v)
			return 2;
		*v++ = 0;
		if (!strcmp(op, "copy")) {
			rc = seq_copy(v);
		} else if (!strcmp(op, "read")) {
			rc = seq_read(v);
		} else if (!strcmp(op, "mmapx") || !strcmp(op, "mmapr")) {
			rc = seq_mmap(v, op[4] == 'x');
		} else if (!strcmp(op, "conn")) {
			char *port = strchr(v, ':'), *proto = port ? strchr(port, '/') : NULL;

			if (!proto)
				return 2;
			*port++ = 0;
			*proto++ = 0;
			rc = do_connect(AF_INET, v, port, proto);
		} else if (!strcmp(op, "listen")) {
			rc = seq_listen(v);
		} else if (!strcmp(op, "exec") || !strcmp(op, "fork-exec")) {
			char *slash = strrchr(v, '/');
			pid_t c;

			fflush(stdout);
			if (op[0] == 'f') {
				rc = fork_wait(&c);
				if (c)
					return rc;
				printf("seq child pid=%ld ppid=%ld exec %s\n", (long)getpid(),
				       (long)getppid(), v);
				fflush(stdout);
			}
			argv[0] = slash ? slash + 1 : v;
			execv(v, argv);
			printf("helper abi=%s execv %s: errno=%d\n", HELPER_ABI, v, errno);
			_exit(errno == EPERM ? DENIED_EXIT : 3);
		} else {
			return 2;
		}
		if (rc)
			return rc;
		fflush(stdout);
	}
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc == 5 && (!strcmp(argv[1], "connect") || !strcmp(argv[1], "connect6")))
		return do_connect(argv[1][7] == '6' ? AF_INET6 : AF_INET, argv[2], argv[3], argv[4]);
	if (argc >= 4 && !strcmp(argv[1], "onfile")) {
		struct timespec ts = { 0, 200000000 };
		int i;

		for (i = 0; i < 1500 && access(argv[2], F_OK); i++)
			nanosleep(&ts, NULL);
		if (i == 1500)
			return 4;
		printf("onfile pid=%ld go\n", (long)getpid());
		argv[2] = argv[0];
		return main(argc - 2, argv + 2);
	}
	if (argc == 3 && !strcmp(argv[1], "exec")) {
		const char *slash = strrchr(argv[2], '/');
		char *next[] = { (char *)(slash ? slash + 1 : argv[2]), NULL };
		int err;

		printf("helper abi=%s pid=%ld exec %s\n", HELPER_ABI, (long)getpid(), argv[2]);
		execv(argv[2], next);
		err = errno;
		printf("helper abi=%s execv %s: errno=%d (%s)\n", HELPER_ABI, argv[2], err,
		       strerror(err));
		return err == EPERM ? DENIED_EXIT : 3;
	}
	if (argc >= 3 && !strcmp(argv[1], "execargs")) {
		char *path = argv[2], *slash = strrchr(path, '/');
		char **next = &argv[2];		/* argv[2..] làm argv mới, kết thúc NULL */
		int err;

		next[0] = slash ? slash + 1 : path;
		printf("helper abi=%s pid=%ld execargs %d tham số\n", HELPER_ABI, (long)getpid(),
		       argc - 2);
		execv(path, next);
		err = errno;
		printf("helper abi=%s execv: errno=%d (%s)\n", HELPER_ABI, err, strerror(err));
		return err == EPERM ? DENIED_EXIT : 3;
	}
	if ((argc == 3 || argc == 4) && !strcmp(argv[1], "burst")) {
		char *end;
		long n = strtol(argv[2], &end, 10), i;

		if (*end || n < 0 || n > 10000000)
			return 2;
		for (i = 0; i < n; i++)
			syscall(SYS_getppid);
		printf("helper abi=%s pid=%ld burst %ld getppid\n", HELPER_ABI, (long)getpid(), n);
		if (argc == 3)
			return 0;
		{
			const char *slash = strrchr(argv[3], '/');
			char *next[] = { (char *)(slash ? slash + 1 : argv[3]), NULL };

			execv(argv[3], next);
			printf("helper abi=%s execv %s: errno=%d\n", HELPER_ABI, argv[3], errno);
			return errno == EPERM ? DENIED_EXIT : 3;
		}
	}
	if (argc >= 3 && !strcmp(argv[1], "stat")) {
		struct stat st;
		int i, rc = 0;

		for (i = 2; i < argc; i++) {
			if (stat(argv[i], &st)) {
				fprintf(stderr, "stat %s: errno=%d\n", argv[i], errno);
				rc = 3;
				continue;
			}
			printf("%s %llu %llu\n", argv[i], (unsigned long long)st.st_dev,
			       (unsigned long long)st.st_ino);
		}
		return rc;
	}
	if (argc == 3 && !strcmp(argv[1], "netops")) {
		printf("helper abi=%s pid=%ld netops %s\n", HELPER_ABI, (long)getpid(), argv[2]);
		return netops(argv[2]);
	}
	if (argc >= 3 && !strcmp(argv[1], "tree"))
		return tree(&argv[2]);
	if (argc >= 3 && !strcmp(argv[1], "seq"))
		return seq(&argv[2]);
	if (argc >= 5 && !strcmp(argv[1], "hold")) {
		if (seed_parse(argv[2], argv[3]))
			return 2;
		return seed_tree(&argv[4], true, true, false);
	}
	if (argc >= 6 && !strcmp(argv[1], "orphan")) {
		if (seed_parse(argv[2], argv[3]) || (strcmp(argv[4], "sess") && strcmp(argv[4], "nosess")))
			return 2;
		return seed_tree(&argv[5], !strcmp(argv[4], "sess"), false, true);
	}
	if (argc == 4 && !strcmp(argv[1], "daemon")) {
		if (seed_parse(argv[2], argv[3]))
			return 2;
		return seed_daemon();
	}
	if (argc == 5 && !strcmp(argv[1], "chain")) {
		int n = atoi(argv[3]);

		if (seed_parse(argv[2], argv[4]) || n < 1 || n > 64)
			return 2;
		return seed_chain(n);
	}
	if (argc == 3 && !strcmp(argv[1], "fileops")) {
		printf("helper abi=%s pid=%ld fileops %s\n", HELPER_ABI, (long)getpid(), argv[2]);
		return fileops(argv[2]);
	}
	if (argc == 4 && !strcmp(argv[1], "churn")) {
		int n = atoi(argv[2]), secs = atoi(argv[3]);

		if (n < 1 || n > 8 || secs < 0 || secs > 3600)
			return 2;
		return churn(n, secs);
	}
	if (argc == 3 && !strcmp(argv[1], "reuse"))
		return reuse(argv[2]);
	if (argc >= 4 && !strcmp(argv[1], "settid")) {
		long want = atol(argv[2]);

		if (want <= 1)
			return 2;
		return settid((pid_t)want, &argv[3]);
	}
	if (argc == 3 && !strcmp(argv[1], "probe")) {
		int secs = atoi(argv[2]);

		if (secs < 1 || secs > 3600)
			return 2;
		life_say("probe");
		fflush(stdout);
		open_stat(secs * 2, 500);
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "mark")) {
		life_mark(argv[2], getpid());
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "threxec"))
		return threxec();
	if (argc == 3 && !strcmp(argv[1], "corrtid")) {
		long t = atol(argv[2]);

		if (t <= 1)
			return 2;
		return corrtid((pid_t)t);
	}
	if (argc != 1) {
		fprintf(stderr, "usage: kis_exec_helper [exec PATH | execargs PATH ARG... | "
			"burst N [PATH] | fileops DIR | netops DIR | tree PATH [ARG...] | "
			"stat PATH... | hold TAG SECS PATH [ARG...] | "
			"orphan TAG SECS sess|nosess PATH [ARG...] | daemon TAG SECS | "
			"chain TAG N SECS | churn N SECS | reuse DIR | settid PID PATH [ARG...] | "
			"probe SECS | threxec | corrtid T | mark NAME | seq OP...]\n");
		return 2;
	}
	printf("helper abi=%s pid=%ld\n", HELPER_ABI, (long)getpid());
	return 0;
}
