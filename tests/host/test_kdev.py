"""Phase 0 S3: đổi stat().st_dev (glibc) sang s_dev nhân (MKDEV, quy tắc 22).

Biên dịch chính agent/kdev.h (Phase 2; trước đây tests/target/lsm-smoke/kdev.h) bằng cc của host và so với MKDEV của nhân
(major << 20 | minor). Trong guest chỉ có rootfs 254:0 (major > 0; s3-lsm-smoke đặt target64
ở đó); chroot firmware và /tmp là major 0. Ở đây phủ thêm major/minor > 255."""
import shutil
import subprocess

import pytest

from conftest import ROOT

KDEV_DIR = ROOT / "agent"  # bản chuẩn; tests/target/lsm-smoke/kdev.h chỉ include lại
# (major, minor): đĩa thường, minor > 255, major > 255, anonymous (tmpfs) major 0
VECTORS = [(8, 1), (259, 3), (8, 300), (300, 70000), (0, 25)]

HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include "kdev.h"
int main(int argc, char **argv) {
    for (int i = 1; i + 1 < argc; i += 2) {
        dev_t d = makedev(strtoul(argv[i], 0, 0), strtoul(argv[i + 1], 0, 0));
        printf("%llu %u\n", (unsigned long long)d, kis_kdev_from_st(d));
    }
    return 0;
}
"""


@pytest.fixture(scope="module")
def kdev(tmp_path_factory):
    cc = shutil.which("cc")
    if cc is None:
        pytest.fail("không có cc trên host để biên dịch kdev.h")
    d = tmp_path_factory.mktemp("kdev")
    (d / "h.c").write_text(HARNESS)
    subprocess.run([cc, "-std=gnu11", "-Wall", "-Werror", f"-I{KDEV_DIR}", str(d / "h.c"),
                    "-o", str(d / "h")], check=True)
    args = [str(x) for mn in VECTORS for x in mn]
    out = subprocess.run([str(d / "h"), *args], check=True, capture_output=True, text=True)
    rows = [tuple(map(int, line.split())) for line in out.stdout.splitlines()]
    return dict(zip(VECTORS, rows))


@pytest.mark.parametrize("vec", VECTORS)
def test_kdev_matches_kernel_mkdev(kdev, vec):
    major, minor = vec
    _, k = kdev[vec]
    assert k == (major << 20) | minor


@pytest.mark.parametrize("vec", [v for v in VECTORS if v[0] > 0])
def test_raw_st_dev_differs_from_s_dev(kdev, vec):
    """Âm: so st_dev thô với s_dev thì rule không bao giờ khớp (lý do cần đổi)."""
    raw, k = kdev[vec]
    assert raw != k


def test_tmpfs_major0_is_identical(kdev):
    """Ghi nhận: major 0 (tmpfs/ramfs trong guest) hai mã hóa trùng nhau."""
    raw, k = kdev[(0, 25)]
    assert raw == k == 25
