#!/usr/bin/env python3
"""
avb_attach.py — 为 TWRP 自编 recovery.img 追加 DTB，并重建 sprd 变体 AVB blob + footer。

为什么需要这个脚本（路线 A′）
-----------------------------
本机 trustos 被打补丁，使 vbmeta 验签函数恒返回 MOV W0,#0。但 u-boot 里编进了完整的
libavb（avb_slot_verify.c / avb_footer.c / avb_hash_descriptor.c /
avb_chain_partition_descriptor.c），以下四项是 u-boot 的**纯软件校验，trustos 补丁管不到**：

  1. footer 解析            → ": Error loading footer."
  2. 链描述符公钥比对        → ": Public key used to sign data does not match key
                              in chain partition descriptor."
  3. hash descriptor 摘要    → sha256(salt + image[0:image_size]) 必须匹配
  4. vbmeta header 哈希      → sha256(header + aux) 必须匹配 blob[256:288]

另外：recovery 在顶层 vbmeta 里是 **chain partition descriptor**（rollback_location=2），
只存公钥+rbloc，**不存内容哈希** —— 所以换 recovery 内容不需要重签 vbmeta 分区。
但链式分区自身的 vbmeta flags 必须为 0（u-boot: ": chained vbmeta image has non-zero
flags"），rollback_index / rollback_index_location 也必须是 0/0。

策略：沿用原厂 recovery 的 vbmeta blob（公钥、flags、rollback 全部不动），只重算
image_size / salt / digest / header_hash；signature 保持原厂值（对新镜像必然失效，
但 trustos 恒返 0，不校验）。

用法
----
  # 正常构建后处理
  python3 avb_attach.py -i out/.../recovery.img -o recovery-signed.img \
      --dtb staging/dtb.img --dtbo prebuilt/dtbo.img \
      --blob staging/recovery_vbmeta_blob.bin \
      --footer staging/recovery_avb_footer.bin \
      --pubkey staging/recovery_chain_pubkey.bin

  # golden 回归验证（不需要设备，纯离线）：把原厂镜像剥掉 AVB+DTB 后重建，
  # 产物应与原厂 recovery.bin 在 orig_image_size / digest / header_hash 上完全一致
  python3 avb_attach.py --golden /path/to/stock/recovery.bin ...
"""

import argparse
import hashlib
import os
import struct
import sys

# ---------------------------------------------------------------- 常量 ----
PART_SIZE_DEFAULT = 41943040        # recovery 分区 40 MB（s108.xml: recovery=40）
DTB_SIZE_EXPECTED = 131072          # staging/dtb.img 长度
BLOB_SIZE_EXPECTED = 2112
FOOTER_SIZE = 64
STOCK_OS_VERSION = 0x1200014B       # Android 9.0.0 / 2020-11
STOCK_DIGEST = bytes.fromhex(
    "9cdcee7049c8140e8d2870321bbd984ebc9363baba35c5e2b4deec2119f11e33")
STOCK_ORIG_IMAGE_SIZE = 23791616

# boot_img_hdr 字段偏移（AOSP：v0=1632B，v1=+16=1648B，v2=+12=1660B）
H_MAGIC = 0
H_KERNEL_SIZE = 8
H_PAGE_SIZE = 36
H_HEADER_VERSION = 40
H_OS_VERSION = 44
H_RD_SIZE = 16
H_RECOVERY_DTBO_SIZE = 1632         # v1
H_RECOVERY_DTBO_OFFSET = 1636       # v1, u64（4 字节对齐处，非 8 对齐）
H_HEADER_SIZE = 1644                # v1
H_DTB_SIZE = 1648                   # v2 字段，厂商塞进了声明为 v1 的头
H_DTB_OFFSET = 1652                 # v2 字段（u64，同样非 8 对齐）

# AvbVBMetaImageHeader —— sprd 变体，release_string 在偏移 128（标准是 80）
V_AUTH_SIZE = 16
V_AUX_SIZE = 24
V_ALGORITHM = 28
V_HASH_SIZE = 44
V_SIG_OFFSET = 52
V_SIG_SIZE = 60
V_PK_OFFSET = 68
V_PK_SIZE = 76
V_PKMD_OFFSET = 84
V_DESC_SIZE = 108
V_ROLLBACK_INDEX = 112              # u64
V_FLAGS = 120
V_RBLOC = 124
V_RELEASE = 128
V_HEADER_LEN = 256

# AvbFooter
F_MAGIC = 0
F_ORIG_IMAGE_SIZE = 12              # u64
F_VBMETA_OFFSET = 20                # u64
F_VBMETA_SIZE = 32                  # u32

# AvbHashDescriptor body（厂商重排布局，相对 descriptor body 起点）
D_IMAGE_SIZE = 0                    # u64
D_HASH_ALGO = 8                     # char[32]
D_NAME_LEN = 40                     # u32
D_SALT_LEN = 44                     # u32
D_DIGEST_LEN = 48                   # u32
D_RESERVED = 52                     # uint8[64]
D_NAME = 116


def die(msg):
    print("FATAL: %s" % msg, file=sys.stderr)
    sys.exit(1)


def info(msg):
    print("[avb] %s" % msg)


def align_up(v, a):
    return (v + a - 1) // a * a


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def u64(b, off):
    return struct.unpack_from("<Q", b, off)[0]


# AVB 的所有结构体字段都是**大端**（boot_img_hdr 则是小端）—— 两套读取器不要混用
def be32(b, off):
    return struct.unpack_from(">I", b, off)[0]


def be64(b, off):
    return struct.unpack_from(">Q", b, off)[0]


# ------------------------------------------------- blob 结构自解析 ----
class BlobLayout:
    """从 blob 自身读出各段偏移，避免把 sprd 变体布局硬编码死。"""

    def __init__(self, blob):
        if len(blob) < V_HEADER_LEN:
            die("blob 太短: %d" % len(blob))
        self.auth_size = be32(blob, V_AUTH_SIZE)
        self.aux_size = be32(blob, V_AUX_SIZE)
        self.algorithm = be32(blob, V_ALGORITHM)
        self.hash_size = be32(blob, V_HASH_SIZE)
        self.sig_off = be32(blob, V_SIG_OFFSET)
        self.sig_size = be32(blob, V_SIG_SIZE)
        self.pk_off = be32(blob, V_PK_OFFSET)
        self.pk_size = be32(blob, V_PK_SIZE)
        self.pkmd_off = be32(blob, V_PKMD_OFFSET)
        self.desc_size = be32(blob, V_DESC_SIZE)
        self.rollback = be64(blob, V_ROLLBACK_INDEX)
        self.flags = be32(blob, V_FLAGS)
        self.rbloc = be32(blob, V_RBLOC)

        self.aux_start = V_HEADER_LEN + self.auth_size
        self.total = V_HEADER_LEN + self.auth_size + self.aux_size
        # auth 块布局 = hash[hash_size] || signature[sig_size] || pkmd
        # 所以 hash 在 auth 起点(=256)，signature 在 256+sig_off(=288)
        self.hash_at = V_HEADER_LEN
        self.sig_at = V_HEADER_LEN + self.sig_off
        self.pk_at = self.aux_start + self.pk_off
        self.desc_at = self.aux_start                       # desc_off == 0

        if len(blob) != self.total:
            die("blob 长度 %d != 256+auth(%d)+aux(%d)=%d"
                % (len(blob), self.auth_size, self.aux_size, self.total))

        # 第一个 descriptor 必须是 hash descriptor(tag=2)，且 name=="recovery"
        tag = be64(blob, self.desc_at)
        num_bytes = be64(blob, self.desc_at + 8)
        if tag != 2:
            die("descriptor tag=%d，期望 2 (hash)" % tag)
        body = self.desc_at + 16
        self.body = body
        self.d_image_size_at = body + D_IMAGE_SIZE
        name_len = be32(blob, body + D_NAME_LEN)
        self.salt_len = be32(blob, body + D_SALT_LEN)
        self.digest_len = be32(blob, body + D_DIGEST_LEN)
        self.name = bytes(blob[body + D_NAME: body + D_NAME + name_len])
        self.d_salt_at = body + D_NAME + name_len
        self.d_digest_at = self.d_salt_at + self.salt_len
        # num_bytes 是 body 长度（不含 16 字节 AvbDescriptor 头），
        # 实测 192 = (digest_at-body) 156 + digest_len 32 + 4 字节尾部填充
        computed_body = (self.d_digest_at - body) + self.digest_len
        if num_bytes < computed_body or num_bytes - computed_body > 8:
            info("warning: descriptor num_bytes=%d 与推算 body=%d 不符，请人工复核"
                 % (num_bytes, computed_body))
        else:
            info("descriptor num_bytes=%d（body %d + 尾部填充 %d）✓"
                 % (num_bytes, computed_body, num_bytes - computed_body))

    def dump(self):
        info("blob: auth=%d aux=%d alg=%d hash_size=%d sig=%d@%d pk=%d@%d desc_size=%d"
             % (self.auth_size, self.aux_size, self.algorithm, self.hash_size,
                self.sig_size, self.sig_off, self.pk_size, self.pk_off, self.desc_size))
        info("blob: flags=%d rollback_index=%d rollback_index_location=%d  (链式分区必须全 0)"
             % (self.flags, self.rollback, self.rbloc))
        info("blob: descriptor name=%r salt_len=%d digest_len=%d"
             % (self.name.decode("ascii", "replace"), self.salt_len, self.digest_len))
        info("blob: 绝对偏移 image_size@%d salt@%d digest@%d pubkey@%d header_hash@%d"
             % (self.d_image_size_at, self.d_salt_at, self.d_digest_at,
                self.pk_at, self.hash_at))


def parse_footer(f):
    if len(f) != FOOTER_SIZE:
        die("footer 长度 %d != 64" % len(f))
    if f[0:4] != b"AVBf":
        die("footer magic 不是 AVBf: %r" % f[0:4])
    return {
        "orig_image_size": be64(f, F_ORIG_IMAGE_SIZE),
        "vbmeta_offset": be64(f, F_VBMETA_OFFSET),
        "vbmeta_size": be32(f, F_VBMETA_SIZE),
    }


# ------------------------------------------------------------- 主流程 ----
def attach(img, dtb, dtbo, blob, footer_tmpl, pubkey, part_size,
           random_salt=False, force_os_version=False, expect_dtbo_size=None):
    """img: bytearray，mkbootimg 产出的 recovery.img（可能已含 recovery_dtbo）。
       返回 bytearray，长度恰为 part_size。"""

    if img[0:8] != b"ANDROID!":
        die("输入镜像 magic 不是 ANDROID!: %r" % bytes(img[0:8]))
    page_size = u32(img, H_PAGE_SIZE)
    header_version = u32(img, H_HEADER_VERSION)
    header_size = u32(img, H_HEADER_SIZE)
    kernel_size = u32(img, H_KERNEL_SIZE)
    os_version = u32(img, H_OS_VERSION)

    info("输入: page_size=%d header_version=%d header_size=%d kernel_size=%d os_version=0x%08x"
         % (page_size, header_version, header_size, kernel_size, os_version))

    if page_size <= 0 or page_size > 16384:
        die("page_size 不合理: %d" % page_size)
    if header_version != 1:
        die("header_version=%d，本机必须是 1（厂商把 v2 的 dtb_size/dtb_offset 塞进了 v1 头，"
            "改成 2 会让 header_size 变 1660 并改变 mkbootimg 行为）" % header_version)
    if header_size != 1648:
        die("header_size=%d，期望 1648" % header_size)
    if os_version != STOCK_OS_VERSION and force_os_version:
        info("os_version 0x%08x != 原厂 0x%08x，强制改写"
             % (os_version, STOCK_OS_VERSION))
        struct.pack_into("<I", img, H_OS_VERSION, STOCK_OS_VERSION)
        os_version = STOCK_OS_VERSION
    elif os_version != STOCK_OS_VERSION:
        info("warning: os_version 0x%08x != 原厂 0x%08x（用 --force-os-version 可强制对齐）"
             % (os_version, STOCK_OS_VERSION))

    # --- 1) recovery_dtbo：构建系统可能已经追加了，自检后决定是否自己追加 ---
    rdto_size = u32(img, H_RECOVERY_DTBO_SIZE)
    rdto_off = u64(img, H_RECOVERY_DTBO_OFFSET)
    if rdto_size != 0:
        info("recovery_dtbo 已由构建系统追加: size=%d offset=%d，跳过" % (rdto_size, rdto_off))
        if dtbo is not None and rdto_size != len(dtbo):
            info("warning: 镜像内 recovery_dtbo_size=%d 与 prebuilt/dtbo.img=%d 不一致"
                 % (rdto_size, len(dtbo)))
        end_of_payload = rdto_off + rdto_size
    else:
        if dtbo is None:
            die("镜像里没有 recovery_dtbo，且未提供 --dtbo。本机 recovery 必须内嵌 dtbo "
                "(原厂 recovery_dtbo_size=7553)，否则 u-boot 的 load_and_merge_dtbo 会失败")
        # ramdisk 之后的第一个页边界
        rd_size = u32(img, H_RD_SIZE)
        hdr_pages = align_up(header_size, page_size) // page_size
        k_pages = align_up(kernel_size, page_size) // page_size
        r_pages = align_up(rd_size, page_size) // page_size if rd_size else 0
        rdto_off = (hdr_pages + k_pages + r_pages) * page_size
        rdto_size = len(dtbo)
        info("追加 recovery_dtbo: size=%d offset=%d (页 %d)"
             % (rdto_size, rdto_off, rdto_off // page_size))
        if len(img) < rdto_off:
            img.extend(b"\x00" * (rdto_off - len(img)))
        elif len(img) > rdto_off:
            die("镜像长度 %d 已超过 recovery_dtbo 目标偏移 %d，布局与预期不符"
                % (len(img), rdto_off))
        img[rdto_off:rdto_off + rdto_size] = dtbo
        struct.pack_into("<I", img, H_RECOVERY_DTBO_SIZE, rdto_size)
        struct.pack_into("<Q", img, H_RECOVERY_DTBO_OFFSET, rdto_off)
        end_of_payload = rdto_off + rdto_size

    if expect_dtbo_size is not None and rdto_size != expect_dtbo_size:
        die("recovery_dtbo_size=%d，期望 %d" % (rdto_size, expect_dtbo_size))

    # --- 2) 追加 DTB ---
    if len(dtb) != DTB_SIZE_EXPECTED:
        die("--dtb 长度 %d != %d（原厂 recovery 内嵌的 DTB 恰好 131072 B，"
            "即 dtb 分区前 128KB：外层 SPRD 头 + 内层 FDT d00dfeed@0x800）"
            % (len(dtb), DTB_SIZE_EXPECTED))
    dtb_off = align_up(end_of_payload, page_size)
    info("追加 DTB: size=%d offset=%d (页 %d)" % (len(dtb), dtb_off, dtb_off // page_size))
    if len(img) < dtb_off:
        img.extend(b"\x00" * (dtb_off - len(img)))
    elif len(img) > dtb_off:
        die("镜像长度 %d 已超过 DTB 目标偏移 %d" % (len(img), dtb_off))
    img[dtb_off:dtb_off + len(dtb)] = dtb
    struct.pack_into("<I", img, H_DTB_SIZE, len(dtb))
    struct.pack_into("<Q", img, H_DTB_OFFSET, dtb_off)   # u64 在 4 字节对齐处，强写

    s1 = dtb_off + len(dtb)                              # orig_image_size
    if s1 % page_size != 0:
        die("orig_image_size %d 未按 page_size %d 对齐" % (s1, page_size))
    info("orig_image_size (S1) = %d = 0x%x" % (s1, s1))
    if s1 + BLOB_SIZE_EXPECTED + FOOTER_SIZE > part_size:
        die("镜像 %d + blob + footer 超出分区大小 %d" % (s1, part_size))

    # --- 3) 重建 vbmeta blob ---
    lay = BlobLayout(blob)
    lay.dump()
    if lay.flags != 0 or lay.rollback != 0 or lay.rbloc != 0:
        die("链式分区要求 flags=0 rollback_index=0 rollback_index_location=0，"
            "实测 %d/%d/%d —— u-boot 会报 "
            '"chained vbmeta image has non-zero flags"'
            % (lay.flags, lay.rollback, lay.rbloc))
    if lay.name != b"recovery":
        die("descriptor name=%r，期望 b'recovery'" % lay.name)
    if pubkey is not None and bytes(blob[lay.pk_at:lay.pk_at + lay.pk_size]) != pubkey:
        die("blob 内公钥 != recovery_chain_pubkey.bin。u-boot 会报 "
            '"Public key used to sign data does not match key in chain partition descriptor"')
    info("公钥校验通过: sha256=%s"
         % hashlib.sha256(bytes(blob[lay.pk_at:lay.pk_at + lay.pk_size])).hexdigest())

    if random_salt:
        salt = os.urandom(lay.salt_len)
        info("使用随机 salt: %s" % salt.hex())
    else:
        salt = bytes(blob[lay.d_salt_at:lay.d_salt_at + lay.salt_len])
        info("沿用模板 salt: %s" % salt.hex())

    digest = hashlib.sha256(salt + bytes(img[0:s1])).digest()
    if len(digest) != lay.digest_len:
        die("digest 长度 %d != descriptor digest_len %d" % (len(digest), lay.digest_len))

    struct.pack_into(">Q", blob, lay.d_image_size_at, s1)
    blob[lay.d_salt_at:lay.d_salt_at + lay.salt_len] = salt
    blob[lay.d_digest_at:lay.d_digest_at + lay.digest_len] = digest

    # header hash = sha256(header || aux)，存于 auth.hash
    header_hash = hashlib.sha256(
        bytes(blob[0:V_HEADER_LEN])
        + bytes(blob[lay.aux_start:lay.aux_start + lay.aux_size])).digest()
    blob[lay.hash_at:lay.hash_at + lay.hash_size] = header_hash
    info("image_size=%d" % s1)
    info("digest     = %s" % digest.hex())
    info("header_hash= %s" % header_hash.hex())
    info("signature  = 保持原厂值（对新镜像必然失效；trustos 恒返 0，不校验）")

    # --- 4) footer ---
    vbmeta_offset = align_up(s1, 4096)                   # 原厂实测按 4096 对齐
    footer = bytearray(footer_tmpl)
    struct.pack_into(">Q", footer, F_ORIG_IMAGE_SIZE, s1)
    struct.pack_into(">Q", footer, F_VBMETA_OFFSET, vbmeta_offset)
    struct.pack_into(">I", footer, F_VBMETA_SIZE, len(blob))
    info("footer: orig_image_size=%d vbmeta_offset=%d(0x%x) vbmeta_size=%d"
         % (s1, vbmeta_offset, vbmeta_offset, len(blob)))

    # --- 5) 拼装 ---
    out = bytearray(img[0:s1])
    out.extend(b"\x00" * (vbmeta_offset - s1))
    out.extend(blob)
    tail = part_size - FOOTER_SIZE - len(out)
    if tail < 0:
        die("blob 末尾 %d 超过 footer 起点 %d" % (len(out), part_size - FOOTER_SIZE))
    out.extend(b"\x00" * tail)
    out.extend(footer)
    if len(out) != part_size:
        die("产出长度 %d != 分区大小 %d" % (len(out), part_size))
    info("产出 %d B, md5=%s" % (len(out), hashlib.md5(bytes(out)).hexdigest()))
    return out, {
        "s1": s1, "vbmeta_offset": vbmeta_offset, "salt": salt,
        "digest": digest, "header_hash": header_hash,
    }


# ------------------------------------------------------- golden 模式 ----
def build_golden_inputs(stock, blob_tmpl, footer_tmpl):
    """把原厂 recovery.bin 剥成两种「构建系统产出」形态，用于回归验证。"""
    f = parse_footer(footer_tmpl)
    lay = BlobLayout(bytes(blob_tmpl))
    s1 = f["orig_image_size"]
    vbo = f["vbmeta_offset"]

    if stock[0:8] != b"ANDROID!":
        die("stock 镜像 magic 不是 ANDROID!")
    dtb_size = u32(stock, H_DTB_SIZE)
    dtb_off = u64(stock, H_DTB_OFFSET)
    rd_size = u32(stock, H_RECOVERY_DTBO_SIZE)
    rd_off = u64(stock, H_RECOVERY_DTBO_OFFSET)
    info("stock: S1=%d vbmeta_offset=%d | dtb %d@%d | recovery_dtbo %d@%d"
         % (s1, vbo, dtb_size, dtb_off, rd_size, rd_off))
    if dtb_size == 0:
        die("stock 镜像 dtb_size=0 —— 这不是 recovery.bin（boot.bin 才是不带 DTB 的）")
    if dtb_off + dtb_size != s1:
        die("stock 布局不自洽: dtb_off(%d)+dtb_size(%d) != S1(%d)"
            % (dtb_off, dtb_size, s1))
    if vbo + lay.aux_size + lay.auth_size + V_HEADER_LEN > len(stock):
        die("stock 长度不足以容纳 vbmeta_offset")

    dtb = bytes(stock[dtb_off:dtb_off + dtb_size])
    dtbo = bytes(stock[rd_off:rd_off + rd_size])

    # A: 构建系统已追加 recovery_dtbo，未追加 DTB
    a = bytearray(stock[0:dtb_off])
    struct.pack_into("<I", a, H_DTB_SIZE, 0)
    struct.pack_into("<Q", a, H_DTB_OFFSET, 0)

    # B: recovery_dtbo 与 DTB 都未追加
    b = bytearray(stock[0:rd_off])
    struct.pack_into("<I", b, H_RECOVERY_DTBO_SIZE, 0)
    struct.pack_into("<Q", b, H_RECOVERY_DTBO_OFFSET, 0)
    struct.pack_into("<I", b, H_DTB_SIZE, 0)
    struct.pack_into("<Q", b, H_DTB_OFFSET, 0)

    stock_blob = bytes(stock[vbo:vbo + V_HEADER_LEN + lay.auth_size + lay.aux_size])
    stock_footer = bytes(stock[len(stock) - FOOTER_SIZE:])
    return a, b, dtb, dtbo, stock_blob, stock_footer


def main():
    ap = argparse.ArgumentParser(
        description="追加 DTB 并重建 sprd 变体 AVB blob+footer（路线 A′）")
    ap.add_argument("-i", "--input", help="mkbootimg 产出的 recovery.img")
    ap.add_argument("-o", "--output", help="输出路径")
    ap.add_argument("--dtb", help="DTB 镜像（staging/dtb.img, 131072 B）")
    ap.add_argument("--dtbo", help="prebuilt/dtbo.img（7553 B），仅当构建系统未追加时需要")
    ap.add_argument("--blob", required=True, help="原厂 recovery vbmeta blob（2112 B）")
    ap.add_argument("--footer", required=True, help="原厂 AvbFooter（64 B）")
    ap.add_argument("--pubkey", help="原厂 recovery chain 公钥（1032 B），用于校验 blob 未被篡改")
    ap.add_argument("--partition-size", type=int, default=PART_SIZE_DEFAULT)
    ap.add_argument("--random-salt", action="store_true",
                    help="生成随机 salt（默认沿用模板 salt，便于复现）")
    ap.add_argument("--force-os-version", action="store_true",
                    help="os_version 不是 0x1200014b 时强制改写")
    ap.add_argument("--golden", metavar="STOCK_RECOVERY_BIN",
                    help="回归验证模式：用原厂镜像构造两组输入，验证脚本能精确复现原厂 AVB")
    args = ap.parse_args()

    blob_tmpl = bytearray(open(args.blob, "rb").read())
    footer_tmpl = bytearray(open(args.footer, "rb").read())
    pubkey = open(args.pubkey, "rb").read() if args.pubkey else None

    if pubkey is not None and len(pubkey) != 1032:
        die("--pubkey 长度 %d != 1032" % len(pubkey))

    if args.golden:
        stock = open(args.golden, "rb").read()
        info("=== golden 回归验证: %s (%d B) ===" % (args.golden, len(stock)))
        a, b, dtb, dtbo, stock_blob, stock_footer = build_golden_inputs(
            stock, blob_tmpl, footer_tmpl)

        if stock_blob != bytes(blob_tmpl):
            die("模板 blob 与原厂镜像内 blob 不一致 —— staging 素材过期了？")
        if stock_footer != bytes(footer_tmpl):
            die("模板 footer 与原厂镜像内 footer 不一致 —— staging 素材过期了？")
        info("staging 模板 blob/footer 与原厂镜像内嵌值逐字节一致 ✓")

        fails = 0
        for label, img, dtbo_arg in (("A: dtbo 已在镜像内", a, None),
                                     ("B: dtbo 需脚本追加", b, dtbo)):
            info("--- 用例 %s ---" % label)
            img_copy = bytearray(img)
            out, r = attach(img_copy, dtb, dtbo_arg, bytearray(blob_tmpl),
                            bytearray(footer_tmpl), pubkey, args.partition_size)

            ok_s1 = r["s1"] == STOCK_ORIG_IMAGE_SIZE
            ok_dig = r["digest"] == STOCK_DIGEST
            ref_blob_off = r["vbmeta_offset"]
            ref = bytes(stock[ref_blob_off:ref_blob_off + len(blob_tmpl)])
            got = bytes(out[ref_blob_off:ref_blob_off + len(blob_tmpl)])
            ok_blob = got == ref
            # header hash 存于 auth 块起点 blob[256:288]，覆盖 header(0:256) + aux
            hh = hashlib.sha256(got[0:V_HEADER_LEN]
                                + got[V_HEADER_LEN + be32(got, V_AUTH_SIZE):]).digest()
            ok_hh = hh == got[V_HEADER_LEN:V_HEADER_LEN + 32]
            ref_hdr = bytearray(stock[0:r["s1"]])
            got_hdr = bytearray(out[0:r["s1"]])
            ok_body = got_hdr[1648:] == ref_hdr[1648:]   # 头部之后的 payload
            diffs = []
            for name, off, fmt in (("kernel_size", H_KERNEL_SIZE, "<I"),
                                   ("rd_size", H_RD_SIZE, "<I"),
                                   ("page_size", H_PAGE_SIZE, "<I"),
                                   ("header_version", H_HEADER_VERSION, "<I"),
                                   ("os_version", H_OS_VERSION, "<I"),
                                   ("recovery_dtbo_size", H_RECOVERY_DTBO_SIZE, "<I"),
                                   ("recovery_dtbo_offset", H_RECOVERY_DTBO_OFFSET, "<Q"),
                                   ("header_size", H_HEADER_SIZE, "<I"),
                                   ("dtb_size", H_DTB_SIZE, "<I"),
                                   ("dtb_offset", H_DTB_OFFSET, "<Q")):
                gv = struct.unpack_from(fmt, got_hdr, off)[0]
                rv = struct.unpack_from(fmt, ref_hdr, off)[0]
                if gv != rv:
                    diffs.append("%s: got %d want %d" % (name, gv, rv))
            ok_hdr = not diffs

            fo = bytes(out[len(out) - FOOTER_SIZE:])
            ref_fo = bytes(stock[len(stock) - FOOTER_SIZE:])
            ok_footer = fo == ref_fo
            ok_len = len(out) == len(stock)
            ok_bytes = bytes(out) == stock

            for nm, ok in (("orig_image_size == 23791616", ok_s1),
                           ("digest == 原厂", ok_dig),
                           ("header_hash 自洽", ok_hh),
                           ("vbmeta blob 与原厂逐字节一致", ok_blob),
                           ("footer 与原厂逐字节一致", ok_footer),
                           ("头部字段全部一致", ok_hdr),
                           ("payload 与原厂逐字节一致", ok_body),
                           ("总长度 == 41943040", ok_len),
                           ("整镜像与原厂 recovery.bin 逐字节相同", ok_bytes)):
                print("    [%s] %s" % ("PASS" if ok else "FAIL", nm))
                if not ok:
                    fails += 1
            for d in diffs:
                print("         diff: %s" % d)

        if fails:
            die("golden 验证失败 %d 项 —— 脚本逻辑不可信，禁止用于自编镜像" % fails)
        info("=== golden 验证全部通过：脚本能逐字节复现原厂 recovery.bin ===")
        return

    if not args.input or not args.output or not args.dtb:
        ap.error("非 golden 模式需要 -i / -o / --dtb")

    img = bytearray(open(args.input, "rb").read())
    dtb = open(args.dtb, "rb").read()
    dtbo = open(args.dtbo, "rb").read() if args.dtbo else None
    out, r = attach(img, dtb, dtbo, blob_tmpl, footer_tmpl, pubkey,
                    args.partition_size, args.random_salt, args.force_os_version)
    with open(args.output, "wb") as fh:
        fh.write(out)
    info("已写出 %s (%d B)" % (args.output, len(out)))


if __name__ == "__main__":
    main()
