"""Dual-channel external ST compiler (RuSTy plc/plc.exe) setup & verification wizard.

Aligns with the v1.1 commercial licensing strategy:
  - Main commercial installer stays free of LGPL/GPL compiler binaries.
  - Users can install via:
      1. Offline bundle auto-detection (--offline-dir, looking for plc/plc.exe or archive)
      2. Online verified download (--url https://... --sha256 <hex>)
      3. Custom path override via environment variable GK_PLC_EXE (free replacement)

Usage:
    python tools/setup_compiler.py --status
    python tools/setup_compiler.py --offline-dir E:\\bundle --sha256 <expected_sha256>
    python tools/setup_compiler.py --url https://example.com/plc.exe --sha256 <expected_sha256>
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import compiler_probe  # noqa: E402

LICENSE_NOTICE = (
    "开源许可提示：RuSTy (plc / plc.exe) 为独立外部编译器子进程，遵循 LGPL/GPL 协议"
    "（来源：https://github.com/PLC-lang/rusty）。\n"
    "您可随时通过环境变量 GK_PLC_EXE 指向自行编译或替换的版本。"
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _target_name() -> str:
    return "plc.exe" if sys.platform == "win32" else "plc"


def _verify_hash(path: Path, expected_sha256: str | None) -> None:
    actual = _sha256_file(path).lower()
    if expected_sha256:
        want = expected_sha256.strip().lower()
        if actual != want:
            raise ValueError(f"SHA-256 校验失败：期望 {want}，实际 {actual}（已中止安装）")


def _extract_compiler_from_archive(archive: Path, dest_dir: Path, target_name: str) -> Path:
    names_wanted = {target_name.lower(), "iec61131std.dll"}
    found_bin: Path | None = None
    low = archive.name.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if ".." in info.filename or info.filename.startswith(("/", "\\")):
                    raise ValueError(f"压缩包含非法路径：{info.filename!r}")
                base = Path(info.filename).name.lower()
                if base in names_wanted and not info.is_dir():
                    out_p = dest_dir / Path(info.filename).name
                    with zf.open(info) as src, out_p.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if base == target_name.lower():
                        found_bin = out_p
    elif low.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive, "r:*") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                if ".." in m.name or m.name.startswith(("/", "\\")):
                    raise ValueError(f"压缩包含非法路径：{m.name!r}")
                base = Path(m.name).name.lower()
                if base in names_wanted:
                    src = tf.extractfile(m)
                    if src is None:
                        continue
                    out_p = dest_dir / Path(m.name).name
                    with src, out_p.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if base == target_name.lower():
                        found_bin = out_p
    else:
        raise ValueError(f"不支持的离线包格式：{archive.name}")
    if found_bin is None:
        raise FileNotFoundError(f"离线包 {archive.name} 中未找到 {target_name}")
    return found_bin


def _install_from_offline(offline_dir: Path, target_dir: Path, expected_sha256: str | None) -> Path:
    tname = _target_name()
    direct = offline_dir / tname
    if direct.is_file():
        _verify_hash(direct, expected_sha256)
        target_dir.mkdir(parents=True, exist_ok=True)
        dest = target_dir / tname
        tmp = target_dir / (tname + ".installing")
        shutil.copy2(direct, tmp)
        os.replace(tmp, dest)
        dll = offline_dir / "iec61131std.dll"
        if dll.is_file() and sys.platform == "win32":
            shutil.copy2(dll, target_dir / "iec61131std.dll")
        if os.name != "nt":
            os.chmod(dest, 0o755)
        return dest

    archives = sorted(
        p
        for p in offline_dir.iterdir()
        if p.is_file()
        and ("compiler" in p.name.lower() or "rusty" in p.name.lower() or "plc" in p.name.lower())
        and p.name.lower().endswith((".zip", ".tar.gz", ".tgz"))
    )
    if not archives:
        raise FileNotFoundError(f"在 {offline_dir} 中未找到 {tname} 或离线编译器组件包（*.zip/*.tar.gz）")
    with tempfile.TemporaryDirectory(prefix="gk-comp-off-") as td:
        tmp_dir = Path(td)
        extracted = _extract_compiler_from_archive(archives[0], tmp_dir, tname)
        _verify_hash(extracted, expected_sha256)
        target_dir.mkdir(parents=True, exist_ok=True)
        dest = target_dir / tname
        shutil.copy2(extracted, dest)
        dll = tmp_dir / "iec61131std.dll"
        if dll.is_file() and sys.platform == "win32":
            shutil.copy2(dll, target_dir / "iec61131std.dll")
        if os.name != "nt":
            os.chmod(dest, 0o755)
        return dest


def _download_verified(url: str, target_dir: Path, expected_sha256: str) -> Path:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme.lower() != "https" and not (
        parsed.scheme.lower() == "http" and host in ("127.0.0.1", "localhost", "::1")
    ):
        raise ValueError("在线下载仅允许 https://（或本机 localhost 调试源）")
    if not expected_sha256 or len(expected_sha256.strip()) != 64:
        raise ValueError("在线下载必须提供完整的 64 位 --sha256 校验值")

    tname = _target_name()
    with tempfile.TemporaryDirectory(prefix="gk-comp-dl-") as td:
        tmp_dir = Path(td)
        suffix = Path(parsed.path).name or tname
        dl_path = tmp_dir / suffix
        with urllib.request.urlopen(url, timeout=60) as resp, dl_path.open("wb") as out:  # noqa: S310
            shutil.copyfileobj(resp, out)
        if suffix.lower().endswith((".zip", ".tar.gz", ".tgz")):
            extracted = _extract_compiler_from_archive(dl_path, tmp_dir, tname)
            _verify_hash(extracted, expected_sha256)
            src_bin = extracted
        else:
            _verify_hash(dl_path, expected_sha256)
            src_bin = dl_path
        target_dir.mkdir(parents=True, exist_ok=True)
        dest = target_dir / tname
        tmp = target_dir / (tname + ".installing")
        shutil.copy2(src_bin, tmp)
        os.replace(tmp, dest)
        dll = tmp_dir / "iec61131std.dll"
        if dll.is_file() and sys.platform == "win32":
            shutil.copy2(dll, target_dir / "iec61131std.dll")
        if os.name != "nt":
            os.chmod(dest, 0o755)
        return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="gongkong 外部 ST 编译器（RuSTy plc）双通道安装与校验工具")
    parser.add_argument("--status", action="store_true", help="仅检查当前编译器状态与 SHA-256")
    parser.add_argument("--offline-dir", type=Path, help="从离线目录自动识别 plc/plc.exe 或组件包")
    parser.add_argument("--url", help="从 HTTPS 地址下载独立编译器组件并校验 SHA-256")
    parser.add_argument("--sha256", help="预期 64 位 SHA-256 哈希值（在线模式必填）")
    parser.add_argument("--dest", type=Path, default=ROOT / "bin", help="安装目标目录（默认项目 bin/）")
    args = parser.parse_args(argv)

    print(LICENSE_NOTICE)
    print("-" * 60)

    if args.offline_dir:
        dest = _install_from_offline(args.offline_dir, args.dest, args.sha256)
        print(f"[OK] 已从离线目录安装：{dest}")
        print(f"     SHA-256: {_sha256_file(dest)}")
        return 0
    if args.url:
        dest = _download_verified(args.url, args.dest, args.sha256 or "")
        print(f"[OK] 已下载并校验安装：{dest}")
        print(f"     SHA-256: {_sha256_file(dest)}")
        return 0

    comp = compiler_probe.find_compiler(ROOT)
    st = compiler_probe.compiler_status(comp)
    print(f"编译器路径：{st.get('path')}")
    print(f"可用状态　：{'OK' if st.get('ok') else '不可用 (' + str(st.get('reason')) + ')'}")
    if st.get("sha256"):
        print(f"SHA-256　：{st['sha256']}")
    if not st.get("ok"):
        print(f"安装建议　：{st.get('install_hint') or compiler_probe.INSTALL_HINT}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
