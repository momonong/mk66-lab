"""在本機唯讀掃描 GloryFit APK，分別列出型號字串的檔名與內容命中。"""

import argparse
import hashlib
import json
import os
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from zipfile import BadZipFile, ZipFile


MARKERS = ("RB281EAG", "RTL8763EW", "RH266FP", "RTL8762C", "RTL8762D")
NEEDLES = {mark: (mark.encode("ascii"), mark.encode("utf-16le")) for mark in MARKERS}
OVERLAP = max(len(pattern) for patterns in NEEDLES.values() for pattern in patterns) - 1
CHUNK = 128 * 1024


def inspect_group(archive, names):
    """各 worker 開啟獨立成員串流。讀到結尾才接受 ZIP 函式庫的 CRC 結果。"""
    hits = []
    binaries = []
    for name in names:
        pending = set(MARKERS)
        tail = b""
        digest = hashlib.sha256() if name.lower().endswith(".bin") else None
        with archive.open(name) as stream:
            while block := stream.read(CHUNK):
                if digest is not None:
                    digest.update(block)
                if pending:
                    window = tail + block.upper()
                    found = {mark for mark in pending if any(n in window for n in NEEDLES[mark])}
                    hits.extend((mark, name) for mark in found)
                    pending.difference_update(found)
                    tail = window[-OVERLAP:]
        if digest is not None:
            member = archive.getinfo(name)
            binaries.append({"成員": name, "位元組": member.file_size,
                             "ZIP_CRC32": f"{member.CRC:08x}", "SHA256": digest.hexdigest()})
    return hits, binaries


def same_input(before, after):
    return (os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns
            and before.st_size == after.st_size)


def checked_group(path, before, names):
    # 同一個 ZIP 的平行 seek 在部分環境會交錯，各 worker 持有獨立檔案描述元。
    with path.open("rb") as source:
        if not same_input(before, os.fstat(source.fileno())):
            raise ValueError("APK 在掃描期間變動，請以同一份穩定檔案重試")
        with ZipFile(source) as archive:
            return inspect_group(archive, names)


def scan_members(path, before, archive, workers):
    members = [m for m in archive.infolist() if not m.is_dir()]
    names = [m.filename for m in members]
    total = sum(m.file_size for m in members)
    if not names or len(names) != len(set(names)):
        raise ValueError("封存檔為空或含有重名成員")
    if len(names) > 65536 or total > 512 * 1024**2 or any(m.file_size > 128 * 1024**2 for m in members):
        raise ValueError("封存檔超過本工具的離線掃描範圍")
    workers = min(workers, len(names))
    results = {m: {"路徑": sorted(n for n in names if m in n.upper()), "內容": []} for m in MARKERS}
    binaries = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(checked_group, path, before, names[i::workers]) for i in range(workers)]
        for job in jobs:
            hits, bins = job.result()
            for mark, name in hits:
                results[mark]["內容"].append(name)
            binaries.extend(bins)
    for record in results.values():
        record["內容"].sort()
    return {"掃描檔案數": len(names), "解壓位元組": total,
            "線索": results, "bin成員": sorted(binaries, key=lambda entry: entry["成員"])}


def inventory(path, workers=4):
    """比對 ASCII 與 UTF-16LE 固定識別字。檔案讀取不完整或中途被替換時不出具收據。"""
    if not 1 <= workers <= 8:
        raise ValueError("工作數必須介於 1 到 8")
    with path.open("rb") as source:
        before = os.fstat(source.fileno())
        with ZipFile(source) as archive:
            report = scan_members(path, before, archive, workers)
        source.seek(0)
        sha = hashlib.file_digest(source, "sha256").hexdigest()
        after = path.stat()
        if not same_input(before, after):
            raise ValueError("APK 在掃描期間變動，請以同一份穩定檔案重試")
    return {"APK_SHA256": sha, **report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="本機 GloryFit APK 路徑")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=4, help="平行讀取工作數")
    args = parser.parse_args()
    try:
        result = inventory(args.apk, args.workers)
    except (BadZipFile, OSError, EOFError, ValueError, RuntimeError, zlib.error) as error:
        parser.exit(2, f"APK 盤點未完成：{error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
