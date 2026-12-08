"""以顯存餘量保護離線圖像和開發板 CRC 比對。"""

import argparse
import binascii
import ctypes as ct
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

from scripts.rtl_image_info import _crc16_arc


MIN_FREE_MIB = 2048
WIDTH, HEIGHT = 240, 280
BASE_WORD, FIRST_ROW_WORD = 0x2300, 0x2301
SAMPLE_BYTES = 65140
CRC_OFFSET, PAYLOAD_OFFSET = 816, 1536
TEMPORARY_CUDA_FAILURE = 75


class CudaCapacity(RuntimeError):
    """可以交給 CPU 完成的 CUDA 可用性或顯存限制。"""


def free_mib():
    try:
        result = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, check=True, timeout=5,
        )
        values = result.stdout.split()
        if len(values) != 1:
            raise ValueError
        return int(values[0])
    except (OSError, subprocess.SubprocessError, ValueError):
        raise CudaCapacity("無法確認單張 CUDA GPU 的可用顯存") from None


def try_cuda(run_cuda):
    if run_cuda is None:
        return None, "本次使用 CPU"
    try:
        available = free_mib()
        if available < MIN_FREE_MIB:
            raise CudaCapacity(f"GPU 可用 {available} MiB，低於保留門檻 {MIN_FREE_MIB} MiB")
        return run_cuda(), None
    except CudaCapacity as exc:
        return None, str(exc)


def row_batches(rows_per_chunk):
    if not 1 <= rows_per_chunk <= HEIGHT:
        raise ValueError(f"每批列數須在 1 到 {HEIGHT} 之間")
    for row in range(0, HEIGHT, rows_per_chunk):
        yield row, min(rows_per_chunk, HEIGHT - row)


def cuda_call(driver, name, *args):
    status = getattr(driver, name)(*args)
    if status in (2, 46, 100):
        reason = "顯存不足" if status == 2 else "裝置暫不可用"
        raise CudaCapacity(f"{name} 回報{reason}（{status}）")
    if status:
        raise RuntimeError(f"{name} 回報 CUDA 錯誤 {status}")


def cuda_image(rows_per_chunk):
    # 先驗證批量。每次啟動最多配置一批掃描列，並反覆使用同一片顯存。
    batches = list(row_batches(rows_per_chunk))
    try:
        driver = ct.CDLL("libcuda.so.1")
    except OSError:
        raise CudaCapacity("這個 Python 執行環境無法載入 CUDA 驅動") from None
    device, context, memory = ct.c_int(), ct.c_void_p(), ct.c_uint64()
    cuda_call(driver, "cuInit", 0)
    cuda_call(driver, "cuDeviceGet", ct.byref(device), 0)
    cuda_call(driver, "cuDevicePrimaryCtxRetain", ct.byref(context), device)
    try:
        cuda_call(driver, "cuCtxSetCurrent", context)
        available, total = ct.c_size_t(), ct.c_size_t()
        cuda_call(driver, "cuMemGetInfo_v2", ct.byref(available), ct.byref(total))
        capacity = rows_per_chunk * WIDTH * 2
        if available.value < capacity:
            raise CudaCapacity("CUDA 初始化後的剩餘顯存不足一批掃描列")
        cuda_call(driver, "cuMemAlloc_v2", ct.byref(memory), ct.c_size_t(capacity))
        try:
            output = bytearray()
            chunk = ct.create_string_buffer(capacity)
            for row, count in batches:
                pixels = count * WIDTH
                cuda_call(driver, "cuMemsetD16_v2", memory, ct.c_ushort(BASE_WORD), ct.c_size_t(pixels))
                if row == 0:
                    cuda_call(driver, "cuMemsetD16_v2", memory, ct.c_ushort(FIRST_ROW_WORD),
                              ct.c_size_t(WIDTH))
                size = pixels * 2
                cuda_call(driver, "cuMemcpyDtoH_v2", chunk, memory, ct.c_size_t(size))
                output.extend(chunk[:size])
            return bytes(output)
        finally:
            cuda_call(driver, "cuMemFree_v2", memory)
    finally:
        cuda_call(driver, "cuDevicePrimaryCtxRelease_v2", device)


def check_image(*, cuda=None, rows_per_chunk=32):
    chunks = sum(1 for _ in row_batches(rows_per_chunk))
    reference = (struct.pack("<H", FIRST_ROW_WORD) * WIDTH
                 + struct.pack("<H", BASE_WORD) * (WIDTH * (HEIGHT - 1)))
    candidate, reason = try_cuda(cuda)
    if reason is None and candidate != reference:
        raise ValueError("CUDA 圖像與 CPU 對照不同")
    return {"後端": "CPU" if reason else "CUDA", "原因": reason, "位元組": len(reference),
            "寬": WIDTH, "高": HEIGHT, "首列色彩字": WIDTH, "CUDA 每批列數": rows_per_chunk,
            "CUDA 預計批次": chunks, "SHA256": sha256(reference).hexdigest()}


def crc_reflected_1021(data, start):
    crc = start
    for value in data:
        crc ^= value
        for _ in range(8):
            crc = (crc >> 1) ^ (0x8408 if crc & 1 else 0)
    return crc


def crc_rows(data):
    results = []
    for label, part in [
        ("123456789", b"123456789"),
        ("payload", data[PAYLOAD_OFFSET:]),
        ("CRC16 欄位之後至檔尾", data[CRC_OFFSET + 2:]),
        ("CRC16 欄位之後至 header 結尾", data[CRC_OFFSET + 2:PAYLOAD_OFFSET]),
    ]:
        values = [
            ("ARC", _crc16_arc(part)), ("MODBUS", _crc16_arc(part, 0xffff)),
            ("XMODEM", binascii.crc_hqx(part, 0)), ("IBM-3740", binascii.crc_hqx(part, 0xffff)),
            ("KERMIT", crc_reflected_1021(part, 0)),
            ("IBM-SDLC", crc_reflected_1021(part, 0xffff) ^ 0xffff),
        ]
        results.extend({"範圍": label, "模型": name, "CRC16": f"{value:04x}"}
                       for name, value in values)
    return results


def cuda_crc(executable, data):
    child = subprocess.run([str(executable.resolve())], input=data, capture_output=True, timeout=30)
    if child.returncode == TEMPORARY_CUDA_FAILURE:
        raise CudaCapacity("CUDA CRC 程式回報顯存不足或裝置暫不可用")
    if child.returncode:
        raise RuntimeError(f"CUDA CRC 程式失敗，結束碼 {child.returncode}")
    result = json.loads(child.stdout)
    if not isinstance(result, dict) or not isinstance(result.get("GPU"), str) or not result["GPU"]:
        raise ValueError("CUDA CRC 程式未輸出有效的比對物件")
    return result


def check_crc(data, *, executable=None):
    if len(data) != SAMPLE_BYTES or data[CRC_OFFSET + 2] != 0x0b:
        raise ValueError("輸入與固定的 BB2 EVB 範例長度或 IC 欄位不符")
    stored, = struct.unpack_from("<H", data, CRC_OFFSET)
    rows = crc_rows(data)
    candidate, reason = try_cuda(None if executable is None else lambda: cuda_crc(executable, data))
    if candidate is not None and (candidate.get("樣本位元組"), candidate.get("儲存CRC16"),
                                  candidate.get("結果")) != (len(data), f"{stored:04x}", rows):
        raise ValueError("CUDA CRC 的欄位或計算結果與 CPU 對照不同")
    return {"後端": "CPU" if reason else "CUDA", "原因": reason,
            "GPU": candidate["GPU"] if candidate else None, "樣本位元組": len(data),
            "儲存CRC16": f"{stored:04x}", "結果": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    image = sub.add_parser("image", help="逐批核對固定合成影像")
    image.add_argument("--cpu", action="store_true", help="直接使用 CPU")
    image.add_argument("--rows-per-chunk", type=int, default=32, metavar="1..280")
    crc = sub.add_parser("crc", help="核對單一 Realtek 開發板範例")
    crc.add_argument("sample", type=Path, help="只讀的本機範例映像")
    crc.add_argument("--cuda-probe", type=Path, help="由 sdk_crc_probe.cu 建置的 CUDA 執行檔")
    args = parser.parse_args()
    try:
        if args.mode == "image":
            cuda = None if args.cpu else lambda: cuda_image(args.rows_per_chunk)
            result = check_image(cuda=cuda, rows_per_chunk=args.rows_per_chunk)
        else:
            with args.sample.open("rb") as stream:
                result = check_crc(stream.read(SAMPLE_BYTES + 1), executable=args.cuda_probe)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"離線比對失敗。{exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
