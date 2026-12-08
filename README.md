# MK66 Lab

以 Python 探索 GloryFit MK66 手錶的 BLE 通訊、錶面容器與 Realtek SDK 映像。此快照提供原始碼、合成測試及使用文件。

## 環境與離線驗證

使用 Python 3.11 或 3.12。完整測試請在 Linux 或 Windows 的 WSL 執行。Pixel 收件監聽使用 Linux inotify，桌機 BLE 探測依賴 BlueZ。錶面文字與 PNG 圖示需要 Pillow 10.1 以上。繁中文字形測試另需 Noto Sans CJK。

```bash
python -B -m unittest discover -s tests -v
```

如需使用 APK 靜態研究的可選依賴，可在本機虛擬環境執行 `uv sync --group research`。測試使用合成資料，可在沒有手機、手錶、原廠 APK 或錶面檔時執行。

## 桌機到手錶的橋接

1. 在本機配置 Android Platform Tools 與已授權 USB 偵錯的 Pixel 6 Pro。
2. 將自己手錶的已核對位址保存到 `.local/incoming/.peer`。
3. 在 nRF Connect 連到該錶，選擇直向 CLIENT 畫面，展開 `55FF` 並啟用 `33F2` 通知。
4. 先執行 `status` 與 `snapshot`，確認目標後再查詢韌體或電量。

```bash
python -B -m scripts.watch_ctl --adb adb status
python -B -m scripts.watch_ctl --adb adb snapshot
python -B -m scripts.watch_ctl --adb adb query firmware
python -B -m scripts.watch_ctl --adb adb query battery
```

`watch_ctl` 也提供 `text` 和 `vibrate`。畫面欄位可能沿用快取，實機驗收請核對新回應或實際效果。通用 nRF Connect 入口是 `nrf_bridge.py`。Linux 直接 GATT 探測使用 `scripts.quick_gasp_test`，需要單獨安裝 Bleak，並要求同一次服務探索確認查詢特徵及通知特徵。

## 離線資料工具

可提供自己擷取的 H4 日誌、相容的 240 × 280 錶面，或從官方 SDK 取得的 BB2 MCUAPP EVB 映像。以下檔名是本機輸入範例。

```bash
python -B -m scripts.gatt_audit .local/trace.log --peer-file .local/incoming/.peer --query-timing
python -B -m scripts.watchface_preflight .local/dial.bin
python -B -m scripts.build_watchface .local/new-dial.bin --text 'MK66'
python -B -m scripts.check_image_spec .local/evb-image.bin
```

[格式與驗證範圍](docs/FORMATS.md) 說明擷取判讀、錶面校驗與開機相容性。手機序號、輸入擷取、錶面／映像原檔及工具輸出請保留在 `.local/`。
