# MK66 離線格式與驗證範圍

## BLE

`pixel_sync.py` 和 `gatt_audit.py` 分析本機 Android H4 擷取。報告分別記錄服務探索、SMP 配對事件、HCI 加密狀態與 ATT 結果。處理擷取缺口時，先前探索的 UUID 只列為候選。短通知即使出現在查詢之後，仍需核對同次連線、特徵 UUID 和期間有無其他寫入。

`watch_pixel_sync.py` 提供 Linux 收件、去重與去識別的分析報告。此快照的報告保留空的桌機比較欄位，實機診斷須另外收集同次測試紀錄。

## 錶面

工具會解析 24-byte 標頭、項目表與共享資源，並核對從標頭末端到檔尾的 CRC32。`watchface.py` 支援預覽以及拆分／回包。`watchface_preflight.py` 會檢查 240 × 280 的全幅預覽和背景、逐影格 RLE 版面、資源邊界及 1 MiB 上限。

`build_watchface.py` 可把文字與 PNG 疊入圖片，並按輸入字形與圖示的實際範圍核對邊界。容器預檢通過後，仍需用同一型號實錶驗證安裝、顯示與切回原版。格式參考與固定版本見解析器的模組說明。

## Realtek SDK 映像

`rtl_image_info.py` 唯讀檢查已知 RTL87x3E BB2 MCUAPP 容器。`check_image_spec.py` 另檢查 XIP 入口、32-bit 映射範圍及來源可信的可選分區邊界。兩者會核對內嵌摘要，並區分 ROM UUID、CRC16 樣本觀察與簽章驗證狀態。

MK66 的實機開機相容性仍需確定主板修訂、ROM 與 BSP、驗簽條件、原廠映像及可實測的恢復方式。開發板映像只作離線驗證。
