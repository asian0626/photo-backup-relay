# Photo Backup Relay

iPhone PhotoBackup app 的中繼接收站：暫存上傳的照片/影片，Muse 同步回雲端硬碟後 ack 刪除。

環境變數：`BACKUP_TOKEN`（必填）、`BACKUP_DIR`（預設 ./backup-data）、`PORT`（平台注入）。
啟動：`python receiver.py`（Procfile 已設定）。
