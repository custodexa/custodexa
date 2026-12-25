package config

// SharedDriveConfig RDP 共用磁碟的部署設定。
type SharedDriveConfig struct {
	// Dir 後端與圖形閘道共用的容器內目錄，由 compose 的 environment: 供給；
	// 空字串代表部署沒有提供，檔案放在圖形閘道的暫存目錄，也沒有下載。
	Dir string
	// MinFree 可用空間的門檻，原樣保留使用者填的文字（例如 5G），由使用端解析；
	// 空字串用預設值，0 為關閉。
	MinFree string
}

// LoadSharedDrive 自 env 載入 RDP 共用磁碟的設定。
func LoadSharedDrive() SharedDriveConfig {
	return SharedDriveConfig{
		Dir:     getEnv("RDP_SHARED_DIR", ""),
		MinFree: getEnv("RDP_SHARED_MIN_FREE", ""),
	}
}
