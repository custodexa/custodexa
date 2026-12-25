package proxy

import (
	"context"
	"fmt"
	"log"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/policy"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/internal/shareddrive"
)

// newFileTap 建立一條圖形連線的檔案傳輸旁路：審計（RDP 磁碟與 VNC SFTP 同一條路徑）、
// 政策的逐次判定，以及共用磁碟的空間閘。
func (h *ConnectionHandler) newFileTap(sess *model.Session, assetName string, drive *shareddrive.Session) *FileTap {
	tap := NewFileTap(database.DB, h.AuditSink, sess.ID, sess.UserID, sess.AssetID, string(sess.Protocol))
	tap.SetAssetName(assetName)
	// 資料傳輸管控（data-transfer-control 5.1/5.6）：**逐次判定**，不是連線
	// 建立時的一次性快照——每個 put／get 重解析一次，政策改動經 30 秒政策
	// 快取窗口後即對進行中連線生效（即時層）
	if h.dataTransfer != nil {
		dtSvc, uid, aid := h.dataTransfer, sess.UserID, *sess.AssetID
		tap.SetDecider(func(action string) bool {
			ok, err := dtSvc.AllowsAction(context.Background(), uid, aid, policy.TransferChannelWeb, action)
			if err != nil {
				log.Printf("[Handler] 傳輸能力逐次判定失敗（fail-close 拒絕）: action=%s err=%v", action, err)
				return false
			}
			return ok
		})
	}
	if drive != nil {
		tap.SetUploadGate(drive.UploadBlock)
	}
	return tap
}

// registerFiles 登記這條連線的檔案清單與下載。沒有注入時回 nil。
func (h *ConnectionHandler) registerFiles(sess *model.Session, a *model.Asset, clientIP string,
	drive *shareddrive.Session, tap *FileTap, tunnel *Tunnel) *sessionfiles.Live {
	if h.sessionFiles == nil {
		return nil
	}
	cfg := sessionfiles.LiveConfig{
		SessionID: sess.ID, UserID: sess.UserID, Username: h.usernameOf(sess.UserID), AssetID: a.ID, AssetName: a.Name,
		NextTransfer: tap.NextTransfer, Touch: tunnel.NoteActivity,
	}
	switch {
	case drive != nil:
		cfg.SharedDrive = string(drive.Status())
		cfg.Source = sessionfiles.NewRDPSource(drive)
	case a.Protocol == model.ProtocolVNC && a.SftpEnabled:
		cfg.FileAccount = a.SftpUsername
		cfg.Source = sessionfiles.NewVNCSource(h.AssetService, h.sessionFileKeys, sessionfiles.VNCTarget{
			SessionID: sess.ID, AssetID: a.ID, UserID: sess.UserID, Username: cfg.Username, ClientIP: clientIP,
			Host: a.Host, Port: a.SftpPort, Account: a.SftpUsername, Root: sftpRootForUser(a.SftpUsername),
		})
	}
	return h.sessionFiles.Register(cfg)
}

// usernameOf 稽核用的帳號名稱快照；查不到時以編號代替，不讓紀錄缺少操作者。
func (h *ConnectionHandler) usernameOf(userID uint) string {
	var name string
	database.DB.Model(&model.User{}).Select("username").Where("id = ?", userID).Scan(&name)
	if name == "" {
		return fmt.Sprintf("uid:%d", userID)
	}
	return name
}
