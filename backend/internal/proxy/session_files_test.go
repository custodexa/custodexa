package proxy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/custodexa/backend/internal/database"
	"github.com/custodexa/backend/internal/model"
	"github.com/custodexa/backend/internal/modules/audit"
	"github.com/custodexa/backend/internal/sessionfiles"
	"github.com/custodexa/backend/internal/shareddrive"
)

func fileSession(t *testing.T, proto model.ProtocolType) (*ConnectionHandler, *model.Session, *model.Asset) {
	t.Helper()
	db := setupFileTapDB(t)
	require.NoError(t, db.AutoMigrate(&model.User{}))
	require.NoError(t, db.Create(&model.User{ID: 5, Username: "op", Password: "!"}).Error)
	old := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = old })
	aid := uint(9)
	return &ConnectionHandler{AuditSink: audit.NewDirectSink(db)}, &model.Session{ID: 1001, UserID: 5, AssetID: &aid, Protocol: proto},
		&model.Asset{ID: aid, Name: "desk", Protocol: proto}
}

// 連線建立的旁路接上共用磁碟的上傳閘：沒有共用磁碟的連線不受影響。
func TestConnectionTapUsesDriveGate(t *testing.T) {
	h, sess, a := fileSession(t, model.ProtocolRDP)
	h.SetSharedDrive(shareddrive.NewManager(shareddrive.Config{Dir: "/nonexistent/rdp-shared"}))
	drive := h.acquireDrive(t.Context(), "rdp-gate")
	defer drive.End()
	blocked := h.newFileTap(sess, a.Name, drive).Observe(gi("file", "1", "x/y", "a"))
	require.False(t, blocked.Forward, "磁碟不能用時擋下新的上傳")
	require.True(t, h.newFileTap(sess, a.Name, nil).Observe(gi("file", "1", "x/y", "a")).Forward)
}

// 登記的內容依協定而定；上傳與下載共用同一組序號。
func TestRegisterFiles(t *testing.T) {
	hub := func(h *ConnectionHandler) *sessionfiles.Hub {
		x := sessionfiles.NewHub(sessionfiles.Config{})
		h.SetSessionFiles(x, nil)
		return x
	}
	t.Run("沒有注入", func(t *testing.T) {
		h, sess, a := fileSession(t, model.ProtocolRDP)
		require.Nil(t, h.registerFiles(sess, a, "", nil, h.newFileTap(sess, a.Name, nil), &Tunnel{}))
	})
	t.Run("共用磁碟不能用", func(t *testing.T) {
		h, sess, a := fileSession(t, model.ProtocolRDP)
		x := hub(h)
		h.SetSharedDrive(shareddrive.NewManager(shareddrive.Config{Dir: "/nonexistent/rdp-shared"}))
		drive := h.acquireDrive(t.Context(), "rdp-x")
		defer drive.End()
		l := h.registerFiles(sess, a, "", drive, h.newFileTap(sess, a.Name, drive), &Tunnel{})
		defer l.Close()
		require.Equal(t, sessionfiles.ViaRDP, l.Via())
		require.Equal(t, string(shareddrive.StatusUnavailable), l.SharedDrive())
		_, err := l.List(context.Background(), "", "")
		require.Equal(t, sessionfiles.KindUnavailable, sessionfiles.KindOf(err))
		found, ok := x.Find(1001, 5)
		require.True(t, ok)
		require.Same(t, l, found)
	})
	for _, enabled := range []bool{true, false} {
		h, sess, a := fileSession(t, model.ProtocolVNC)
		hub(h)
		a.SftpEnabled, a.SftpUsername = enabled, "files"
		l := h.registerFiles(sess, a, "", nil, h.newFileTap(sess, a.Name, nil), &Tunnel{})
		defer l.Close()
		require.Empty(t, l.SharedDrive())
		if enabled {
			require.Equal(t, sessionfiles.ViaVNC, l.Via())
			require.Equal(t, "files", l.FileAccount())
		} else {
			require.Empty(t, l.Via())
			require.Empty(t, l.FileAccount())
		}
	}
}

func TestTransfersShareOneSequence(t *testing.T) {
	h, sess, a := fileSession(t, model.ProtocolRDP)
	tap := h.newFileTap(sess, a.Name, nil)
	require.True(t, tap.Observe(gi("file", "1", "x/y", "a")).Forward)
	first := tap.NextTransfer()
	require.True(t, tap.Observe(gi("file", "2", "x/y", "b")).Forward)
	require.Equal(t, first+2, tap.NextTransfer())
}
