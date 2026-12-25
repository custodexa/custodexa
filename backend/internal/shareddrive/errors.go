package shareddrive

import (
	"errors"
	"fmt"
)

// ErrCode 讀取共用磁碟失敗的種類。值固定，供上層對應到自己的錯誤碼。
type ErrCode string

const (
	// CodeInvalidPath 路徑的寫法不被接受（絕對路徑、上層目錄、空段等）
	CodeInvalidPath ErrCode = "invalid_path"
	// CodeNotFound 檔案或資料夾不存在
	CodeNotFound ErrCode = "not_found"
	// CodeNotAllowed 存在但不提供：連結、特殊檔案、多個硬連結、位於其他檔案系統
	CodeNotAllowed ErrCode = "not_allowed"
	// CodeWrongType 要列的不是資料夾，或要讀的是資料夾
	CodeWrongType ErrCode = "wrong_type"
	// CodeRead 讀取失敗
	CodeRead ErrCode = "read_error"
	// CodeTimeout 在期限內沒有完成
	CodeTimeout ErrCode = "timeout"
	// CodeClosed 連線已結束或正在結束
	CodeClosed ErrCode = "closed"
	// CodeUnavailable 這次連線沒有可以讀取的共用磁碟
	CodeUnavailable ErrCode = "unavailable"
	// CodeNotEmpty 目錄在刪除期間仍有內容寫入，留待下次再刪
	CodeNotEmpty ErrCode = "not_empty"
)

// Error 帶種類的錯誤。Detail 只含固定的說明，不含檔名與檔案內容。
type Error struct {
	Code   ErrCode
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("shared drive: %s (%s)", e.Code, e.Detail) }

func newError(code ErrCode, detail string) *Error { return &Error{Code: code, Detail: detail} }

// CodeOf 取出錯誤的種類；不是本套件的錯誤時回 CodeRead。
func CodeOf(err error) ErrCode {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeRead
}
