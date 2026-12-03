# mfa-totp

## Purpose

TOTP 雙因素認證的綁定、驗證與恢復流程，涵蓋自願啟用與依安全政策強制註冊（PCI 8.4.2）的閘門，以及防止已消耗驗證碼被重放的 time-step 防護（PCI 8.5.1）。
## Requirements
### Requirement: TOTP enrollment
An authenticated user SHALL be able to generate a TOTP secret (otpauth URL + base32 secret) and enable MFA by proving possession with a valid code. The secret MUST be stored encrypted; enabling MUST be rejected for an invalid code. Both enrollment surfaces (the profile self-service panel and the forced-enrollment login step) SHALL render the otpauth URL as a scannable QR code (locally generated in the browser — the secret SHALL NOT be sent to any third-party or additional endpoint for rendering), with the base32 secret retained as the manual-entry fallback; if QR rendering is unavailable the manual path SHALL remain fully functional.

#### Scenario: Successful enrollment
- **WHEN** the user requests MFA setup and submits a valid TOTP code from the generated secret
- **THEN** MFA is enabled for the account and the event is audit-logged

#### Scenario: Invalid code rejected
- **WHEN** the user submits an incorrect code during enable
- **THEN** MFA remains disabled and an error is returned

#### Scenario: QR code shown on both enrollment surfaces
- **WHEN** the user opens MFA setup from /profile, or a policy-forced user reaches the login enrollment step
- **THEN** a QR code encoding the otpauth URL is displayed for authenticator-app scanning, alongside the manual-entry secret

### Requirement: Two-phase login for MFA users
For users with a second factor (TOTP enabled, or at least one passkey), password authentication SHALL NOT issue a session JWT directly; it returns `mfa_required` with a short-lived pending token (5 minutes) valid only for the second-step verification endpoints, together with the list of verification methods currently available to the account. A valid TOTP code exchanges the pending token for a session JWT; verification with a passkey is defined by the `mfa-passkey` capability and SHALL be subject to the same checks before, and the same completion after, as verification with a TOTP code.

#### Scenario: MFA login success
- **WHEN** an MFA-enabled user submits correct credentials then a valid TOTP code
- **THEN** a session JWT is issued and login success is audit-logged

#### Scenario: Wrong TOTP code
- **WHEN** the user submits an invalid TOTP code with a valid pending token
- **THEN** no JWT is issued and the failure is audit-logged

#### Scenario: Pending token cannot access APIs
- **WHEN** a pending token is presented to any API other than second-step verification
- **THEN** the request is rejected as unauthenticated

#### Scenario: Non-MFA user unaffected
- **WHEN** a user without any second factor submits correct credentials
- **THEN** a session JWT is issued in one step exactly as before

#### Scenario: Available methods listed
- **WHEN** a user with TOTP enabled and no passkey submits correct credentials
- **THEN** the response lists TOTP as the only available method

#### Scenario: TOTP code not accepted for an account without TOTP
- **WHEN** a user who has passkeys but has not enabled TOTP submits a TOTP code with a valid pending token
- **THEN** no JWT is issued

### Requirement: MFA disable paths
The account owner SHALL be able to disable own TOTP by re-authenticating with password; an admin SHALL be able to disable MFA for a locked-out user. Both events MUST be audit-logged.

Disabling own TOTP SHALL leave the account's passkeys unchanged. It SHALL be rejected for an account that holds the account-management permission while the account has passkeys, as defined by the `mfa-passkey` capability.

The admin action SHALL remove every second factor of the target account: the TOTP enrollment and all of its passkeys. The action SHALL be available for any account that has a second factor, whether or not TOTP is enabled, and the audit record SHALL state how many passkeys were removed.

The admin confirmation SHALL describe the effect according to how the target account signs in, and SHALL NOT claim that a password alone suffices for an account that has no usable local password: a local account without external identities signs in with its password only; a local account that also has external identities no longer needs this system's verification code on either path; an account that signs in only through an external identity provider no longer needs this system's verification code after the provider's own sign-in, which is unaffected; a directory account signs in with its directory password only. When the target account has passkeys, the confirmation SHALL state that they will be removed and how many. When the MFA enforcement policy applies to the account, the confirmation SHALL state that the user will be asked to enroll a second factor again at next sign-in.

#### Scenario: Self disable
- **WHEN** an MFA-enabled user requests disable with the correct password
- **THEN** TOTP is disabled and audit-logged

#### Scenario: Self disable keeps passkeys
- **WHEN** a user without the account-management permission, who has TOTP enabled and one passkey, disables own TOTP with the correct password
- **THEN** TOTP is disabled, the passkey remains, and the next sign-in still requires the second step

#### Scenario: Admin rescue
- **WHEN** an admin disables MFA for another user
- **THEN** that user can sign in without this system's second step through the sign-in paths the account already has, and the action is audit-logged with the admin identity

#### Scenario: Admin rescue removes passkeys
- **WHEN** an admin disables MFA for a user who has passkeys and has not enabled TOTP
- **THEN** all of the user's passkeys are removed, the audit record states how many, and the user's next sign-in does not require the second step unless the enforcement policy applies

#### Scenario: Admin rescue for an external-identity account
- **WHEN** an admin opens the disable-MFA confirmation for an account that signs in only through an external identity provider
- **THEN** the confirmation states that the user will no longer need this system's verification code after signing in at the provider, and does not state that a password alone is enough

#### Scenario: Re-enrollment under an enforcement policy
- **WHEN** an admin disables MFA for a user whose role falls under the MFA enforcement policy, and the user signs in again
- **THEN** the user is required to enroll a second factor before obtaining a full session

### Requirement: MFA 強制註冊
安全政策 `mfa_required` SHALL 為三態：未啟用/僅管理員/所有用戶（出廠預設未啟用——易用取向；PCI 8.4.2 建議值為所有用戶，隨一鍵套用開啟）。對受強制範圍內的使用者，沒有任何第二因子者（未註冊 TOTP 且沒有 passkey）通過密碼驗證後 SHALL NOT 取得正式會話，改回 `mfa_enrollment_required`、enrollment scoped token 與該帳號可選的註冊方式；該 token SHALL 僅可存取第二因子的綁定端點（TOTP 的 setup/confirm，以及 `mfa-passkey` 定義的 passkey 登錄端點）。完成綁定前 SHALL NOT 可存取任何一般 API。LDAP 影子用戶 SHALL 同樣適用。政策未啟用時 SHALL 維持既有 opt-in 行為。已有 passkey 的使用者 SHALL 視為已滿足政策，SHALL NOT 因未註冊 TOTP 而被導向綁定；例外為 `mfa-passkey` 所定義、具帳號管理權限的帳號須補綁 TOTP 的情形。

強制註冊流程 SHALL 僅適用於沒有任何第二因子的使用者：TOTP 的 setup 與 confirm 端點在動作前 SHALL 重新查核帳號是否已有任一種第二因子（已註冊 TOTP 或已有 passkey），已有者一律拒絕——防洩漏的 enrollment token（TTL 內）被重放以重置、改綁或增設已註冊帳號的第二因子。綁定確認的驗證碼失敗 SHALL 計入與登入共用的帳號鎖定計數。`mfa-passkey` 所定義、已以 passkey 通過第二步的帳號補綁 TOTP 的情形使用另一種專用憑證，不適用本段的 enrollment token。

#### Scenario: 僅管理員檔位
- **WHEN** 政策設為「僅管理員」且沒有任何第二因子的 admin 與一般 user 分別登入
- **THEN** admin 被導向綁定流程，一般 user 直接取得正式會話

#### Scenario: 未註冊者被導向綁定
- **WHEN** 政策已開啟且沒有任何第二因子的使用者以正確密碼登入
- **THEN** 回 mfa_enrollment_required 與 enrollment token，不發正式會話

#### Scenario: 已有 passkey 者視為已滿足政策
- **WHEN** 政策設為「所有用戶」，一位不具帳號管理權限、只有 passkey 的使用者以正確密碼登入
- **THEN** 進入第二步以 passkey 驗證，不被導向綁定 TOTP

#### Scenario: enrollment token 不可越權
- **WHEN** enrollment token 被用於第二因子綁定以外的 API
- **THEN** 請求被拒為未認證

#### Scenario: 綁定完成後直接換發會話
- **WHEN** 使用者以 enrollment token 完成 TOTP 綁定確認
- **THEN** 直接換發正式會話（不重走登入、不需再輸密碼或再驗一次 TOTP）

#### Scenario: 已註冊帳號不可經 enrollment token 改綁
- **WHEN** 使用者已完成 TOTP 綁定後，同一枚（TTL 未過的）enrollment token 再次用於 setup 或 confirm
- **THEN** 請求被拒（帳號已註冊），既有第二因子不被重置或改綁，事件入審計

#### Scenario: 已以 passkey 完成註冊的帳號不可經 enrollment token 綁定 TOTP
- **WHEN** 使用者以 enrollment token 登錄 passkey 並取得正式會話後，同一枚（TTL 未過的）enrollment token 再用於 TOTP 的 setup 或 confirm
- **THEN** 請求被拒，不回傳任何密鑰，不發正式會話，既有第二因子不變，事件入審計

#### Scenario: 綁定確認碼失敗計入鎖定
- **WHEN** 使用者於綁定確認連續提交錯誤 TOTP 碼達鎖定門檻
- **THEN** 帳號被鎖定（與登入驗證共用計數），後續嘗試一律拒絕

#### Scenario: 政策關閉維持 opt-in
- **WHEN** 政策關閉且沒有任何第二因子的使用者以正確密碼登入
- **THEN** 直接取得正式會話（與現行行為相同）

### Requirement: TOTP 防重放
系統 SHALL 記錄每個使用者最後成功消耗的 TOTP time-step 索引（⌊unix/30⌋），並拒絕 step 索引小於或等於該值的驗證（PCI 8.5.1：MFA 系統不得受重放攻擊影響）。此防護 SHALL 以 step 索引為單位而非時間窗——因驗證容忍 skew（同一碼在相鄰 step 皆有效），僅比對「同窗」無法擋跨窗重放。並發驗證 SHALL 以原子更新（CAS）避免競態。此防護 SHALL 涵蓋登入驗證與綁定確認兩條路徑。

#### Scenario: 已消耗 step 的碼重放被拒
- **WHEN** 一個剛驗證成功的 TOTP 碼（step N）再次提交，即使落在相鄰 skew 窗
- **THEN** 驗證被拒（step ≤ 已消耗索引）且事件入審計

#### Scenario: 下一 step 新碼正常
- **WHEN** time-step 前進後使用者提交新產生的碼（step > 已消耗索引）
- **THEN** 驗證正常通過

### Requirement: Replacing the authenticator secret of an enrolled account requires the current code
When an account already has MFA enabled, a request to generate a new TOTP secret SHALL include a valid code from the currently enrolled authenticator; the code SHALL be verified against the current secret with the same replay protection as sign-in verification. Without a code the request SHALL be rejected with `RULE_MFA_CURRENT_CODE_REQUIRED`; with an incorrect code it SHALL be rejected with `RULE_MFA_INVALID_CODE`, and with an already-used code with `RULE_MFA_REPLAY`. On rejection the stored secret and the enabled state SHALL remain unchanged. Successful and failed attempts SHALL be audit-logged, and a successful replacement for an enrolled account SHALL be distinguishable in the audit record as an authenticator reset.

The stored secret and enabled state SHALL only be written if they are still the state that was checked when the request was evaluated; if another request changed them in between, the write SHALL NOT happen and the request SHALL be rejected with `RULE_MFA_CURRENT_CODE_REQUIRED`. Likewise, enabling MFA SHALL only take effect for the secret the submitted code was verified against.

The time step consumed by a verified code is tracked per account across secrets, so a code from the new authenticator in the same time step as the code used for the reset is treated as a replay; a code from a later time step SHALL be accepted. The UI SHALL tell the user to wait for the next code in that case.

Accounts without TOTP enabled (first enrollment, or re-enrollment after an admin rescue) SHALL NOT be asked for a TOTP code; the forced-enrollment step at sign-in SHALL be unaffected. When such an account already has passkeys, generating a TOTP secret SHALL first require confirmation with an existing passkey, as defined by the `mfa-passkey` capability; without it the request SHALL be rejected and no secret SHALL be returned.

For an account that holds the account-management permission and has passkeys, replacing the authenticator secret SHALL be rejected even with a valid current code, as defined by the `mfa-passkey` capability, because the account would be left without an enabled authenticator until the new secret is confirmed.

#### Scenario: Enrolled account without a code keeps its authenticator
- **GIVEN** an account with MFA enabled
- **WHEN** a secret replacement is requested without a code
- **THEN** it is rejected with `RULE_MFA_CURRENT_CODE_REQUIRED`, MFA stays enabled, the stored secret is unchanged, a failed attempt is audit-logged, and the next password sign-in still requires the current authenticator

#### Scenario: Wrong current code rejected
- **GIVEN** an account with MFA enabled
- **WHEN** a secret replacement supplies an incorrect code, or a code already used for sign-in in the same time step
- **THEN** it is rejected with `RULE_MFA_INVALID_CODE` for an incorrect code and `RULE_MFA_REPLAY` for an already-used code, the stored secret and enabled state are unchanged, and the failure is audit-logged

#### Scenario: Owner resets with the current code
- **GIVEN** an account with MFA enabled
- **WHEN** the owner supplies a valid current code
- **THEN** a new secret is issued, the audit record marks it as an authenticator reset, the owner enables MFA with a code from the new secret in a later time step, and the next sign-in requires the new authenticator

#### Scenario: Same time step code from the new authenticator
- **GIVEN** the owner has just reset with a valid current code
- **WHEN** the owner submits a code from the new authenticator in the same time step
- **THEN** it is rejected as a replay and MFA is not yet enabled, and a code from the next time step enables MFA

#### Scenario: State changed by another request before the write
- **GIVEN** a secret request was evaluated while MFA was not enabled
- **WHEN** another request enables MFA before the first request writes
- **THEN** the first request does not overwrite the secret, MFA stays enabled with the enabled secret, and the first request is rejected with `RULE_MFA_CURRENT_CODE_REQUIRED`

#### Scenario: First enrollment needs no code
- **GIVEN** an account without any second factor
- **WHEN** it requests setup
- **THEN** a secret is issued without asking for a code, as before

#### Scenario: Passkey-only account must confirm before adding an authenticator
- **GIVEN** an account that has passkeys and has not enabled TOTP
- **WHEN** it requests setup without confirming with an existing passkey
- **THEN** the request is rejected and no secret is returned

#### Scenario: Directory account resets with the current code
- **GIVEN** an MFA-enabled directory account, which has no usable local password
- **WHEN** it supplies a valid current code
- **THEN** the reset succeeds

#### Scenario: Account manager with passkeys cannot reset
- **GIVEN** an account that holds the account-management permission, has TOTP enabled and has passkeys
- **WHEN** it requests a secret replacement with a valid current code
- **THEN** the request is rejected, TOTP stays enabled, and the stored secret is unchanged

